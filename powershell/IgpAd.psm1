#Requires -Version 5.1
<#
.SYNOPSIS
    Guardrails and helpers shared by the identity governance scripts.

.DESCRIPTION
    Everything in this module is pure (no Active Directory calls) so it can be
    tested on any machine with Pester. The scripts that touch AD call these
    functions before every change. Test-InStaffOU and ConvertTo-SafeReason
    carry over from the Delegated User Manager.
#>

Set-StrictMode -Version Latest

$script:ValidActions = 'CREATE', 'MOVE', 'DISABLE', 'REVOKE', 'REVIEW'

function Test-InStaffOU {
    <# True when a distinguished name sits under the staff OU (and not in a look-alike OU). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$DistinguishedName,
        [Parameter(Mandatory)][string]$StaffOU
    )
    if ([string]::IsNullOrWhiteSpace($DistinguishedName)) { return $false }
    return $DistinguishedName.EndsWith(",$StaffOU", [System.StringComparison]::OrdinalIgnoreCase)
}

function ConvertTo-SafeReason {
    <# Single line, no CSV/formula injection, capped length; safe for logs and AD attributes. #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$MaxLength = 200)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $clean = ($Text -replace '[\r\n\t]+', ' ' -replace '[^ -~]', '').Trim()
    if ($clean -match '^[=+\-@]') { $clean = "'" + $clean }
    if ($clean.Length -gt $MaxLength) { $clean = $clean.Substring(0, $MaxLength) }
    return $clean
}

function Test-AdminAccountName {
    <# adm-first.last (clinic spec) or first.last-adm (older convention). #>
    param([Parameter(Mandatory)][string]$SamAccountName)
    return ($SamAccountName -like 'adm-*' -or $SamAccountName -like '*-adm')
}

function Test-PlanAction {
    <#
    .SYNOPSIS
        Decide whether one plan action may run. Returns an object with Allowed and Why.
    .DESCRIPTION
        The JML runner is deliberately weaker than a domain admin:
          - it only acts on accounts under the staff OU, plus a leaver's own adm- account (disable only)
          - it never ADDS anyone to a privileged group; that goes through a change ticket
          - REVIEW actions are never executed; a person decides
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][pscustomobject]$Action,
        [Parameter(Mandatory)][AllowEmptyString()][string]$CurrentDN,
        [Parameter(Mandatory)][string]$StaffOU,
        [Parameter(Mandatory)][string[]]$PrivilegedGroups
    )
    $deny = { param($why) [pscustomobject]@{ Allowed = $false; Why = $why } }

    if ($Action.action -notin $script:ValidActions) { return & $deny "Unknown action '$($Action.action)'" }
    if ($Action.sam -notmatch '^[A-Za-z0-9._-]{1,20}$') { return & $deny "Invalid account name '$($Action.sam)'" }
    if ($Action.action -eq 'REVIEW') { return & $deny 'REVIEW items need a person to decide' }

    $added = @($Action.groups_add) | Where-Object { $_ }
    $priv = @($added | Where-Object { $_ -in $PrivilegedGroups })
    if ($priv.Count -gt 0) { return & $deny "JML never grants privileged groups ($($priv -join ', ')); use a change ticket" }

    if ($Action.action -eq 'CREATE') {
        if ($CurrentDN) { return & $deny 'Account already exists' }
        return [pscustomobject]@{ Allowed = $true; Why = '' }
    }
    if (-not $CurrentDN) { return & $deny 'Account not found in AD' }

    $isAdm = Test-AdminAccountName $Action.sam
    if ($isAdm) {
        if ($Action.action -ne 'DISABLE') { return & $deny 'Admin accounts can only be disabled by the JML runner' }
        return [pscustomobject]@{ Allowed = $true; Why = '' }
    }
    if (-not (Test-InStaffOU -DistinguishedName $CurrentDN -StaffOU $StaffOU)) {
        return & $deny 'Account is outside the staff OU'
    }
    return [pscustomobject]@{ Allowed = $true; Why = '' }
}

function New-TempPassword {
    <# 20 characters from a CSPRNG, at least one of each class. Never logged. #>
    [CmdletBinding()]
    param([int]$Length = 20)
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!#%+=?@'
    $all = -join $sets
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $pick = {
        param($chars)
        $b = [byte[]]::new(4); $rng.GetBytes($b)
        $chars[[BitConverter]::ToUInt32($b, 0) % $chars.Length]
    }
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($s in $sets) { $chars.Add((& $pick $s)) }
    while ($chars.Count -lt $Length) { $chars.Add((& $pick $all)) }
    # Fisher-Yates shuffle so the class order isn't fixed
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $b = [byte[]]::new(4); $rng.GetBytes($b)
        $j = [BitConverter]::ToUInt32($b, 0) % ($i + 1)
        $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t
    }
    $rng.Dispose()
    return -join $chars
}

function New-AuditRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Operator,
        [Parameter(Mandatory)][string]$Ticket,
        [Parameter(Mandatory)][pscustomobject]$Action,
        [Parameter(Mandatory)][ValidateSet('Applied', 'WhatIf', 'Blocked', 'Failed')][string]$Result,
        [string]$Detail = ''
    )
    [pscustomobject]@{
        Time     = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Operator = $Operator
        Ticket   = ConvertTo-SafeReason $Ticket 40
        Action   = $Action.action
        Account  = $Action.sam
        Result   = $Result
        Reason   = ConvertTo-SafeReason $Action.reason
        Removed  = (@($Action.groups_remove) -join ';')
        Added    = (@($Action.groups_add) -join ';')
        Detail   = ConvertTo-SafeReason $Detail
    }
}

function Write-IgpAudit {
    <#
    .SYNOPSIS
        Append audit records to the CSV log and the JSON Lines log Wazuh reads.
    .DESCRIPTION
        JSON shape (clinic spec section 5): {"igp": {"time", "operator", "ticket", "action",
        "account", "result", "reason", "groups_removed": [], "groups_added": []}}
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Record,
        [Parameter(Mandatory)][string]$LogDir
    )
    $null = New-Item -ItemType Directory -Force -Path $LogDir
    $Record | Export-Csv -Path (Join-Path $LogDir 'jml_audit_log.csv') -NoTypeInformation -Append -Encoding UTF8
    $lines = foreach ($r in $Record) { ConvertTo-IgpAuditJson $r }
    # UTF-8 without BOM, one object per line
    [System.IO.File]::AppendAllLines((Join-Path $LogDir 'igp_audit.jsonl'), [string[]]$lines)
}

function ConvertTo-IgpAuditJson {
    param([Parameter(Mandatory)][pscustomobject]$Record)
    $split = { param($s) @(($s -split ';') | Where-Object { $_ }) }
    $obj = [ordered]@{ igp = [ordered]@{
            time           = $Record.Time
            operator       = $Record.Operator
            ticket         = $Record.Ticket
            action         = $Record.Action
            account        = $Record.Account
            result         = $Record.Result
            reason         = $Record.Reason
            groups_removed = @(& $split $Record.Removed)
            groups_added   = @(& $split $Record.Added)
        }
    }
    return ($obj | ConvertTo-Json -Compress -Depth 4)
}

function ConvertFrom-SecurityEvent {
    <#
    .SYNOPSIS
        Flatten a Windows Security event (as XML) into the platform's CSV row.
    .DESCRIPTION
        For group-membership events (4728/4729/4732/4733/4756/4757) Windows puts
        the GROUP in TargetUserName and the member in MemberName/MemberSid. This
        maps them to GroupName and TargetUserName so every row reads
        "actor did X to account (in group)".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][xml]$EventXml,
        [scriptblock]$ResolveSid = { param($sid) $null }
    )
    $ns = @{ e = 'http://schemas.microsoft.com/win/2004/08/events/event' }
    $sys = $EventXml.Event.System
    $data = @{}
    foreach ($d in $EventXml.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
    $id = [int]$sys.EventID
    $group = ''
    $target = $data['TargetUserName']
    if ($id -in 4728, 4729, 4732, 4733, 4756, 4757) {
        $group = $data['TargetUserName']
        $target = & $ResolveSid $data['MemberSid']
        if (-not $target -and $data['MemberName'] -match '^CN=([^,]+)') { $target = $Matches[1] }
    }
    [pscustomobject]@{
        TimeCreated     = ([datetime]$sys.TimeCreated.SystemTime).ToLocalTime().ToString('yyyy-MM-dd HH:mm')
        EventID         = $id
        RecordId        = $sys.EventRecordID
        Computer        = $sys.Computer
        SubjectUserName = $data['SubjectUserName']
        TargetUserName  = $target
        GroupName       = $group
    }
}

Export-ModuleMember -Function Test-InStaffOU, ConvertTo-SafeReason, Test-AdminAccountName, Test-PlanAction,
    New-TempPassword, New-AuditRecord, Write-IgpAudit, ConvertTo-IgpAuditJson, ConvertFrom-SecurityEvent
