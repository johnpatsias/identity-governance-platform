#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Contain one account during an incident: disable it and strip its access, with an audit trail.

.DESCRIPTION
    Called by the capstone's insider incident runbook (IR-01), dry run first, then -Apply.
    Uses the same guardrails and audit log as Invoke-JmlPlan.ps1:
      - staff accounts and a person's own adm- account only; never service, break-glass
        or other tier-0 accounts (those need a change ticket and a second person)
      - disables the account, records its groups in 'info' so access can be restored,
        removes every group, moves it to OU=Disabled
      - writes logs\jml_audit_log.csv and logs\igp_audit.jsonl (read by Wazuh)

    Also kills nothing and deletes nothing: sessions on workstations and SQL are handled
    by the runbook's next steps (sign-out, SQL login disable) so evidence is kept.

.EXAMPLE
    .\Disable-IgpAccount.ps1 -SamAccountName maria.lopez -Ticket INC-0001 -Reason "IR-01 chart snooping"
    .\Disable-IgpAccount.ps1 -SamAccountName maria.lopez -Ticket INC-0001 -Reason "IR-01 chart snooping" -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9._-]{1,20}$')][string]$SamAccountName,
    [Parameter(Mandatory)][ValidatePattern('^[A-Z]+-\d+$')][string]$Ticket,
    [Parameter(Mandatory)][string]$Reason,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'igp.config.psd1'),
    [string]$LogDir = (Join-Path $PSScriptRoot 'logs'),
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'IgpAd.psm1') -Force

$cfg = Import-PowerShellDataFile $ConfigPath
$operator = "$env:USERDOMAIN\$env:USERNAME"
if ($Apply -and -not (Test-AdminAccountName $env:USERNAME)) { throw "Run -Apply from your adm- account, not $operator." }

$user = Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -Properties MemberOf, Enabled -ErrorAction SilentlyContinue
$groups = if ($user) { @($user.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) } else { @() }
$action = [pscustomobject]@{
    action = 'DISABLE'; sam = $SamAccountName; reason = "Incident containment: $Reason"
    groups_add = @(); groups_remove = $groups
}
$dn = if ($user) { $user.DistinguishedName } else { '' }
$check = Test-PlanAction -Action $action -CurrentDN $dn -StaffOU $cfg.StaffOU -PrivilegedGroups $cfg.PrivilegedGroups

if (-not $check.Allowed) {
    $rec = New-AuditRecord -Operator $operator -Ticket $Ticket -Action $action -Result Blocked -Detail $check.Why
} elseif (-not $Apply) {
    $rec = New-AuditRecord -Operator $operator -Ticket $Ticket -Action $action -Result WhatIf `
        -Detail "would disable; remove $($groups.Count) groups; enabled now: $($user.Enabled)"
} else {
    try {
        Disable-ADAccount $user
        Set-ADUser $user -Replace @{ info = (ConvertTo-SafeReason "Contained $(Get-Date -f 'yyyy-MM-dd HH:mm') $Ticket; prior groups: $($groups -join ';')" 1000) }
        foreach ($g in $user.MemberOf) { Remove-ADGroupMember -Identity $g -Members $user -Confirm:$false }
        Move-ADObject $user -TargetPath "$($cfg.DisabledOU),$($cfg.DomainDN)"
        $rec = New-AuditRecord -Operator $operator -Ticket $Ticket -Action $action -Result Applied -Detail 'contained'
    } catch {
        $rec = New-AuditRecord -Operator $operator -Ticket $Ticket -Action $action -Result Failed -Detail $_.Exception.Message
    }
}
Write-IgpAudit -Record $rec -LogDir $LogDir
$rec | Format-List Time, Action, Account, Result, Removed, Detail
if ($rec.Result -in 'Blocked', 'Failed') { exit 1 }
