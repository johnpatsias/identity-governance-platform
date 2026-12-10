#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Apply a reviewed joiner/mover/leaver plan (from `python -m igp plan`) to Active Directory.

.DESCRIPTION
    Dry run by default: shows what would change and logs it as WhatIf. Add -Apply
    to make the changes. Every action, including blocked ones, goes to the audit
    log (logs\jml_audit_log.csv, plus logs\igp_audit.jsonl for Wazuh). Run -Apply from
    the operator's adm- account.

    Per action:
      CREATE   new user in the role's OU, DISABLED, random temp password, must change at
               first sign-in, role groups added. Enabled on the start date by a scheduled run.
      MOVE     move to the new role's OU, remove the old role's groups, add the new role's.
      DISABLE  disable, record the previous groups in the 'info' attribute, remove all groups
               except Domain Users, move to the Disabled OU.
      REVOKE   remove only the groups revoked in the access review.
      REVIEW   never executed; listed for a person to decide.

.EXAMPLE
    .\Invoke-JmlPlan.ps1 -PlanPath .\out\jml_plan.json -Ticket CHG-1100
    .\Invoke-JmlPlan.ps1 -PlanPath .\out\jml_plan.json -Ticket CHG-1100 -Apply
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateScript({ Test-Path $_ -PathType Leaf })][string]$PlanPath,
    [Parameter(Mandatory)][ValidatePattern('^[A-Z]+-\d+$')][string]$Ticket,
    [string]$ConfigPath = (Join-Path $PSScriptRoot 'igp.config.psd1'),
    [string]$LogDir = (Join-Path $PSScriptRoot 'logs'),
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'IgpAd.psm1') -Force

$cfg = Import-PowerShellDataFile $ConfigPath
$plan = Get-Content $PlanPath -Raw | ConvertFrom-Json
$operator = "$env:USERDOMAIN\$env:USERNAME"
if ($Apply -and -not (Test-AdminAccountName $env:USERNAME)) {
    throw "Run -Apply from your adm- account, not $operator."
}
$log = [System.Collections.Generic.List[object]]::new()

function Write-Audit($action, $result, $detail = '') {
    $rec = New-AuditRecord -Operator $operator -Ticket $Ticket -Action $action -Result $result -Detail $detail
    $log.Add($rec)
    $color = @{ Applied = 'Green'; WhatIf = 'Cyan'; Blocked = 'Yellow'; Failed = 'Red' }[$result]
    Write-Host ("{0,-8} {1,-8} {2,-16} {3}" -f $result, $action.action, $action.sam, $detail) -ForegroundColor $color
}

foreach ($a in $plan.actions) {
    $user = Get-ADUser -Filter "SamAccountName -eq '$($a.sam)'" -Properties MemberOf, info -ErrorAction SilentlyContinue
    $dn = if ($user) { $user.DistinguishedName } else { '' }
    $check = Test-PlanAction -Action $a -CurrentDN $dn -StaffOU $cfg.StaffOU -PrivilegedGroups $cfg.PrivilegedGroups
    if (-not $check.Allowed) { Write-Audit $a 'Blocked' $check.Why; continue }

    # Plan OUs are relative to the domain (e.g. OU=Nursing,OU=Staff,OU=Lakeside)
    $targetOU = if ($a.target_ou) { "$($a.target_ou),$($cfg.DomainDN)" } else { '' }
    if (-not $Apply) { Write-Audit $a 'WhatIf' "would $($a.action.ToLower()) $(if ($targetOU) { "-> $targetOU" })"; continue }

    try {
        switch ($a.action) {
            'CREATE' {
                $first, $last = $a.name -split ' ', 2
                $pw = ConvertTo-SecureString (New-TempPassword) -AsPlainText -Force
                New-ADUser -SamAccountName $a.sam -Name $a.name -GivenName $first -Surname $last `
                    -UserPrincipalName "$($a.sam)@$($cfg.UpnSuffix)" -EmployeeID $a.employee_id `
                    -Department $a.department -Path $targetOU -AccountPassword $pw `
                    -ChangePasswordAtLogon $true -Enabled $false `
                    -Description (ConvertTo-SafeReason "Start $($a.enable_on); $Ticket")
                foreach ($g in $a.groups_add) { Add-ADGroupMember -Identity $g -Members $a.sam }
                Write-Audit $a 'Applied' "created disabled; enable on $($a.enable_on)"
            }
            'MOVE' {
                foreach ($g in $a.groups_remove) { Remove-ADGroupMember -Identity $g -Members $a.sam -Confirm:$false }
                foreach ($g in $a.groups_add) { Add-ADGroupMember -Identity $g -Members $a.sam }
                Set-ADUser $user -Department $a.department
                Move-ADObject $user -TargetPath $targetOU
                Write-Audit $a 'Applied' "moved to $targetOU"
            }
            'DISABLE' {
                $prior = @($user.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ';'
                Disable-ADAccount $user
                Set-ADUser $user -Replace @{ info = (ConvertTo-SafeReason "Disabled $(Get-Date -f yyyy-MM-dd) $Ticket; prior groups: $prior" 1000) }
                foreach ($g in $user.MemberOf) { Remove-ADGroupMember -Identity $g -Members $user -Confirm:$false }
                Move-ADObject $user -TargetPath "$($cfg.DisabledOU),$($cfg.DomainDN)"
                Write-Audit $a 'Applied' 'disabled; groups removed'
            }
            'REVOKE' {
                foreach ($g in $a.groups_remove) { Remove-ADGroupMember -Identity $g -Members $a.sam -Confirm:$false }
                Write-Audit $a 'Applied' 'access review revocation'
            }
        }
    } catch {
        Write-Audit $a 'Failed' $_.Exception.Message
    }
}

if ($log.Count) { Write-IgpAudit -Record $log.ToArray() -LogDir $LogDir }
$summary = $log | Group-Object Result | ForEach-Object { "$($_.Name): $($_.Count)" }
Write-Host "`n$($summary -join '  ')  ->  $LogDir"
