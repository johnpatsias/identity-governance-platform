#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Read-only export of AD accounts and the Security log for the governance engine.

.DESCRIPTION
    Writes ad_export.csv and security_events.csv in the format igp/data.py reads.
    Makes no changes. Run on a domain controller (or with -Server) from an
    account that can read the Security log (Event Log Readers).

.EXAMPLE
    .\Export-IdentityData.ps1 -OutDir C:\igp\data -Days 90
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutDir,
    [int]$Days = 90,
    [string]$Server = $env:LOGONSERVER.TrimStart('\'),
    [string]$SearchBase = (Get-ADDomain).DistinguishedName
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'IgpAd.psm1') -Force
$null = New-Item -ItemType Directory -Force -Path $OutDir

function Format-Date($d) { if ($d) { ([datetime]$d).ToString('yyyy-MM-dd HH:mm') } else { '' } }

# ---- Accounts ----
$props = 'DisplayName', 'EmployeeID', 'Enabled', 'Department', 'Title', 'Manager', 'whenCreated',
         'LastLogonDate', 'PasswordLastSet', 'PasswordNeverExpires', 'MemberOf'
$users = Get-ADUser -Server $Server -SearchBase $SearchBase -Filter * -Properties $props
$users | ForEach-Object {
    [pscustomobject]@{
        SamAccountName       = $_.SamAccountName
        DisplayName          = $_.DisplayName
        EmployeeID           = $_.EmployeeID
        Enabled              = $_.Enabled
        Department           = $_.Department
        Title                = $_.Title
        Manager              = if ($_.Manager) { (Get-ADUser $_.Manager -Server $Server).SamAccountName } else { '' }
        DistinguishedName    = $_.DistinguishedName
        WhenCreated          = Format-Date $_.whenCreated
        # LastLogonDate is lastLogonTimestamp: replicated, up to ~14 days behind. Fine for a 90-day rule.
        LastLogonDate        = Format-Date $_.LastLogonDate
        PasswordLastSet      = Format-Date $_.PasswordLastSet
        PasswordNeverExpires = $_.PasswordNeverExpires
        MemberOf             = (@($_.MemberOf | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ';')
    }
} | Export-Csv (Join-Path $OutDir 'ad_export.csv') -NoTypeInformation -Encoding UTF8
Write-Host "Accounts: $(@($users).Count)"

# ---- Security events ----
# 4720 created, 4725 disabled, 4728/4729 global group add/remove,
# 4732/4733 domain local, 4756/4757 universal
$ids = 4720, 4725, 4728, 4729, 4732, 4733, 4756, 4757
$resolve = {
    param($sid)
    try { (Get-ADObject -Server $Server -Filter "objectSid -eq '$sid'" -Properties SamAccountName).SamAccountName } catch { $null }
}
$events = Get-WinEvent -ComputerName $Server -FilterHashtable @{ LogName = 'Security'; Id = $ids; StartTime = (Get-Date).AddDays(-$Days) } -ErrorAction SilentlyContinue
$rows = foreach ($e in @($events)) { ConvertFrom-SecurityEvent -EventXml ([xml]$e.ToXml()) -ResolveSid $resolve }
@($rows) | Sort-Object TimeCreated | Export-Csv (Join-Path $OutDir 'security_events.csv') -NoTypeInformation -Encoding UTF8
Write-Host "Events: $(@($rows).Count) over $Days days"
