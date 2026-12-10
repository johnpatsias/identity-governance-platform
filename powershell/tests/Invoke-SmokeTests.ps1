# Same checks as IgpAd.Tests.ps1 without needing Pester (pwsh -File tests/Invoke-SmokeTests.ps1)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot "..\IgpAd.psm1") -Force
$staff='OU=Staff,OU=Lakeside,DC=lakeside,DC=lab'; $priv='Domain Admins','GG-Priv-SQLAdmin'
function A($c,$m){ if(-not $c){ throw "FAIL: $m" } else { "ok  $m" } }
function N($a,$s,$add=@(),$rm=@()){ [pscustomobject]@{action=$a;sam=$s;reason='t';groups_add=$add;groups_remove=$rm} }
A (Test-InStaffOU "CN=A,OU=Nursing,$staff" $staff) 'staff ou'
A (-not (Test-InStaffOU 'CN=X,OU=Staff-Old,OU=Lakeside,DC=lakeside,DC=lab' $staff)) 'lookalike'
A ((ConvertTo-SafeReason "=HYPERLINK(`"x`")`r`nnext") -eq "'=HYPERLINK(`"x`") next") 'formula'
A (-not (Test-PlanAction (N 'MOVE' 'ana.diaz' @('Domain Admins')) "CN=A,OU=Billing,$staff" $staff $priv).Allowed) 'no priv grant'
A (-not (Test-PlanAction (N 'REVIEW' 'frontdesk') "CN=F,$staff" $staff $priv).Allowed) 'review blocked'
A (-not (Test-PlanAction (N 'DISABLE' 'svc-backup') 'CN=B,OU=ServiceAccounts,OU=Lakeside,DC=lakeside,DC=lab' $staff $priv).Allowed) 'outside staff'
$dn='CN=A,OU=Admins,OU=IT,OU=Lakeside,DC=lakeside,DC=lab'
A ((Test-PlanAction (N 'DISABLE' 'adm-ana.diaz') $dn $staff $priv).Allowed) 'adm disable'
A (-not (Test-PlanAction (N 'REVOKE' 'adm-ana.diaz' @() @('Domain Admins')) $dn $staff $priv).Allowed) 'adm revoke blocked'
A (-not (Test-PlanAction (N 'DISABLE' "x'; Remove-ADUser") "CN=A,$staff" $staff $priv).Allowed) 'bad name'
A ((Test-PlanAction (N 'CREATE' 'ana.diaz') '' $staff $priv).Allowed) 'create'
$ps = 1..200 | % { New-TempPassword }
A (($ps | Sort-Object -Unique).Count -eq 200) 'unique pw'
A (@($ps | ? { $_.Length -ne 20 -or $_ -cnotmatch '[A-Z]' -or $_ -cnotmatch '[a-z]' -or $_ -notmatch '[2-9]' -or $_ -notmatch '[!#%+=?@]' }).Count -eq 0) 'pw classes'
$rec = New-AuditRecord -Operator 'LAKESIDE\adm-x' -Ticket 'INC-0001' -Result Applied -Action (N 'DISABLE' 'maria.lopez' @() @('GG-Role-FrontDesk'))
$json = ConvertTo-IgpAuditJson $rec
$j = $json | ConvertFrom-Json
A ($j.igp.account -eq 'maria.lopez' -and @($j.igp.groups_removed)[0] -eq 'GG-Role-FrontDesk' -and @($j.igp.groups_added).Count -eq 0) 'json shape'
$d = Join-Path ([IO.Path]::GetTempPath()) ("igp"+(Get-Random)); Write-IgpAudit -Record $rec -LogDir $d; Write-IgpAudit -Record $rec -LogDir $d
A ((Get-Content "$d/igp_audit.jsonl").Count -eq 2) 'jsonl lines'
A ((Import-Csv "$d/jml_audit_log.csv").Count -eq 2) 'csv rows'
$xml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4728</EventID><EventRecordID>99</EventRecordID><Computer>DC01.lakeside.lab</Computer><TimeCreated SystemTime="2026-11-28T07:14:00.000Z"/></System><EventData><Data Name="MemberName">CN=Hugo Torres,OU=Billing,OU=Staff,OU=Lakeside,DC=lakeside,DC=lab</Data><Data Name="MemberSid">S-1-5-21-1-2-3-1105</Data><Data Name="TargetUserName">Domain Admins</Data><Data Name="SubjectUserName">wendy.zamora</Data></EventData></Event>
'@
$r = ConvertFrom-SecurityEvent -EventXml $xml -ResolveSid { param($s) 'hugo.torres' }
A ($r.GroupName -eq 'Domain Admins' -and $r.TargetUserName -eq 'hugo.torres' -and $r.EventID -eq 4728) 'event map'
$xml2='<Event><System><EventID>4729</EventID><EventRecordID>1</EventRecordID><Computer>DC01</Computer><TimeCreated SystemTime="2026-11-28T07:14:00Z"/></System><EventData><Data Name="MemberName">CN=Ana Diaz,OU=Staff</Data><Data Name="MemberSid">S-1</Data><Data Name="TargetUserName">GG-Role-Nurse</Data><Data Name="SubjectUserName">adm-x</Data></EventData></Event>'
A ((ConvertFrom-SecurityEvent -EventXml $xml2).TargetUserName -eq 'Ana Diaz') 'cn fallback'
# Parse-check all scripts
foreach ($f in Get-ChildItem (Join-Path $PSScriptRoot "..") -Recurse -Filter *.ps*1) {
  $e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName,[ref]$null,[ref]$e)
  A ($e.Count -eq 0) "parse $($f.Name) $($e -join ';')"
}
