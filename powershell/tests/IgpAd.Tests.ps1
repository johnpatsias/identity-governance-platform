#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
# Pure-function tests: no Active Directory needed. Run: Invoke-Pester .\powershell\tests

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\IgpAd.psm1') -Force
    $staff = 'OU=Staff,OU=Lakeside,DC=lakeside,DC=lab'
    $priv = 'Domain Admins', 'GG-Priv-SQLAdmin', 'GG-Priv-BreakGlass'
    function New-Act($action, $sam, $add = @(), $remove = @()) {
        [pscustomobject]@{ action = $action; sam = $sam; reason = 'test'; groups_add = $add; groups_remove = $remove }
    }
}

Describe 'Test-InStaffOU' {
    It 'accepts accounts under the staff OU' {
        Test-InStaffOU "CN=Ana Diaz,OU=Nursing,$staff" $staff | Should -BeTrue
    }
    It 'rejects look-alike OUs and other trees' {
        Test-InStaffOU 'CN=X,OU=Staff-Old,OU=Lakeside,DC=lakeside,DC=lab' $staff | Should -BeFalse
        Test-InStaffOU 'CN=adm-x,OU=Admins,OU=IT,OU=Lakeside,DC=lakeside,DC=lab' $staff | Should -BeFalse
        Test-InStaffOU '' $staff | Should -BeFalse
    }
}

Describe 'ConvertTo-SafeReason' {
    It 'flattens lines and neutralises spreadsheet formulas' {
        ConvertTo-SafeReason "=HYPERLINK(`"x`")`r`nnext" | Should -Be "'=HYPERLINK(`"x`") next"
    }
    It 'caps the length' { (ConvertTo-SafeReason ('a' * 500)).Length | Should -Be 200 }
}

Describe 'Test-PlanAction guardrails' {
    It 'never grants a privileged group' {
        $r = Test-PlanAction (New-Act 'MOVE' 'ana.diaz' @('Domain Admins')) "CN=A,OU=Billing,$staff" $staff $priv
        $r.Allowed | Should -BeFalse
        $r.Why | Should -Match 'privileged'
    }
    It 'never executes REVIEW items' {
        (Test-PlanAction (New-Act 'REVIEW' 'frontdesk') "CN=F,OU=FrontDesk,$staff" $staff $priv).Allowed | Should -BeFalse
    }
    It 'blocks accounts outside the staff OU' {
        (Test-PlanAction (New-Act 'DISABLE' 'svc-backup') 'CN=B,OU=ServiceAccounts,OU=Lakeside,DC=lakeside,DC=lab' $staff $priv).Allowed |
            Should -BeFalse
    }
    It 'lets an adm- account be disabled but not changed otherwise' {
        $dn = 'CN=A,OU=Admins,OU=IT,OU=Lakeside,DC=lakeside,DC=lab'
        (Test-PlanAction (New-Act 'DISABLE' 'adm-ana.diaz') $dn $staff $priv).Allowed | Should -BeTrue
        (Test-PlanAction (New-Act 'REVOKE' 'adm-ana.diaz' @() @('Domain Admins')) $dn $staff $priv).Allowed | Should -BeFalse
    }
    It 'rejects malformed account names' {
        (Test-PlanAction (New-Act 'DISABLE' "x'; Remove-ADUser") "CN=A,$staff" $staff $priv).Allowed | Should -BeFalse
    }
    It 'refuses to create an account that exists' {
        (Test-PlanAction (New-Act 'CREATE' 'ana.diaz') "CN=A,OU=Nursing,$staff" $staff $priv).Allowed | Should -BeFalse
        (Test-PlanAction (New-Act 'CREATE' 'ana.diaz') '' $staff $priv).Allowed | Should -BeTrue
    }
}

Describe 'New-TempPassword' {
    It 'has every character class and the right length' {
        1..50 | ForEach-Object {
            $p = New-TempPassword
            $p.Length | Should -Be 20
            $p | Should -MatchExactly '[A-Z]'
            $p | Should -MatchExactly '[a-z]'
            $p | Should -Match '[2-9]'
            $p | Should -Match '[!#%+=?@]'
        }
    }
    It 'does not repeat' { (1..200 | ForEach-Object { New-TempPassword } | Sort-Object -Unique).Count | Should -Be 200 }
}

Describe 'Audit log' {
    It 'writes the Wazuh JSON shape' {
        $rec = New-AuditRecord -Operator 'LAKESIDE\adm-x' -Ticket 'INC-0001' -Result Applied `
            -Action (New-Act 'DISABLE' 'maria.lopez' @() @('GG-Role-FrontDesk'))
        $j = ConvertTo-IgpAuditJson $rec | ConvertFrom-Json
        $j.igp.account | Should -Be 'maria.lopez'
        $j.igp.result | Should -Be 'Applied'
        @($j.igp.groups_removed) | Should -Be @('GG-Role-FrontDesk')
        @($j.igp.groups_added).Count | Should -Be 0
    }
    It 'appends one JSON object per line' {
        $dir = Join-Path $TestDrive 'logs'
        $rec = New-AuditRecord -Operator 'o' -Ticket 'CHG-1' -Result WhatIf -Action (New-Act 'MOVE' 'a.b')
        Write-IgpAudit -Record $rec -LogDir $dir
        Write-IgpAudit -Record $rec -LogDir $dir
        $lines = Get-Content (Join-Path $dir 'igp_audit.jsonl')
        $lines.Count | Should -Be 2
        $lines | ForEach-Object { { $_ | ConvertFrom-Json } | Should -Not -Throw }
    }
}

Describe 'ConvertFrom-SecurityEvent' {
    It 'maps group-change events to group + member' {
        $xml = @'
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System><EventID>4728</EventID><EventRecordID>99</EventRecordID><Computer>DC01.lakeside.lab</Computer>
    <TimeCreated SystemTime="2026-11-28T07:14:00.000Z"/></System>
  <EventData><Data Name="MemberName">CN=Hugo Torres,OU=Billing,OU=Staff,OU=Lakeside,DC=lakeside,DC=lab</Data>
    <Data Name="MemberSid">S-1-5-21-1-2-3-1105</Data><Data Name="TargetUserName">Domain Admins</Data>
    <Data Name="SubjectUserName">wendy.zamora</Data></EventData>
</Event>
'@
        $row = ConvertFrom-SecurityEvent -EventXml $xml -ResolveSid { param($s) 'hugo.torres' }
        $row.EventID | Should -Be 4728
        $row.GroupName | Should -Be 'Domain Admins'
        $row.TargetUserName | Should -Be 'hugo.torres'
        $row.SubjectUserName | Should -Be 'wendy.zamora'
    }
    It 'falls back to the CN when the SID cannot be resolved' {
        $xml = '<Event><System><EventID>4729</EventID><EventRecordID>1</EventRecordID><Computer>DC01</Computer><TimeCreated SystemTime="2026-11-28T07:14:00Z"/></System><EventData><Data Name="MemberName">CN=Ana Diaz,OU=Staff</Data><Data Name="MemberSid">S-1</Data><Data Name="TargetUserName">GG-Role-Nurse</Data><Data Name="SubjectUserName">adm-x</Data></EventData></Event>'
        (ConvertFrom-SecurityEvent -EventXml $xml).TargetUserName | Should -Be 'Ana Diaz'
    }
}
