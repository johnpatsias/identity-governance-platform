@{
    # Lab values from the shared clinic spec; change for your domain
    DomainDN         = 'DC=lakeside,DC=lab'
    UpnSuffix        = 'lakeside.lab'
    StaffOU          = 'OU=Staff,OU=Lakeside,DC=lakeside,DC=lab'
    DisabledOU       = 'OU=Disabled,OU=Lakeside'          # relative to DomainDN
    PrivilegedGroups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
                         'Backup Operators', 'GG-Priv-BreakGlass', 'GG-Priv-SQLAdmin')
}
