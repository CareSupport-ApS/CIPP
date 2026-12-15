BeforeAll {
    $Public = "$PSScriptRoot/../../Modules/CIPPCore/Public"
    . "$Public/Resolve-CIPPAppleProfilePayload.ps1"
    function Get-CIPPTextReplacement {
        param($Text, $TenantFilter)
        $Text.Replace('%UniFiOrgDomain%', "$TenantFilter.ui.com").Replace('%tenantname%', 'A & <B>').Replace('%tenantid%', $TenantFilter)
    }
    function New-ApplePolicy($Xml, $Type = 'macOSCustomAppConfiguration') {
        $Field = if ($Type -eq 'macOSCustomAppConfiguration') { 'configurationXml' } else { 'payload' }
        [pscustomobject]@{ '@odata.type' = "#microsoft.graph.$Type"; $Field = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Xml)) }
    }
}

Describe 'Apple profile variables' {
    It 'renders preference pairs independently for <_> and is stable on repeat' -ForEach @('one', 'two') {
        $Tenant = $_
        $Policy = New-ApplePolicy '<key>OrgDomain</key><string>%UniFiOrgDomain%</string>'
        Resolve-CIPPAppleProfilePayload -Policy $Policy -TenantFilter $Tenant
        $First = $Policy.configurationXml
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($First)) | Should -BeExactly "<key>OrgDomain</key><string>$Tenant.ui.com</string>"
        Resolve-CIPPAppleProfilePayload -Policy $Policy -TenantFilter $Tenant
        $Policy.configurationXml | Should -BeExactly $First
    }

    It 'escapes only string values in <_>' -ForEach @('iosCustomConfiguration', 'macOSCustomConfiguration') {
        $Policy = New-ApplePolicy '<!DOCTYPE plist SYSTEM "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist><dict><key>%tenantid%</key><string>%tenantname%/%tenantid%/%short_name%/%C3%A5</string></dict></plist>' $_
        Resolve-CIPPAppleProfilePayload -Policy $Policy -TenantFilter one
        [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Policy.payload)) | Should -Match '<key>%tenantid%</key><string>A &amp; &lt;B&gt;/one/%short_name%/%C3%A5</string>'
    }

    It 'passes opaque and static data through unchanged' -ForEach @('bplist00%tenantid%', '0CMS%tenantid%', '<dict><string>fixed</string></dict>', '<dict><string>%short_name%</string></dict>') {
        $Policy = New-ApplePolicy $_
        $Before = $Policy.configurationXml
        Resolve-CIPPAppleProfilePayload -Policy $Policy -TenantFilter one
        $Policy.configurationXml | Should -BeExactly $Before
    }

    It 'blocks unresolved tokens, malformed XML and inline DTDs' -ForEach @('<dict><string>%missing%</string></dict>', '<dict>%tenantid%', '<!DOCTYPE plist [<!ENTITY x "x">]><plist>%tenantid%</plist>') {
        $Policy = New-ApplePolicy $_
        { Resolve-CIPPAppleProfilePayload -Policy $Policy -TenantFilter one } | Should -Throw -ExpectedMessage '*Apple profile*'
    }
}
