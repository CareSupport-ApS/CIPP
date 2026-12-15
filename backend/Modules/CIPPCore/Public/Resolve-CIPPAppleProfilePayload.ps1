function Resolve-CIPPAppleProfilePayload {
    # Operate on a freshly parsed Intune policy. Never rewrite the stored template.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Policy,
        [Parameter(Mandatory)][string]$TenantFilter
    )

    $Field = switch ($Policy.'@odata.type') {
        '#microsoft.graph.macOSCustomConfiguration' { 'payload' }
        '#microsoft.graph.iosCustomConfiguration' { 'payload' }
        '#microsoft.graph.macOSCustomAppConfiguration' { 'configurationXml' }
        default { return }
    }
    if (-not $Policy.$Field) { return }
    $Utf8 = [Text.UTF8Encoding]::new($false, $true)
    try { $Bytes = [Convert]::FromBase64String($Policy.$Field) } catch { throw 'Invalid Apple profile Base64.' }
    try { $Xml = $Utf8.GetString($Bytes).TrimStart([char]0xFEFF) } catch { return }
    # Signed CMS and binary plists stay opaque. Intune also accepts bare preference pairs.
    if (-not $Xml.Contains('%') -or $Xml -notmatch '^\s*<') { return }
    $Fragment = $Field -eq 'configurationXml' -and $Xml -match '^\s*<key>'
    if ($Fragment) { $Xml = "<dict>$Xml</dict>" }

    # Allow Apple's plist DOCTYPE without fetching it or processing custom entities.
    if ($Xml -match '<!DOCTYPE[^>]*\[') { throw 'Inline Apple profile DTDs are unsupported.' }
    $Doc = [Xml.XmlDocument]::new()
    $Doc.XmlResolver = $null
    $Doc.PreserveWhitespace = $true
    try { $Doc.LoadXml($Xml) } catch { throw 'Invalid Apple profile XML.' }
    if ($Doc.DocumentElement.Name -notin 'plist', 'dict') { throw 'Expected an Apple property list.' }

    $Values = @{}
    $Tokens = [regex]'%(?![a-fA-F][a-fA-F0-9]%[a-fA-F0-9]{2})[a-zA-Z_][a-zA-Z0-9_.()-]*%'
    foreach ($Node in $Doc.SelectNodes('//string[not(*) and contains(., "%")]')) {
        $Text = $Node.InnerText
        foreach ($Match in $Tokens.Matches($Text)) {
            $Token = $Match.Value
            if ($Token -in '%short_name%', '%long_name%', '%email%', '%username%', '%uuid%', '%serial%', '%computername%', '%hardwareuuid%', '%MACAddress%', '%localhostname%') { continue }
            if (-not $Values.ContainsKey($Token)) {
                $Value = Get-CIPPTextReplacement -TenantFilter $TenantFilter -Text $Token
                if ([string]::IsNullOrWhiteSpace($Value) -or $Tokens.IsMatch($Value)) { throw "Unresolved Apple profile variable $Token." }
                $Values[$Token] = $Value
            }
            $Text = $Text.Replace($Token, $Values[$Token])
        }
        if ($Text -cne $Node.InnerText) { $Node.InnerText = [Xml.XmlConvert]::VerifyXmlChars($Text) }
    }
    if (-not $Values.Count) { return }
    $Result = if ($Fragment) { $Doc.DocumentElement.InnerXml } else { $Doc.OuterXml }
    $Policy.$Field = [Convert]::ToBase64String($Utf8.GetBytes($Result))
}
