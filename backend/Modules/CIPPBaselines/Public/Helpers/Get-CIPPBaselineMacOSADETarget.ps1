function Get-CIPPBaselineMacOSADETarget {
    <#
    .SYNOPSIS
        Resolve the token's ECv2 mirror and read the managed enrollment targets.
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param($TenantFilter, $TokenUri, $PolicyId, $PolicyName, $Options)

    # Graph exposes enrollment actions on the mirrored profile, not the Catalog ID.
    # Require the token, platform, name and ID suffix together. Never use a legacy profile.
    if (!$PolicyId) { throw 'No configuration policy ID returned for ADE targeting.' }
    $Profiles = @(New-GraphGetRequest -uri "$TokenUri/enrollmentProfiles" -tenantid $TenantFilter -ErrorAction Stop)
    $MatchesFound = @($Profiles | Where-Object {
            $_.'@odata.type' -eq '#microsoft.graph.depMacOSEnrollmentProfile' -and
            $_.displayName -eq $PolicyName -and $_.id -like 'ECV2_*' -and
            ($_.id -split '_')[-1] -eq $PolicyId
        })
    if ($MatchesFound.Count -gt 1) { throw 'Multiple ECv2 mirrors matched the macOS policy.' }
    if (!$MatchesFound.Count) { return $null }
    $Mirror = $MatchesFound[0]
    $Target = @{
        Uri     = "$TokenUri/enrollmentProfiles/$([uri]::EscapeDataString($Mirror.id))"
        Serials = @()
    }
    if ("$($Options.setDefault)" -eq 'true') {
        if ($Mirror.isDefault -isnot [bool]) { throw 'Missing macOS default status on the ECv2 mirror.' }
        $Target.IsDefault = $Mirror.isDefault
    }
    if ("$($Options.assignMacs)" -eq 'true') {
        $Devices = New-GraphGetRequest -uri "$TokenUri/importedAppleDeviceIdentities" -tenantid $TenantFilter -ErrorAction Stop
        $Pending = foreach ($Device in $Devices) {
            if ($Device.isDeleted -eq $true -or $Device.platform -ne 'macOS') { continue }
            if ($null -eq $Device.PSObject.Properties['requestedEnrollmentProfileId']) {
                throw 'Missing requested enrollment profile information for an imported Mac.'
            }
            $Assigned = [string]$Device.requestedEnrollmentProfileId
            if ($Assigned -eq $Mirror.id -or $Assigned -eq $PolicyId -or
                ($Assigned -like 'ECV2_*' -and ($Assigned -split '_')[-1] -eq $PolicyId)) { continue }
            if ([string]::IsNullOrWhiteSpace($Device.serialNumber)) { throw 'An imported Mac has no serial number.' }
            $Device.serialNumber
        }
        $Target.Serials = @($Pending | Sort-Object -Unique)
    }
    $Target
}
