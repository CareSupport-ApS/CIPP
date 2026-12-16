function Invoke-CIPPBaselineMacOSADEPolicy {
    <#
    .SYNOPSIS
        Create or replace a token-bound macOS enrollment policy using ECv2.
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param($Remediate, $TenantFilter, $Current)

    # Recheck the token and policy identity immediately before writing.
    $State = Get-CIPPBaselineMacOSADEPolicyState -Item @{ Variables = $Remediate } -TenantFilter $TenantFilter
    $PolicyId = $State.Existing.id
    $NeedsWrite = !$PolicyId -or $State.Expected.description -ne $State.Current.description -or
        @(Compare-CIPPIntuneObject -ReferenceObject $State.Expected -DifferenceObject $State.Current -CompareType Catalog | Where-Object { $_ }).Count -gt 0
    if ($NeedsWrite) {
        $Policy = Select-CIPPIntuneAvailableSetting -Policy $State.Policy -TenantFilter $TenantFilter -ThrowOnMissingRequired
        if (!$Policy.settings) { throw 'No deployable enrollment settings remain.' }

        $Uri = 'https://graph.microsoft.com/beta/deviceManagement/configurationPolicies'
        $Method = 'POST'
        $Tags = @()
        if ($State.Existing) {
            $Uri += "/$($State.Existing.id)"
            $Method = 'PUT'
            $Tags = @($State.Existing.roleScopeTagIds ?? @())
        }
        # Exclude source-tenant identifiers, scope tags and assignments from the export.
        $Body = @{
            name              = $Policy.name
            description       = [string]$Policy.description
            platforms         = 'macOS'
            technologies      = 'enrollment'
            creationSource    = $Policy.creationSource
            templateReference = @{ templateId = $Policy.templateReference.templateId }
            settings          = @($Policy.settings)
            roleScopeTagIds   = $Tags
        } | ConvertTo-Json -Depth 100 -Compress
        $Result = New-GraphPOSTRequest -uri $Uri -tenantid $TenantFilter -type $Method -body $Body -ErrorAction Stop
        if ($Method -eq 'POST') { $PolicyId = $Result.id }
    }

    if ("$($Remediate.assignMacs)" -ne 'true' -and "$($Remediate.setDefault)" -ne 'true') { return }
    $Lookup = @{
        TenantFilter = $TenantFilter
        TokenUri     = $State.TokenUri
        PolicyId     = $PolicyId
        PolicyName   = $State.Policy.name
        Options      = $Remediate
    }
    # Allow a newly created policy to appear on its token. Never guess a mirror ID.
    for ($Attempt = 0; $Attempt -lt 4; $Attempt++) {
        if ($Attempt) { Start-Sleep -Seconds 2 }
        $Target = Get-CIPPBaselineMacOSADETarget @Lookup
        if ($Target) { break }
    }
    if (!$Target) { throw 'ECv2 policy mirror not visible yet. Retry after Intune synchronization.' }

    for ($Offset = 0; $Offset -lt $Target.Serials.Count; $Offset += 100) {
        $Last = [Math]::Min($Offset + 99, $Target.Serials.Count - 1)
        $Batch = @{ deviceIds = @($Target.Serials[$Offset..$Last]) } | ConvertTo-Json -Compress
        $null = New-GraphPOSTRequest -uri "$($Target.Uri)/updateDeviceProfileAssignment" -tenantid $TenantFilter -type POST -body $Batch -ErrorAction Stop
    }
    if ($Target.IsDefault -eq $false) {
        $null = New-GraphPOSTRequest -uri "$($Target.Uri)/setDefaultProfile" -tenantid $TenantFilter -type POST -ErrorAction Stop
    }
    if (!$Target.Serials.Count -and $Target.IsDefault -ne $false) { return }

    # A 204 acknowledges submission. Confirm state before recording success.
    for ($Attempt = 0; $Attempt -lt 4; $Attempt++) {
        if ($Attempt) { Start-Sleep -Seconds 3 }
        $Observed = Get-CIPPBaselineMacOSADETarget @Lookup
        if ($Observed -and !$Observed.Serials.Count -and $Observed.IsDefault -ne $false) { return }
    }
    throw 'Intune has not confirmed all requested macOS ADE changes. Recheck before retrying.'
}
