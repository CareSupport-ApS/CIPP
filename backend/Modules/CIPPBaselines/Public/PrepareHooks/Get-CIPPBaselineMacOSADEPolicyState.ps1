function Get-CIPPBaselineMacOSADEPolicyState {
    <#
    .SYNOPSIS
        Compare a saved macOS ADE policy against the selected tenant token.
    .FUNCTIONALITY
        Internal
    #>
    [CmdletBinding()]
    param($Item, $TenantFilter)

    $Ref = $Item.Variables.intuneTemplate
    $Template = Get-CIPPIntuneTemplateForTenant -TemplateGuid ($Ref.value ?? $Ref) -TenantFilter $TenantFilter
    $Policy = $Template.Object
    # Microsoft's ECv2 macOS template. Never accept a generic Catalog or iOS policy.
    if ($Template.TemplateType -ne 'Catalog' -or $Policy.platforms -ne 'macOS' -or
        $Policy.technologies -ne 'enrollment' -or $Policy.templateReference.templateId -ne '2e29557d-70fc-405a-8082-d1e5b6be2b8c_1' -or
        [string]::IsNullOrWhiteSpace($Policy.name) -or -not $Policy.settings) {
        throw 'Select a saved macOS ADE enrollment policy with settings.'
    }

    $Root = 'https://graph.microsoft.com/beta/deviceManagement'
    $Tokens = @(New-GraphGetRequest -uri "$Root/depOnboardingSettings" -tenantid $TenantFilter -ErrorAction Stop)
    $Selected = @($Tokens | Where-Object { $_.id -and "DepTokenId_$($_.id)" -eq $Policy.creationSource })
    if ($Selected.Count -ne 1) {
        throw 'Set ADETokenId to an existing Apple enrollment token ID for this tenant.'
    }

    $Policies = @(New-GraphGetRequest -uri "$Root/configurationPolicies" -tenantid $TenantFilter -ErrorAction Stop)
    $Found = @($Policies | Where-Object {
            $_.name -eq $Policy.name -and $_.creationSource -eq $Policy.creationSource -and
            $_.platforms -eq 'macOS' -and $_.technologies -eq 'enrollment'
        })
    if ($Found.Count -gt 1) { throw 'Multiple macOS enrollment policies match this name and token.' }
    if (!$Found.Count) {
        return @{
            Expected = [pscustomobject]@{ policyPresent = $true }
            Current  = [pscustomobject]@{ policyPresent = $false }
            Policy   = $Policy
        }
    }

    $Existing = $Found[0]
    if (!$Existing.id -or $Existing.templateReference.templateId -ne $Policy.templateReference.templateId) {
        throw 'Cannot safely update this enrollment policy. Check its ID and template version.'
    }
    $Settings = @(New-GraphGetRequest -uri "$Root/configurationPolicies/$($Existing.id)/settings" -tenantid $TenantFilter -ErrorAction Stop)
    if (!$Settings.Count) { throw 'Could not read the existing enrollment policy settings.' }
    @{
        Expected    = [pscustomobject]@{ settings = $Policy.settings; description = [string]$Policy.description }
        Current     = [pscustomobject]@{ settings = $Settings; description = [string]$Existing.description }
        CompareType = 'Catalog'
        StrictCompare = @('description')
        Existing    = $Existing
        Policy      = $Policy
    }
}
