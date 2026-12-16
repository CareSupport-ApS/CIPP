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
    $null = New-GraphPOSTRequest -uri $Uri -tenantid $TenantFilter -type $Method -body $Body -ErrorAction Stop
}
