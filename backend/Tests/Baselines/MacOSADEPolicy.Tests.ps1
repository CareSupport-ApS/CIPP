BeforeAll {
    $Backend = "$PSScriptRoot/../.."
    $Definition = Get-Content "$Backend/Config/BaselineStandards/Intune Standards/MacOSADEPolicy.json" -Raw | ConvertFrom-Json
    . "$Backend/Modules/CIPPBaselines/Public/PrepareHooks/$($Definition.prepare).ps1"
    . "$Backend/Modules/CIPPBaselines/Public/Executors/Invoke-CIPPBaseline$($Definition.remediate.executor).ps1"

    function Get-CIPPIntuneTemplateForTenant { param($TemplateGuid, $TenantFilter) }
    function Select-CIPPIntuneAvailableSetting { param($Policy, $TenantFilter, [switch]$ThrowOnMissingRequired) }
    function New-GraphGetRequest { [CmdletBinding()] param($uri, $tenantid) }
    function New-GraphPOSTRequest { [CmdletBinding()] param($uri, $tenantid, $type, $body) }
}

Describe 'macOS ADE enrollment policy' {
    BeforeEach {
        $Vars = @{ intuneTemplate = @{ value = 'saved' } }
        $Item = @{ Variables = $Vars }
        $Policy = [pscustomobject]@{
            name = 'Mac setup'
            platforms = 'macOS'
            technologies = 'enrollment'
            creationSource = 'DepTokenId_target'
            templateReference = @{ templateId = '2e29557d-70fc-405a-8082-d1e5b6be2b8c_1' }
            settings = @(@{ settingInstance = @{ settingDefinitionId = 'ade_setupassistant_appstore' } })
            roleScopeTagIds = @('source')
            id = 'source'
        }
        $Live = $Policy.PSObject.Copy()
        $Live.id = 'destination'
        $Live.roleScopeTagIds = @('42')
        $Rows = @($Live)
        Mock Get-CIPPIntuneTemplateForTenant {
            if ($TemplateGuid -ne 'saved') { throw 'Unexpected template' }
            @{ Object = $Policy; TemplateType = 'Catalog' }
        }
        Mock Select-CIPPIntuneAvailableSetting {
            if (!$ThrowOnMissingRequired) { throw 'Required settings must be validated' }
            $Policy
        }
        Mock New-GraphGetRequest {
            switch -Wildcard ($uri) {
                '*/depOnboardingSettings' { @{ id = 'target' } }
                '*/configurationPolicies' { $Rows }
                '*/configurationPolicies/destination/settings' { @{ settingInstance = @{ settingDefinitionId = 'old' } } }
                default { throw "Unexpected read $uri" }
            }
        }
        Mock New-GraphPOSTRequest {}
    }

    It 'reports missing and creates only under the selected token despite a same-name policy elsewhere' {
        $Live.creationSource = 'DepTokenId_other'
        $State = Get-CIPPBaselineMacOSADEPolicyState $Item tenant
        $State.Current.policyPresent | Should -BeFalse
        $State.Expected.policyPresent | Should -BeTrue
        Should -Invoke New-GraphPOSTRequest -Times 0
        Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant
        Should -Invoke New-GraphPOSTRequest -Exactly -Times 1 -ParameterFilter {
            $Payload = $body | ConvertFrom-Json
            $type -eq 'POST' -and $uri -like '*/configurationPolicies' -and $tenantid -eq 'tenant' -and
            $Payload.creationSource -eq 'DepTokenId_target' -and !$Payload.id -and !$Payload.roleScopeTagIds.Count -and
            $Payload.settings.Count -eq 1
        }
    }

    It 'compares live settings and updates by tenant policy ID with local tags' {
        $State = Get-CIPPBaselineMacOSADEPolicyState $Item tenant
        $State.CompareType | Should -Be Catalog
        $State.Current.settings[0].settingInstance.settingDefinitionId | Should -Be old
        $State.Expected.settings[0].settingInstance.settingDefinitionId | Should -Be ade_setupassistant_appstore
        Should -Invoke New-GraphPOSTRequest -Times 0
        Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant
        Should -Invoke New-GraphPOSTRequest -Exactly -Times 1 -ParameterFilter {
            $Payload = $body | ConvertFrom-Json
            $type -eq 'PUT' -and $uri -like '*/configurationPolicies/destination' -and
            $Payload.roleScopeTagIds[0] -eq '42' -and $Payload.creationSource -eq 'DepTokenId_target'
        }
    }

    It 'blocks a missing tenant token' {
        $Policy.creationSource = 'DepTokenId_%ADETokenId%'
        { Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant } | Should -Throw '*Set ADETokenId*'
        Should -Invoke New-GraphPOSTRequest -Times 0
    }

    It 'blocks another platform' {
        $Policy.platforms = 'iOS'
        { Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant } | Should -Throw '*Select a saved*'
        Should -Invoke New-GraphPOSTRequest -Times 0
    }

    It 'blocks duplicate identities' {
        $Rows = @($Live, $Live)
        { Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant } | Should -Throw '*Multiple macOS*'
        Should -Invoke New-GraphPOSTRequest -Times 0
    }

    It 'never treats a failed inventory read as a missing policy' {
        Mock New-GraphGetRequest { throw 'Read failed' } -ParameterFilter { $uri -like '*/configurationPolicies' }
        { Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant } | Should -Throw '*Read failed*'
        Should -Invoke New-GraphPOSTRequest -Times 0
    }
}
