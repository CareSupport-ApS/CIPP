BeforeAll {
    $Backend = "$PSScriptRoot/../.."
    $Definition = Get-Content "$Backend/Config/BaselineStandards/Intune Standards/MacOSADEPolicy.json" -Raw | ConvertFrom-Json
    . "$Backend/Modules/CIPPBaselines/Public/PrepareHooks/$($Definition.prepare).ps1"
    . "$Backend/Modules/CIPPBaselines/Public/Executors/Invoke-CIPPBaseline$($Definition.remediate.executor).ps1"

    . "$Backend/Modules/CIPPBaselines/Public/Helpers/Get-CIPPBaselineMacOSADETarget.ps1"
    . "$Backend/Modules/CIPPCore/Public/Compare-CIPPIntuneObject.ps1"
    function Get-CIPPIntuneDefinitionIndex { @{} }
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
            settings = @(@{ settingInstance = @{ settingDefinitionId = 'ade_setupassistant_appstore'; choiceSettingValue = @{ value = 'ade_setupassistant_appstore_hide' } } })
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
                '*/configurationPolicies/destination/settings' { @{ settingInstance = @{ settingDefinitionId = 'old'; choiceSettingValue = @{ value = 'old_show' } } } }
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

    Context 'ECv2 token targeting' {
        BeforeEach {
            $Vars.assignMacs = $true
            $Vars.setDefault = $true
            $Mirror = [pscustomobject]@{
                '@odata.type' = '#microsoft.graph.depMacOSEnrollmentProfile'
                displayName = 'Mac setup'
                id = 'ECV2_destination'
                isDefault = $false
            }
            $Devices = @(
                [pscustomobject]@{ platform = 'macOS'; serialNumber = 'A'; requestedEnrollmentProfileId = 'legacy' }
                [pscustomobject]@{ platform = 'macOS'; serialNumber = 'B'; requestedEnrollmentProfileId = $null }
                [pscustomobject]@{ platform = 'macOS'; serialNumber = 'C'; requestedEnrollmentProfileId = 'ECV2_destination' }
                [pscustomobject]@{ platform = 'macOS'; serialNumber = 'D'; isDeleted = $true }
                [pscustomobject]@{ platform = 'ios'; serialNumber = 'E' }
            )
            Mock Start-Sleep {}
            Mock New-GraphGetRequest { $Policy.settings } -ParameterFilter { $uri -like '*/destination/settings' }
            Mock New-GraphGetRequest { $Mirror } -ParameterFilter { $uri -like '*/target/enrollmentProfiles' }
            Mock New-GraphGetRequest { $Devices } -ParameterFilter { $uri -like '*/target/importedAppleDeviceIdentities' }
            Mock New-GraphPOSTRequest {
                if ($uri -like '*/updateDeviceProfileAssignment') {
                    $Ids = ($body | ConvertFrom-Json).deviceIds
                    foreach ($Device in $Devices) {
                        if ($Device.serialNumber -in $Ids) { $Device.requestedEnrollmentProfileId = $Mirror.id }
                    }
                } elseif ($uri -like '*/setDefaultProfile') {
                    $Mirror.isDefault = $true
                } elseif ($uri -like '*/configurationPolicies') {
                    @{ id = 'destination' }
                } else { throw "Unexpected write $uri" }
            }
        }

        It 'reports only drift counts and default status without writes' {
            $State = Get-CIPPBaselineMacOSADEPolicyState $Item tenant
            $State.Current.unassignedMacs | Should -Be 2
            $State.Expected.unassignedMacs | Should -Be 0
            $State.Current.isDefault | Should -BeFalse
            $State.StrictCompare | Should -Contain 'isDefault'
            $State.StrictCompare | Should -Contain 'unassignedMacs'
            Should -Invoke New-GraphPOSTRequest -Times 0
        }

        It 'targets the token mirror, verifies both actions and leaves a second run clean' {
            Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant
            Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 2
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 1 -ParameterFilter {
                $uri -like '*/target/enrollmentProfiles/ECV2_destination/updateDeviceProfileAssignment' -and
                $type -eq 'POST' -and (($body | ConvertFrom-Json).deviceIds -join ',') -eq 'A,B'
            }
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 1 -ParameterFilter {
                $uri -like '*/target/enrollmentProfiles/ECV2_destination/setDefaultProfile' -and !$body -and $type -eq 'POST'
            }
        }

        It 'targets the policy returned by create' {
            $Rows = @()
            Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 3
            $Mirror.isDefault | Should -BeTrue
        }

        It 'leaves devices alone for default only' {
            $Vars.assignMacs = 'false'
            Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant
            Should -Invoke New-GraphGetRequest -Times 0 -ParameterFilter { $uri -like '*/importedAppleDeviceIdentities' }
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 1
        }

        It 'batches serials in groups of 100 without changing the default' {
            $Vars.setDefault = $false
            $Devices = @(1..101 | ForEach-Object {
                    [pscustomobject]@{ platform = 'macOS'; serialNumber = "Mac$_"; requestedEnrollmentProfileId = $null }
                })
            Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 2
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 1 -ParameterFilter { ($body | ConvertFrom-Json).deviceIds.Count -eq 100 }
            $Mirror.isDefault | Should -BeFalse
        }

        It 'rejects a same-name <id> profile' -ForEach @(@{ id = 'legacy_destination' }, @{ id = 'ECV2_other' }) {
            $Mirror.id = $id
            { Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant } | Should -Throw '*No matching*'
            Should -Invoke New-GraphPOSTRequest -Times 0
        }

        It 'does not claim success when Intune has yet to confirm' {
            Mock New-GraphPOSTRequest {}
            { Invoke-CIPPBaselineMacOSADEPolicy $Vars tenant } | Should -Throw '*not confirmed*'
            Should -Invoke New-GraphPOSTRequest -Exactly -Times 2
        }
    }
}
