// Activate only reviewed callers after checking the actual certificate subject and EKU.
@minLength(40)
@maxLength(40)
param workflowCommit string

@description('GUID from the built-in Artifact Signing Certificate Profile Signer role definition.')
param signerRoleId string

type project = 'suzu' | 's2' | 'koi' | 'ghostlight'
param enable project[]

var repositories = {
  suzu: { id: '1349183923', immutable: true }
  s2: { id: '1504047347', immutable: true }
  koi: { id: '1152383917', immutable: false }
  ghostlight: { id: '1286155028', immutable: false }
}
var owner = '226897664'
var workflow = 'sylin-org/.github/.github/workflows/sign-windows.yml@${workflowCommit}'
var bindings = [for name in enable: {
  name: name
  id: repositories[name].id
  prefix: repositories[name].immutable ? 'repo:sylin-org@${owner}/${name}@${repositories[name].id}' : 'repo:sylin-org/${name}'
}]

resource profile 'Microsoft.CodeSigning/codeSigningAccounts/certificateProfiles@2025-10-13' existing = {
  name: 'sylin-signing/sylin-public'
}
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: 'sylin-github-signing'
  location: 'eastus'
}

// Serialize writes to one identity. Do not customize the OIDC subject used by registry jobs.
@batchSize(1)
resource federation 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials@2025-01-31-preview' = [for repo in bindings: {
  parent: identity
  name: 'github-${repo.name}'
  properties: {
    issuer: 'https://token.actions.githubusercontent.com'
    audiences: [ 'api://AzureADTokenExchange' ]
    claimsMatchingExpression: {
      languageVersion: 1
      value: 'claims[\'sub\'] eq \'${repo.prefix}:environment:windows-signing\' and claims[\'repository_id\'] eq \'${repo.id}\' and claims[\'repository_owner_id\'] eq \'${owner}\' and claims[\'job_workflow_ref\'] eq \'${workflow}\''
    }
  }
}]

resource grant 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(profile.id, identity.id, signerRoleId)
  scope: profile
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', signerRoleId)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

output clientId string = identity.properties.clientId
