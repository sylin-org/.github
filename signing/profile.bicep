// Phase two. The portal must have approved the individual Public identity.
@secure()
param validationId string

resource account 'Microsoft.CodeSigning/codeSigningAccounts@2025-10-13' existing = {
  name: 'sylin-signing'
}

resource profile 'Microsoft.CodeSigning/codeSigningAccounts/certificateProfiles@2025-10-13' = {
  parent: account
  name: 'sylin-public'
  properties: {
    identityValidationId: validationId
    profileType: 'PublicTrust'
    includeStreetAddress: false
    includePostalCode: false
  }
}

output profileId string = profile.id
