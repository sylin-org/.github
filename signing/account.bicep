// Deploy only in rg-sylin-signing after price confirmation and explicit purchase approval.
resource account 'Microsoft.CodeSigning/codeSigningAccounts@2025-10-13' = {
  name: 'sylin-signing'
  location: 'eastus'
  properties: {
    sku: { name: 'Basic' }
  }
}

output signingAccountId string = account.id
