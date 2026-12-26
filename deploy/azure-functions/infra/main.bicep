// ssh-casign on Azure Functions (Flex Consumption), with its CA keys in Key
// Vault and its state in Blob Storage. Everything authenticates with the
// function app's system-assigned managed identity: no keys, secrets or
// connection strings anywhere. See README.md next to this file.

targetScope = 'resourceGroup'

@description('Location for all resources. Flex Consumption is not offered in every region.')
param location string = resourceGroup().location

@description('Short prefix for resource names: lowercase letters and digits, at most 10 characters.')
@minLength(3)
@maxLength(10)
param namePrefix string = 'sshcasign'

@description('Application (client) ID of the Entra app registration that users sign in to (entra-app.sh).')
param entraClientId string

@description('server_id in the service configuration: the first part of every key ID.')
param serverId string = 'azure-trial'

@description('id of the signed trust statement; clients pin it.')
param trustId string = 'ssh-casign-azure-trial'

@description('Memory per instance in MB.')
@allowed([512, 2048, 4096])
param instanceMemoryMB int = 512

@description('Upper limit of instances the app scales out to.')
@minValue(1)
@maxValue(1000)
param maximumInstanceCount int = 10

@description('Days a vault stays recoverable after deletion (7 to 90). A trial vault is easier to clean up with 7.')
@minValue(7)
@maxValue(90)
param keyVaultSoftDeleteDays int = 7

@description('Purge protection on the vault. It cannot be turned off again; leave it off for a trial.')
param keyVaultPurgeProtection bool = false

@description('Days an entry of the issuance index (issued/) is kept, counted from issuance, whether its certificate is still valid or not. At least the longest max_validity in config.toml plus 7 days: an entry deleted earlier is no longer found by certificates and revoke --all/--where, and its owner can no longer revoke it by serial. deploy.sh checks this.')
@minValue(1)
param issuedRetentionDays int = 90

@description('Object ID of a user or group that may manage the CA keys (Key Vault Crypto Officer). Empty: nobody.')
param keyAdminPrincipalId string = ''

@description('Principal type of keyAdminPrincipalId.')
@allowed(['User', 'Group', 'ServicePrincipal'])
param keyAdminPrincipalType string = 'User'

var suffix = uniqueString(resourceGroup().id)
var storageName = take('${namePrefix}${suffix}', 24)
var vaultName = take('${namePrefix}-${suffix}', 24)
var appName = '${namePrefix}-${suffix}'
var packageContainer = 'app-package'
var storeContainer = 'ssh-casign'

// Built-in role definitions.
var roles = {
  storageBlobDataOwner: 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
  storageQueueDataContributor: '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
  storageTableDataContributor: '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
  monitoringMetricsPublisher: '3913510d-42f4-4e42-8a64-420c390055eb'
  keyVaultCryptoUser: '12338af0-0e69-4776-bea7-57ae8d297424'
  keyVaultCryptoOfficer: '14b46e9e-c2b7-41b4-b07b-48a6ebf60603'
}

// ---------------------------------------------------------------- storage

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    allowSharedKeyAccess: false
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
    supportsHttpsTrafficOnly: true
    defaultToOAuthAuthentication: true
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' = {
  parent: storage
  name: 'default'
}

// The deployed package (Flex Consumption reads it from here).
resource packageContainerResource 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: packageContainer
}

// The service's store: revocations.json and the issuance index (issued/).
resource storeContainerResource 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: storeContainer
}

resource lifecycle 'Microsoft.Storage/storageAccounts/managementPolicies@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    policy: {
      rules: [
        {
          name: 'expire-issuance-index'
          enabled: true
          type: 'Lifecycle'
          definition: {
            filters: {
              blobTypes: ['blockBlob']
              prefixMatch: ['${storeContainer}/issued/']
            }
            actions: {
              baseBlob: {
                delete: { daysAfterCreationGreaterThan: issuedRetentionDays }
              }
            }
          }
        }
      ]
    }
  }
}

// ---------------------------------------------------------------- monitoring

resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${appName}-logs'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: '${appName}-insights'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: logs.id
    DisableLocalAuth: true
  }
}

// ---------------------------------------------------------------- key vault

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    softDeleteRetentionInDays: keyVaultSoftDeleteDays
    enablePurgeProtection: keyVaultPurgeProtection ? true : null
  }
}

// ARM creates a key's first version only: deploying again leaves existing keys
// (and their versions) alone.
resource caKeyEc 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'ssh-ca-ec'
  properties: {
    kty: 'EC'
    curveName: 'P-256'
    keyOps: ['sign', 'verify']
  }
}

resource caKeyRsa 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'ssh-ca-rsa'
  properties: {
    kty: 'RSA'
    keySize: 3072
    keyOps: ['sign', 'verify']
  }
}

// ---------------------------------------------------------------- function app

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${appName}-plan'
  location: location
  kind: 'functionapp'
  sku: { tier: 'FlexConsumption', name: 'FC1' }
  properties: { reserved: true }
}

var config = reduce(
  [
    { key: '__SERVER_ID__', value: serverId }
    { key: '__TENANT_ID__', value: tenant().tenantId }
    { key: '__CLIENT_ID__', value: entraClientId }
    { key: '__VAULT_URL__', value: 'https://${vault.name}${environment().suffixes.keyvaultDns}' }
    { key: '__BLOB_URL__', value: 'https://${storage.name}.blob.${environment().suffixes.storage}' }
    { key: '__TRUST_ID__', value: trustId }
  ],
  loadTextContent('config.toml'),
  (text, item) => replace(string(text), item.key, item.value)
)

resource app 'Microsoft.Web/sites@2024-04-01' = {
  name: appName
  location: location
  kind: 'functionapp,linux'
  identity: { type: 'SystemAssigned' }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
    }
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${packageContainer}'
          authentication: { type: 'SystemAssignedIdentity' }
        }
      }
      runtime: { name: 'custom', version: '1.0' }
      scaleAndConcurrency: {
        instanceMemoryMB: instanceMemoryMB
        maximumInstanceCount: maximumInstanceCount
      }
    }
  }
}

resource appSettings 'Microsoft.Web/sites/config@2024-04-01' = {
  parent: app
  name: 'appsettings'
  properties: {
    AzureWebJobsStorage__credential: 'managedidentity'
    AzureWebJobsStorage__blobServiceUri: storage.properties.primaryEndpoints.blob
    AzureWebJobsStorage__queueServiceUri: storage.properties.primaryEndpoints.queue
    AzureWebJobsStorage__tableServiceUri: storage.properties.primaryEndpoints.table
    APPLICATIONINSIGHTS_CONNECTION_STRING: insights.properties.ConnectionString
    APPLICATIONINSIGHTS_AUTHENTICATION_STRING: 'Authorization=AAD'
    RUST_LOG: 'info'
    SSH_CASIGN_CONFIG_TOML: config
  }
  dependsOn: [
    // The host and the service need their permissions when they start.
    appStorageRoles
    appInsightsRole
    appVaultRole
  ]
}

// ---------------------------------------------------------------- permissions

resource appStorageRoles 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for role in [roles.storageBlobDataOwner, roles.storageQueueDataContributor, roles.storageTableDataContributor]: {
    name: guid(storage.id, app.id, role)
    scope: storage
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', role)
      principalId: app.identity.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource appInsightsRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(insights.id, app.id, roles.monitoringMetricsPublisher)
  scope: insights
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.monitoringMetricsPublisher)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

// Read the CA keys' public halves and sign with them; nothing else.
resource appVaultRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, app.id, roles.keyVaultCryptoUser)
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultCryptoUser)
    principalId: app.identity.principalId
    principalType: 'ServicePrincipal'
  }
}

resource keyAdminRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(keyAdminPrincipalId)) {
  name: guid(vault.id, keyAdminPrincipalId, roles.keyVaultCryptoOfficer)
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roles.keyVaultCryptoOfficer)
    principalId: keyAdminPrincipalId
    principalType: keyAdminPrincipalType
  }
}

// ---------------------------------------------------------------- outputs

output functionAppName string = app.name
output url string = 'https://${app.properties.defaultHostName}'
output vaultName string = vault.name
output storageAccountName string = storage.name
output caKeys array = [caKeyEc.name, caKeyRsa.name]
