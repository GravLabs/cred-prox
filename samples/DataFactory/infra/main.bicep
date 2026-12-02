// M57 deploy kit: everything the Azure Data Factory example needs in one resource
// group. A Container Apps environment holds three apps. Exactly one has a public
// listener: the CredProx gateway, whose door is the caller-token gate and the app
// role - Data Factory's AutoResolve integration runtime is a public Azure service
// outside the environment, so an internal-only gateway would be unreachable from
// it (ingress-overview: internal apps are reachable from the connected virtual
// network and other apps in the same environment). Both vendor stand-ins stay
// internal. An ADLS Gen2 storage account holds one container. The data factory
// runs with a system-assigned identity that holds Storage Blob Data Contributor
// on the account and authenticates to the gateway with its own managed identity -
// no vendor credential ever enters the factory.
//
// Shape sources (doc-verified, quoted per property in ../adf/*.json):
//   ADF factory and child resources (linkedservices, datasets, pipelines) at
//   api-version 2018-06-01 with native parent syntax, per the Bicep quickstart.
//   roleAssignments at 2022-04-01 with guid() names, per the role-assignment quickstart.
//   Container Apps api-version mirrors infra/azure/credprox-m46-aca.bicep.
//   Container Apps ingress client-certificate handling (client-certificate-authorization
//   page): HTTP-mode ingress is Envoy, which TERMINATES TLS and forwards the client
//   certificate as an X-Forwarded-Client-Cert header - it never relays the handshake.
//   The mTLS stand-in therefore needs the certificate at the stand-in itself: the
//   apps below use tcp transport so the stand-in holds the real TLS handshake.
//   With TCP ingress an app "is accessible to other container apps in the same
//   environment via its name ... and its exposed port number" (ingress-overview),
//   and the exposed port defaults to the target port - the gateway addresses the
//   stand-ins by app name and port below, not by the ingress fqdn on 443.
//
// Offline contract in this change: az bicep build passes. Nothing here is deployed
// by an offline check; the apply and the end-to-end run form the separately
// approved live run. Items that only that run can confirm are listed in
// deploy-note.md under UNVERIFIED.
targetScope = 'resourceGroup'

@description('Azure region for every resource in this kit.')
param mainLocation string

@description('Container Apps environment shared by the gateway and both stand-ins.')
param envName string = 'credprox-m57-env'

@description('ADLS Gen2 storage account backing the sink container.')
param storageName string = 'credproxm57store'

@description('Blob container whose credprox/ folders the Copy activities write into.')
param containerName string = 'raw'

@description('Name of the data factory.')
param factoryName string = 'credprox-m57-factory'

@description('Name of the CredProx gateway app.')
param hostAppName string = 'credprox-m57-host'

@description('Name of the session-login vendor stand-in app.')
param sessionAppName string = 'credprox-m57-vend-session'

@description('Name of the mTLS vendor stand-in app.')
param mtlsAppName string = 'credprox-m57-vend-mtls'

@description('CredProx gateway image: your registry path, any tag.')
param hostImage string

@description('Session-login stand-in image (see standins/session/Dockerfile).')
param sessionStandinImage string

@description('mTLS stand-in image (see standins/mtls/Dockerfile).')
param mtlsStandinImage string

@description('Port the gateway listens on inside its container.')
param hostPort int = 8080

@description('Port each stand-in terminates TLS on inside its container.')
param standinPort int = 8443

// Empty keeps pulls anonymous; set both registry params for a private registry.
@description('Optional ACR server for image pulls; empty means none.')
param registryLoginServer string = ''

// Required whenever registryLoginServer is set.
@description('User-assigned identity id used for registry pulls.')
param registryPullIdentityId string = ''

// e.g. https://login.microsoftonline.com/<tenant>/v2.0
@description('Entra authority that issues the factory tokens.')
param callerAuthority string

// The client id of the registration datafactory-app.sh mints: it asks for v2
// tokens, whose aud is the client id. The default is the offline placeholder.
@description('Gateway audience: the registration client id (v2 tokens).')
param callerAudience string

// Set after deploy with the az readback in deploy-note.md.
@description('Factory identity client id; empty admits no caller.')
param factoryClientId string = ''

@description('User name the gateway sends to the session vendor at sign-in.')
param sessionUser string = 'pipeline-reader'

@description('Password the session vendor accepts for the sign-in above.')
@secure()
param sessionVendorPassword string

@description('Client password the stand-in accepts in the client-credentials basic header.')
@secure()
param mtlsVendorPassword string

// The certificate the gateway presents on both mTLS hops.
@description('Base64 passwordless PFX for the mTLS client cert.')
@secure()
param vendorClientCertPfx string

// docs/built-in-roles/storage
@description('Built-in role id for Storage Blob Data Contributor.')
param blobContributorRoleGuid string = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'

var pullRegistries = empty(registryLoginServer) ? [] : [{
  server: registryLoginServer
  identity: registryPullIdentityId
}]

// A container app can pull with a user-assigned identity only when that identity
// is attached to the app itself (docs: container-apps/managed-identity-image-pull).
var pullIdentity = empty(registryPullIdentityId) ? { type: 'None' } : {
  type: 'UserAssigned'
  userAssignedIdentities: { '${registryPullIdentityId}': {} }
}

var dfsEndpoint = 'https://${storageName}.dfs.core.windows.net'
// Internal TCP ingress is reached by app name and exposed port (see the header
// citation); the ingress fqdn is not the address for this transport.
var sessionBaseUrl = 'https://${sessionAppName}:${standinPort}'
var mtlsBaseUrl = 'https://${mtlsAppName}:${standinPort}'
var mtlsTokenEndpoint = '${mtlsBaseUrl}/oauth/token'
var clusterPrefixSession = 'ReverseProxy__Clusters__sessionVendor__Destinations'
var clusterPrefixMtls = 'ReverseProxy__Clusters__mtlsVendor__Destinations'
// No connectVia: a linked service without one runs on the factory's default
// AutoResolveIntegrationRuntime; naming it explicitly fails at deploy time
// ("Could not get integration runtime details") on a fresh factory.

resource appEnv 'Microsoft.App/managedEnvironments@2024-02-02-preview' = {
  name: envName
  location: mainLocation
  properties: {}
}

resource storageAccount 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: storageName
  location: mainLocation
  kind: 'StorageV2'
  sku: { name: 'Standard_LRS' }
  properties: {
    isHnsEnabled: true
    supportsHttpsTrafficOnly: true
    allowBlobPublicAccess: false
    minimumTlsVersion: 'TLS1_2'
  }
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-01-01' = {
  parent: storageAccount
  name: 'default'
}

resource rawContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-01-01' = {
  parent: blobService
  name: containerName
  properties: { publicAccess: 'None' }
}

resource hostApp 'Microsoft.App/containerApps@2024-02-02-preview' = {
  name: hostAppName
  location: mainLocation
  identity: pullIdentity
  properties: {
    managedEnvironmentId: appEnv.id
    configuration: {
      // The kit's one public door: reachable from Data Factory's integration
      // runtime, gated by the caller token and the app role - never anonymous.
      ingress: { external: true, targetPort: hostPort, allowInsecure: false }
      registries: pullRegistries
      secrets: [
        { name: 'session-password', value: sessionVendorPassword }
        { name: 'mtls-password', value: mtlsVendorPassword }
        { name: 'client-pfx', value: vendorClientCertPfx }
      ]
    }
    template: {
      containers: [{
        name: 'host'
        image: hostImage
        resources: { cpu: json('0.5'), memory: '1Gi' }
        env: [
          { name: 'ASPNETCORE_ENVIRONMENT', value: 'Production' }
          { name: 'Urls', value: 'http://+:${hostPort}' }
          { name: 'CredProx__CallerToken__Authority', value: callerAuthority }
          { name: 'CredProx__CallerToken__Audience', value: callerAudience }
          {
            name: 'CredProx__Callers__factory-pipeline__TokenClientIds__0'
            value: factoryClientId
          }
          {
            name: 'CredProx__Destinations__sessionVendor__Template'
            value: sessionBaseUrl
          }
          {
            name: 'CredProx__Destinations__mtlsVendor__Template'
            value: mtlsBaseUrl
          }
          {
            name: 'CredProx__Credentials__sessionVendor__LoginEndpoint'
            value: '${sessionBaseUrl}/vendor/login'
          }
          { name: 'CredProx__Credentials__sessionVendor__Form__User', value: sessionUser }
          {
            name: 'CredProx__Credentials__mtlsVendor__TokenEndpoint'
            value: '${mtlsTokenEndpoint}?api-version=2024-11'
          }
          {
            name: '${clusterPrefixSession}__sessionVendor__Address'
            value: '${sessionBaseUrl}/'
          }
          {
            name: '${clusterPrefixMtls}__mtlsVendor__Address'
            value: '${mtlsBaseUrl}/'
          }
          { name: 'CredProx__Secrets__sessionVendorPassword', secretRef: 'session-password' }
          { name: 'CredProx__Secrets__mtlsVendorSecret', secretRef: 'mtls-password' }
          { name: 'CredProx__Secrets__vendorClientCert', secretRef: 'client-pfx' }
        ]
      }]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

resource sessionApp 'Microsoft.App/containerApps@2024-02-02-preview' = {
  name: sessionAppName
  location: mainLocation
  identity: pullIdentity
  properties: {
    managedEnvironmentId: appEnv.id
    configuration: {
      // tcp keeps the handshake at the stand-in: HTTP mode would have Envoy
      // terminate TLS (see the client-certificate-authorization page cited above).
      // The gateway reaches this app as ${sessionAppName}:${standinPort}; the
      // exposed port is set explicitly rather than left to the target default.
      ingress: {
        external: false
        targetPort: standinPort
        exposedPort: standinPort
        transport: 'tcp'
        allowInsecure: false
      }
      registries: pullRegistries
    }
    template: {
      containers: [{
        name: 'vendor'
        image: sessionStandinImage
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
      }]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

resource mtlsApp 'Microsoft.App/containerApps@2024-02-02-preview' = {
  name: mtlsAppName
  location: mainLocation
  identity: pullIdentity
  properties: {
    managedEnvironmentId: appEnv.id
    configuration: {
      // Same transport and reachability as the session stand-in: reached as
      // ${mtlsAppName}:${standinPort} with the handshake terminated here.
      ingress: {
        external: false
        targetPort: standinPort
        exposedPort: standinPort
        transport: 'tcp'
        allowInsecure: false
      }
      registries: pullRegistries
    }
    template: {
      containers: [{
        name: 'vendor'
        image: mtlsStandinImage
        resources: { cpu: json('0.25'), memory: '0.5Gi' }
      }]
      scale: { minReplicas: 1, maxReplicas: 1 }
    }
  }
}

resource dataFactory 'Microsoft.DataFactory/factories@2018-06-01' = {
  name: factoryName
  location: mainLocation
  identity: { type: 'SystemAssigned' }
}

resource lsGateway 'Microsoft.DataFactory/factories/linkedservices@2018-06-01' = {
  parent: dataFactory
  name: 'LS_CredProxGateway'
  properties: {
    type: 'RestService'
    typeProperties: {
      url: 'https://${hostApp.properties.configuration.ingress.fqdn}/'
      authenticationType: 'ManagedServiceIdentity'
      aadResourceId: callerAudience
    }
  }
}

resource lsAdls 'Microsoft.DataFactory/factories/linkedservices@2018-06-01' = {
  parent: dataFactory
  name: 'LS_AdlsGen2'
  properties: {
    type: 'AzureBlobFS'
    typeProperties: { url: dfsEndpoint }
  }
}

resource dsRecords 'Microsoft.DataFactory/factories/datasets@2018-06-01' = {
  parent: dataFactory
  name: 'DS_CredProx_Records'
  properties: {
    kind: 'RestResource'
    type: 'RestResource'
    linkedServiceName: { referenceName: lsGateway.name, type: 'LinkedServiceReference' }
    parameters: { page: { type: 'Object', defaultValue: '1' } }
    schema: [
      { name: 'id', type: 'String' }
      { name: 'amount', type: 'Integer' }
    ]
    typeProperties: { relativeUrl: 'records?page={page}', requestMethod: 'GET' }
  }
}

resource dsOrders 'Microsoft.DataFactory/factories/datasets@2018-06-01' = {
  parent: dataFactory
  name: 'DS_CredProx_Orders'
  properties: {
    kind: 'RestResource'
    type: 'RestResource'
    linkedServiceName: { referenceName: lsGateway.name, type: 'LinkedServiceReference' }
    parameters: { page: { type: 'Object', defaultValue: '1' } }
    schema: [
      { name: 'id', type: 'String' }
      { name: 'total', type: 'Integer' }
    ]
    typeProperties: { relativeUrl: 'orders?page={page}', requestMethod: 'GET' }
  }
}

resource dsAdlsRecords 'Microsoft.DataFactory/factories/datasets@2018-06-01' = {
  parent: dataFactory
  name: 'DS_AdlsRecords'
  properties: {
    type: 'Json'
    linkedServiceName: { referenceName: lsAdls.name, type: 'LinkedServiceReference' }
    typeProperties: {
      location: {
        type: 'AzureBlobFSLocation'
        fileSystem: containerName
        folderPath: 'credprox/records'
      }
    }
  }
}

resource dsAdlsOrders 'Microsoft.DataFactory/factories/datasets@2018-06-01' = {
  parent: dataFactory
  name: 'DS_AdlsOrders'
  properties: {
    type: 'Json'
    linkedServiceName: { referenceName: lsAdls.name, type: 'LinkedServiceReference' }
    typeProperties: {
      location: {
        type: 'AzureBlobFSLocation'
        fileSystem: containerName
        folderPath: 'credprox/orders'
      }
    }
  }
}

var copySource = {
  type: 'RestSource'
  paginationRules: {
    'QueryParameters.{page}': 'RANGE:1:1000:1'
    'EndCondition:$.items': 'Empty'
  }
  httpRequestTimeout: '00:01:00'
  requestInterval: '00:00:01'
}

var copySink = {
  type: 'AzureBlobFSSink'
  storeSettings: { type: 'AzureBlobFSWriteSettings', copyBehavior: 'MergeFiles' }
  formatSettings: { type: 'JsonWriteSettings' }
}

resource importPipeline 'Microsoft.DataFactory/factories/pipelines@2018-06-01' = {
  parent: dataFactory
  name: 'PL_CredProxImport'
  dependsOn: [dsRecords, dsOrders, dsAdlsRecords, dsAdlsOrders]
  properties: {
    activities: [
      {
        name: 'Copy_Records_To_Adls'
        type: 'Copy'
        policy: { timeout: '1.00:00:00', retry: 0 }
        inputs: [{
          referenceName: dsRecords.name
          type: 'DatasetReference'
          parameters: { page: '1' }
        }]
        outputs: [{ referenceName: dsAdlsRecords.name, type: 'DatasetReference' }]
        typeProperties: { source: copySource, sink: copySink }
      }
      {
        name: 'Copy_Orders_To_Adls'
        type: 'Copy'
        dependsOn: [{ activity: 'Copy_Records_To_Adls', dependencyConditions: ['Succeeded'] }]
        policy: { timeout: '1.00:00:00', retry: 0 }
        inputs: [{
          referenceName: dsOrders.name
          type: 'DatasetReference'
          parameters: { page: '1' }
        }]
        outputs: [{ referenceName: dsAdlsOrders.name, type: 'DatasetReference' }]
        typeProperties: { source: copySource, sink: copySink }
      }
    ]
  }
}

resource factoryBlobContributor 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storageAccount
  name: guid(storageAccount.id, subscription().subscriptionId, blobContributorRoleGuid)
  properties: {
    principalId: dataFactory.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: resourceId('Microsoft.Authorization/roleDefinitions', blobContributorRoleGuid)
  }
}

output gatewayFqdn string = hostApp.properties.configuration.ingress.fqdn
output factoryPrincipalId string = dataFactory.identity.principalId
output dfsEndpoint string = dfsEndpoint
