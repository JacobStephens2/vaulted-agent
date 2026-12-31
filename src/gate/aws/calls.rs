//! Made by scripts/aws_key_calls.py, do not edit. The calls whose answer holds
//! a key or a login, from Amazon's descriptions in botocore 1.45.11.
//!
//! The names a service goes by, then its calls: the name, and for a service that
//! goes by method and path, those too. With `=` the call is answered, unless one
//! of the fields behind it has a value.

pub const CALLS: &[(&str, &str)] = &[
    (
        "account-access account-access-runtime",
        "
GetRoleCredentials GET /access/credentials
",
    ),
    (
        "acm",
        "
ExportCertificate
GetAcmeExternalAccountBindingCredentials
",
    ),
    (
        "amplify",
        "
CreateApp POST /apps =basicauthcredentials
CreateBranch POST /apps/{appId}/branches =basicauthcredentials
DeleteApp DELETE /apps/{appId} =basicauthcredentials
DeleteBranch DELETE /apps/{appId}/branches/{branchName} =basicauthcredentials
GetApp GET /apps/{appId} =basicauthcredentials
GetBranch GET /apps/{appId}/branches/{branchName} =basicauthcredentials
ListApps GET /apps =basicauthcredentials
ListBranches GET /apps/{appId}/branches =basicauthcredentials
UpdateApp POST /apps/{appId} =basicauthcredentials
UpdateBranch POST /apps/{appId}/branches/{branchName} =basicauthcredentials
",
    ),
    (
        "amplifybackend",
        "
CreateToken POST /backend/{appId}/challenge
GetBackendAuth POST /backend/{appId}/auth/{backendEnvironmentName}/details
GetToken GET /backend/{appId}/challenge/{sessionId}
",
    ),
    (
        "amplifygen3",
        "
GetApiKey GET /branches/api-keys/{ApiKeyId}
",
    ),
    (
        "amplifyuibuilder",
        "
ExchangeCodeForToken POST /tokens/{provider}
RefreshToken POST /tokens/{provider}/refresh
",
    ),
    (
        "apigateway",
        "
CreateApiKey POST /apikeys
CreateUsagePlanKey POST /usageplans/{usageplanId}/keys
GetApiKey GET /apikeys/{api_Key} =value
GetApiKeys GET /apikeys =value
GetUsagePlanKey GET /usageplans/{usageplanId}/keys/{keyId} =value
GetUsagePlanKeys GET /usageplans/{usageplanId}/keys =value
ImportApiKeys POST /apikeys?mode
UpdateApiKey PATCH /apikeys/{api_Key}
",
    ),
    (
        "appmonetization",
        "
CreateBillingPortalSession POST /apps/{appId}/users/{userId}/billing-portal-sessions
CreateSubscriptionCheckoutSession POST /apps/{appId}/users/{userId}/checkout-sessions
",
    ),
    (
        "appstream appstream2",
        "
CreateAppBlockBuilderStreamingURL
CreateImageBuilderStreamingURL
CreateStreamingURL
",
    ),
    (
        "appsync",
        "
CreateApiKey POST /v1/apis/{apiId}/apikeys
ListApiKeys GET /v1/apis/{apiId}/apikeys
UpdateApiKey POST /v1/apis/{apiId}/apikeys/{id}
",
    ),
    (
        "athena",
        "
CreatePresignedNotebookUrl POST /sessions/{SessionId}/presigned-notebook-url
GetResourceDashboard GET /resource-dashboard/{ResourceARN}
GetSessionEndpoint GET /sessions/{SessionId}/endpoint
",
    ),
    (
        "backup-external",
        "
CreateAppliance POST /appliances/appliance
GetActivationCredentials GET /appliances/activation-credentials/{ApplianceArn}
",
    ),
    (
        "bedrock",
        "
StartTrustedAccessProgramAccountApplication POST /trusted-access-programs/{programIdentifier}/account-application
StartTrustedAccessProgramOrganizationApplication POST /trusted-access-programs/{programIdentifier}/organization-application
StartTrustedAccessProgramProjectApplication POST /trusted-access-programs/{programIdentifier}/project-application/{projectIdentifier}
",
    ),
    (
        "bedrock-agentcore",
        "
CreateBuyerApprovalUrl POST /payments/createBuyerApprovalUrl
GetResourceApiKey POST /identities/api-key
GetResourceOauth2Token POST /identities/oauth2/token
GetResourcePaymentToken POST /identities/payment/token
GetWorkloadAccessToken POST /identities/GetWorkloadAccessToken
GetWorkloadAccessTokenForJWT POST /identities/GetWorkloadAccessTokenForJWT
GetWorkloadAccessTokenForUserId POST /identities/GetWorkloadAccessTokenForUserId
ProcessPayment POST /payments/processPayment
",
    ),
    (
        "chime",
        "
CreateBot POST /accounts/{accountId}/bots
GetBot GET /accounts/{accountId}/bots/{botId} =securitytoken
ListBots GET /accounts/{accountId}/bots =securitytoken
RegenerateSecurityToken POST /accounts/{accountId}/bots/{botId}?operation
UpdateBot POST /accounts/{accountId}/bots/{botId} =securitytoken
",
    ),
    (
        "chime meetings-chime",
        "
BatchCreateAttendee POST /meetings/{MeetingId}/attendees?operation
CreateAttendee POST /meetings/{MeetingId}/attendees
CreateMeetingWithAttendees POST /meetings?operation
GetAttendee GET /meetings/{MeetingId}/attendees/{AttendeeId}
ListAttendees GET /meetings/{MeetingId}/attendees =jointoken
UpdateAttendeeCapabilities PUT /meetings/{MeetingId}/attendees/{AttendeeId}/capabilities
",
    ),
    (
        "cloudextensions",
        "
CreateProfile POST /profiles
CreateProfileEntry POST /profiles/{profileIdentifier}/entries
UpdateProfile PATCH /profiles/{identifier}
UpdateProfileEntry PATCH /profiles/{profileIdentifier}/entries/{identifier}
",
    ),
    (
        "cloudwatch cloudwatch-omni",
        "
CreateOneTimeDeepLinkCode
GetSpaceCredentialsForOrganization
GetSpaceDataAccess
",
    ),
    (
        "coda-access",
        "
IssueGrantContext
",
    ),
    (
        "codeartifact",
        "
GetAuthorizationToken POST /v1/authorization-token
",
    ),
    (
        "codebuild",
        "
CreateWebhook
StartSandboxConnection
UpdateWebhook
",
    ),
    (
        "codepipeline",
        "
GetJobDetails
GetThirdPartyJobDetails
ListWebhooks =secrettoken
PollForJobs
PutWebhook =secrettoken
",
    ),
    (
        "cognito-idp",
        "
AddUserPoolClientSecret
AdminInitiateAuth
AdminRespondToAuthChallenge
CreateIdentityProvider =clientsecret,privatekey
CreateUserPoolClient =clientsecret
DescribeIdentityProvider =clientsecret,privatekey
DescribeUserPoolClient =clientsecret
GetClientToken
GetDerivedToken
ListUserPoolClientSecrets
UpdateIdentityProvider =clientsecret,privatekey
UpdateUserPoolClient =clientsecret
",
    ),
    (
        "connect",
        "
CreateAuthCode POST /auth/code/{InstanceId}
CreateParticipant POST /contact/create-participant
GetFederationToken GET /user/federate/{InstanceId}
StartAssistantContact PUT /contact/assistant
StartChatContact PUT /contact/chat
StartWebRTCContact PUT /contact/webrtc
",
    ),
    (
        "health-agent",
        "
GetPatientInsightsJob GET /domain/{domainId}/patient-insights-job/{jobId}
",
    ),
    (
        "connect execute-api",
        "
CreateParticipantConnection POST /participant/connection
",
    ),
    (
        "credentialbroker",
        "
GetApiKey POST /GetApiKey
GetOAuthToken POST /oauth2/token
StartOAuthSession POST /StartOAuthSession
",
    ),
    (
        "dataexchange",
        "
CreateJob POST /v1/jobs =apikey
GetAsset GET /v1/data-sets/{DataSetId}/revisions/{RevisionId}/assets/{AssetId} =apikey
GetJob GET /v1/jobs/{JobId} =apikey
ListJobs GET /v1/jobs =apikey
ListRevisionAssets GET /v1/data-sets/{DataSetId}/revisions/{RevisionId}/assets =apikey
UpdateAsset PATCH /v1/data-sets/{DataSetId}/revisions/{RevisionId}/assets/{AssetId} =apikey
",
    ),
    (
        "datasync",
        "
DescribeLocationFsxOntap =password
DescribeLocationFsxOpenZfs =password
",
    ),
    (
        "datazone",
        "
CreateConnection POST /v2/domains/{domainIdentifier}/connections =accesstoken,authorizationcode,jwttoken,kafkaclientkeypassword,kafkaclientkeystorepassword,kafkasaslplainpassword,kafkasaslscrampassword,password,refreshtoken,secretaccesskey,sessiontoken,token,usermanagedclientapplicationclientsecret
GetConnection GET /v2/domains/{domainIdentifier}/connections/{identifier} =accesstoken,authorizationcode,jwttoken,kafkaclientkeypassword,kafkaclientkeystorepassword,kafkasaslplainpassword,kafkasaslscrampassword,password,refreshtoken,secretaccesskey,sessiontoken,token,usermanagedclientapplicationclientsecret
GetEnvironmentCredentials GET /v2/domains/{domainIdentifier}/environments/{environmentIdentifier}/credentials
GetIamPortalLoginUrl POST /v2/domains/{domainIdentifier}/get-portal-login-url
ListConnections GET /v2/domains/{domainIdentifier}/connections =accesstoken,authorizationcode,jwttoken,kafkaclientkeypassword,kafkaclientkeystorepassword,kafkasaslplainpassword,kafkasaslscrampassword,password,refreshtoken,secretaccesskey,sessiontoken,token,usermanagedclientapplicationclientsecret
UpdateConnection PATCH /v2/domains/{domainIdentifier}/connections/{identifier} =accesstoken,authorizationcode,jwttoken,kafkaclientkeypassword,kafkaclientkeystorepassword,kafkasaslplainpassword,kafkasaslscrampassword,password,refreshtoken,secretaccesskey,sessiontoken,token,usermanagedclientapplicationclientsecret
",
    ),
    (
        "deadline",
        "
AssumeFleetRoleForRead GET /2023-10-12/farms/{farmId}/fleets/{fleetId}/read-roles
AssumeFleetRoleForWorker GET /2023-10-12/farms/{farmId}/fleets/{fleetId}/workers/{workerId}/fleet-roles
AssumeQueueRoleForRead GET /2023-10-12/farms/{farmId}/queues/{queueId}/read-roles
AssumeQueueRoleForUser GET /2023-10-12/farms/{farmId}/queues/{queueId}/user-roles
AssumeQueueRoleForWorker GET /2023-10-12/farms/{farmId}/fleets/{fleetId}/workers/{workerId}/queue-roles
",
    ),
    (
        "devicefarm",
        "
CreateRemoteAccessSession
CreateTestGridUrl
GetRemoteAccessSession =endpoint,interactiveendpoint,remotedriverendpoint
ListRemoteAccessSessions =endpoint,interactiveendpoint,remotedriverendpoint
StopRemoteAccessSession =endpoint,interactiveendpoint,remotedriverendpoint
",
    ),
    (
        "aidevops",
        "
AssociateService POST /v1/agentspaces/{agentSpaceId}/associations
UpdateAssociation PATCH /v1/agentspaces/{agentSpaceId}/associations/{associationId}
",
    ),
    (
        "directconnect",
        "
AllocatePrivateVirtualInterface
AllocatePublicVirtualInterface
AllocateTransitVirtualInterface
AssociateVirtualInterface
CreateBGPPeer
CreatePrivateVirtualInterface
CreatePublicVirtualInterface
CreateTransitVirtualInterface
DeleteBGPPeer
DescribeRouterConfiguration
DescribeVirtualInterfaces =authkey,customerrouterconfig
UpdateVirtualInterfaceAttributes
",
    ),
    (
        "ds",
        "
DescribeDirectories =sharedsecret
",
    ),
    (
        "ec2",
        "
CreateKeyPair
CreateVpnConnection
DescribeVpnConnections =customergatewayconfiguration,presharedkey
GetVpnConnectionDeviceSampleConfiguration
ModifyVpnConnection
ModifyVpnConnectionOptions
ModifyVpnTunnelCertificate
ModifyVpnTunnelOptions
",
    ),
    (
        "ecs",
        "
ExecuteCommand
",
    ),
    (
        "elasticfilesystem",
        "
CreateMountSession POST /2015-02-01/file-systems/{FileSystemId}/mount-sessions
",
    ),
    (
        "eks",
        "
CreateEksAnywhereSubscription POST /eks-anywhere-subscriptions
DeleteEksAnywhereSubscription DELETE /eks-anywhere-subscriptions/{id} =token
DescribeEksAnywhereSubscription GET /eks-anywhere-subscriptions/{id} =token
ListEksAnywhereSubscriptions GET /eks-anywhere-subscriptions =token
RegisterCluster POST /cluster-registrations
UpdateEksAnywhereSubscription POST /eks-anywhere-subscriptions/{id} =token
",
    ),
    (
        "eks-auth",
        "
AssumeRoleForPodIdentity POST /clusters/{clusterName}/assume-role-for-pod-identity
",
    ),
    (
        "elasticmapreduce",
        "
GetOnClusterAppUIPresignedURL
GetPersistentAppUIPresignedURL
GetSessionEndpoint
",
    ),
    (
        "emr-containers",
        "
GetManagedEndpointSessionCredentials POST /virtualclusters/{virtualClusterId}/endpoints/{endpointId}/credentials
",
    ),
    (
        "emr-serverless",
        "
GetDashboardForJobRun GET /applications/{applicationId}/jobruns/{jobRunId}/dashboard
GetResourceDashboard GET /applications/{applicationId}/dashboard
GetSessionEndpoint GET /applications/{applicationId}/sessions/{sessionId}/endpoint
",
    ),
    (
        "evs",
        "
CreateEnvironment
DeleteEnvironment =solutionkey,vsankey
GetDepotUrl
GetEnvironment =solutionkey,vsankey
",
    ),
    (
        "firehose",
        "
DescribeDeliveryStream =hectoken
",
    ),
    (
        "gamelift",
        "
CreateBuild
GetComputeAccess
GetComputeAuthToken
GetInstanceAccess
GetPlayerConnectionDetails
RequestUploadCredentials
",
    ),
    (
        "gameliftstreams",
        "
CreateStreamSessionAdminShell POST /streamgroups/{Identifier}/streamsessions/{StreamSessionIdentifier}/access
CreateStreamUrl POST /streamgroups/{Identifier}/streamurls
GetStreamUrl GET /streamgroups/{Identifier}/streamurls/{StreamUrlIdentifier}
ListStreamUrls GET /streamurls =streamurl
",
    ),
    (
        "glue",
        "
GetConnection =kafkaclientkeypassword,kafkaclientkeystorepassword,kafkasaslplainpassword,kafkasaslscrampassword,password
GetConnections =kafkaclientkeypassword,kafkaclientkeystorepassword,kafkasaslplainpassword,kafkasaslscrampassword,password
GetDashboardUrl
GetSessionEndpoint
",
    ),
    (
        "grafana",
        "
CreateWorkspaceApiKey POST /workspaces/{workspaceId}/apikeys
CreateWorkspaceServiceAccountToken POST /workspaces/{workspaceId}/serviceaccounts/{serviceAccountId}/tokens
",
    ),
    (
        "iam",
        "
CreateVirtualMFADevice
",
    ),
    (
        "interconnect",
        "
AcceptConnectionProposal
CreateConnection
DeleteConnection =activationkey
GetConnection =activationkey
UpdateConnection =activationkey
",
    ),
    (
        "invoicing",
        "
GetProcurementPortalPreference =procurementportalsharedsecret
",
    ),
    (
        "iot",
        "
CreateKeysAndCertificate POST /keys-and-certificate
CreateProvisioningClaim POST /provisioning-templates/{templateName}/provisioning-claim
",
    ),
    (
        "iotmanagedintegrations",
        "
CreateProvisioningProfile POST /provisioning-profiles
ListDiscoveredDevices GET /device-discoveries/{Identifier}/devices =authenticationmaterial
",
    ),
    (
        "iot iotsecuredtunneling",
        "
OpenTunnel
RotateTunnelAccessToken
",
    ),
    (
        "iotwireless",
        "
AssociateAwsAccountWithPartnerAccount POST /partner-accounts
GetWirelessDevice GET /wireless-devices/{Identifier} =appkey,appskey,fnwksintkey,genappkey,nwkkey,nwksenckey,nwkskey,snwksintkey,value
",
    ),
    (
        "ivs",
        "
BatchGetChannel POST /BatchGetChannel =passphrase
BatchGetStreamKey POST /BatchGetStreamKey
CreateChannel POST /CreateChannel
CreateStreamKey POST /CreateStreamKey
GetChannel POST /GetChannel =passphrase
GetStreamKey POST /GetStreamKey
GetStreamSession POST /GetStreamSession =passphrase
UpdateChannel POST /UpdateChannel =passphrase
",
    ),
    (
        "ivs ivsrealtime",
        "
CreateIngestConfiguration POST /CreateIngestConfiguration
CreateParticipantToken POST /CreateParticipantToken
CreateStage POST /CreateStage
GetIngestConfiguration POST /GetIngestConfiguration
UpdateIngestConfiguration POST /UpdateIngestConfiguration
",
    ),
    (
        "ivschat",
        "
CreateChatToken POST /CreateChatToken
",
    ),
    (
        "kinesisvideo",
        "
GetDASHStreamingSessionURL POST /getDASHStreamingSessionURL
GetHLSStreamingSessionURL POST /getHLSStreamingSessionURL
",
    ),
    (
        "kinesisvideo",
        "
GetIceServerConfig POST /v1/get-ice-server-config
",
    ),
    (
        "kinesisanalytics",
        "
CreateApplicationPresignedUrl
",
    ),
    (
        "lakeformation",
        "
AssumeDecoratedRoleWithSAML POST /AssumeDecoratedRoleWithSAML
GetTemporaryDataLocationCredentials POST /GetTemporaryDataLocationCredentials
GetTemporaryGlueFunctionCredentials POST /GetTemporaryGlueFunctionCredentials
GetTemporaryGluePartitionCredentials POST /GetTemporaryGluePartitionCredentials
GetTemporaryGlueTableCredentials POST /GetTemporaryGlueTableCredentials
",
    ),
    (
        "lambda",
        "
CreateMicrovmAuthToken POST /2025-09-09/microvms/{microvmIdentifier}/auth-token
CreateMicrovmShellAuthToken POST /2025-09-09/microvms/{microvmIdentifier}/shell-auth-token
",
    ),
    (
        "lex models-v2-lex",
        "
DescribeBotRecommendation GET /bots/{botId}/botversions/{botVersion}/botlocales/{localeId}/botrecommendations/{botRecommendationId}/ =associatedtranscriptspassword,botlocaleexportpassword
StartBotRecommendation PUT /bots/{botId}/botversions/{botVersion}/botlocales/{localeId}/botrecommendations/
UpdateBotRecommendation PUT /bots/{botId}/botversions/{botVersion}/botlocales/{localeId}/botrecommendations/{botRecommendationId}/
",
    ),
    (
        "license-manager",
        "
CreateToken
GetAccessToken
",
    ),
    (
        "lightsail",
        "
CreateGUISessionAccessDetails
CreateKeyPair
",
    ),
    (
        "geo",
        "
CreateKey POST /metadata/v0/keys
DescribeKey GET /metadata/v0/keys/{KeyName}
",
    ),
    (
        "m2",
        "
GetSignedBluinsightsUrl GET /signed-bi-url
",
    ),
    (
        "managedblockchain",
        "
CreateAccessor POST /accessors
GetAccessor GET /accessors/{AccessorId}
",
    ),
    (
        "agreement-marketplace aws-marketplace",
        "
GetAgreementEntitlements
",
    ),
    (
        "aws-marketplace reporting-marketplace",
        "
GetBuyerDashboard POST /getBuyerDashboard
",
    ),
    (
        "mediapackage",
        "
ConfigureLogs PUT /channels/{id}/configure_logs =password
CreateChannel POST /channels
DescribeChannel GET /channels/{id} =password
ListChannels GET /channels =password
RotateChannelCredentials PUT /channels/{id}/credentials
RotateIngestEndpointCredentials PUT /channels/{id}/ingest_endpoints/{ingest_endpoint_id}/credentials
UpdateChannel PUT /channels/{id} =password
",
    ),
    (
        "airflow",
        "
CreateCliToken POST /clitoken/{Name}
CreateWebLoginToken POST /webtoken/{Name}
",
    ),
    (
        "airflow-serverless",
        "
CreateAirflowUiUrl
",
    ),
    (
        "odb",
        "
GetOciOnboardingStatus
",
    ),
    (
        "pca-connector-scep",
        "
CreateChallenge POST /challenges
GetChallengePassword GET /challengePasswords/{ChallengeArn}
",
    ),
    (
        "pcs",
        "
RegisterComputeNodeGroupInstance
",
    ),
    (
        "mobiletargeting pinpoint",
        "
DeleteBaiduChannel DELETE /v1/apps/{application-id}/channels/baidu =credential
DeleteGcmChannel DELETE /v1/apps/{application-id}/channels/gcm =credential
GetBaiduChannel GET /v1/apps/{application-id}/channels/baidu =credential
GetGcmChannel GET /v1/apps/{application-id}/channels/gcm =credential
UpdateBaiduChannel PUT /v1/apps/{application-id}/channels/baidu
UpdateGcmChannel PUT /v1/apps/{application-id}/channels/gcm
",
    ),
    (
        "qbusiness",
        "
CreateAnonymousWebExperienceUrl POST /applications/{applicationId}/experiences/{webExperienceId}/anonymous-url
",
    ),
    (
        "quicksight",
        "
DescribeAssetBundleImportJob GET /accounts/{AwsAccountId}/asset-bundle-import-jobs/{AssetBundleImportJobId} =password
GenerateEmbedUrlForAnonymousUser POST /accounts/{AwsAccountId}/embed-url/anonymous-user
GenerateEmbedUrlForRegisteredUser POST /accounts/{AwsAccountId}/embed-url/registered-user
GenerateEmbedUrlForRegisteredUserWithIdentity POST /accounts/{AwsAccountId}/embed-url/registered-user-with-identity
GetDashboardEmbedUrl GET /accounts/{AwsAccountId}/dashboards/{DashboardId}/embed-url
GetSessionEmbedUrl GET /accounts/{AwsAccountId}/session-embed-url
",
    ),
    (
        "redshift",
        "
GetIdentityCenterAuthToken
",
    ),
    (
        "redshift-serverless",
        "
GetIdentityCenterAuthToken
",
    ),
    (
        "route53domains",
        "
RetrieveDomainAuthCode
TransferDomainToAnotherAwsAccount
",
    ),
    (
        "route53globalresolver",
        "
CreateAccessToken POST /tokens/{dnsViewId}
GetAccessToken GET /tokens/{accessTokenId}
",
    ),
    (
        "s3files",
        "
CreateMountSession POST /file-systems/{fileSystemId}/mount-sessions
",
    ),
    (
        "sagemaker",
        "
CreatePartnerAppPresignedUrl
CreatePresignedDomainUrl
CreatePresignedMlflowAppUrl
CreatePresignedMlflowTrackingServerUrl
CreatePresignedNotebookInstanceUrl
StartSession
",
    ),
    (
        "securityagent",
        "
UpdateIntegration POST /UpdateIntegration
",
    ),
    (
        "signin",
        "
CreateBearerToken POST /v1/token?x-amz-token-request-type
CreateOAuth2TokenWithIAM POST /v1/token?x-amz-client-auth-method
",
    ),
    (
        "snowball",
        "
GetJobUnlockCode
",
    ),
    (
        "social-messaging",
        "
AssociateWhatsAppBusinessAccount POST /v1/whatsapp/signup
",
    ),
    (
        "ssm",
        "
CreateActivation
GetAccessToken
ResumeSession
StartSession
",
    ),
    (
        "oidc sso-oauth",
        "
CreateTokenWithIAM POST /token?aws_iam
",
    ),
    (
        "storagegateway",
        "
DescribeChapCredentials
",
    ),
    (
        "wickr",
        "
CreateDataRetentionBotChallenge POST /networks/{networkId}/data-retention-bots/challenge
GetOidcInfo GET /networks/{networkId}/oidc
GetOpentdfConfig GET /networks/{networkId}/tdf
RegisterOidcConfig POST /networks/{networkId}/oidc/save
RegisterOpentdfConfig POST /networks/{networkId}/tdf
",
    ),
    (
        "workmail",
        "
AssumeImpersonationRole
",
    ),
    (
        "thinclient",
        "
CreateEnvironment POST /environments
GetEnvironment GET /environments/{id} =activationcode
ListEnvironments GET /environments =activationcode
UpdateEnvironment PATCH /environments/{id} =activationcode
",
    ),
];

/// The name in a service's address, and one that requests to it are signed for,
/// where these are not alike.
pub const SIGNED_AS: &[(&str, &str)] = &[
    ("agreement-marketplace", "aws-marketplace"),
    ("aos", "es"),
    (
        "arc-recovery-control-config",
        "route53-recovery-control-config",
    ),
    ("catalog-marketplace", "aws-marketplace"),
    ("cloudfront-kvs", "cloudfront-keyvaluestore"),
    ("connect", "execute-api"),
    ("contact-lens", "connect"),
    ("ddb", "dynamodb"),
    ("deployment-marketplace", "aws-marketplace"),
    ("discovery-marketplace", "aws-marketplace"),
    ("efs", "elasticfilesystem"),
    ("elb-proxy", "elasticloadbalancing"),
    ("email", "ses"),
    ("entitlement-marketplace", "aws-marketplace"),
    ("importexport", "ingestionservice"),
    ("iot", "greengrass"),
    ("iot-tunneling", "iotsecuredtunneling"),
    ("mail-manager", "ses"),
    ("marketplace", "aws-marketplace"),
    ("memory-db", "memorydb"),
    ("metering-marketplace", "aws-marketplace"),
    ("migrationhub-config", "mgh"),
    ("oidc", "sso-oauth"),
    ("pinpoint", "mobiletargeting"),
    ("pinpoint", "sms-voice"),
    ("reporting-marketplace", "aws-marketplace"),
    ("search-ddb", "dynamodb"),
    ("sso", "awsssoportal"),
    ("streams-ddb", "dynamodb"),
];
