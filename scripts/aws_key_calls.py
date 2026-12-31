#!/usr/bin/env python3
"""Makes src/gate/aws/calls.rs: the AWS calls whose answer holds a key or login.

    pip install botocore
    python3 scripts/aws_key_calls.py > calls.rs && mv calls.rs src/gate/aws/

It goes through every call of every service in Amazon's own descriptions, which
come with botocore, and picks those whose answer has a field that by its name,
or by what is written about it, could be a key, token, password or login link.
Each must be decided here: refused in REFUSE, answered unless the field is filled
in WATCH, or open for a reason in OPEN. If one is in none, it is printed and no
table is made. So after an update of
botocore, run this again and decide what is new.

    --data DIR   read the descriptions from DIR, not from the installed botocore
    --all FILE   also write down every call there is and whether it is refused,
                 for the test `every_call_amazon_describes`
"""

import argparse
import collections
import gzip
import json
import os
import re
import sys
import textwrap

# What the answer holds works outside the gate: keys, tokens, passwords and
# private keys, made or read back, and links that log in whoever opens them.
# A few are here that the search does not find, because the key has a name like
# "value" or sits in a table of properties. (ImportApiKeys answers with names
# only, but has the address of CreateApiKey.)
REFUSE = """
account-access-runtime GetRoleCredentials
acm ExportCertificate GetAcmeExternalAccountBindingCredentials
amplifybackend GetBackendAuth CreateToken GetToken
amplifygen3 GetApiKey
amplifyuibuilder ExchangeCodeForToken RefreshToken
apigateway CreateApiKey ImportApiKeys UpdateApiKey CreateUsagePlanKey
appmonetization CreateBillingPortalSession CreateSubscriptionCheckoutSession
appstream CreateAppBlockBuilderStreamingURL CreateImageBuilderStreamingURL CreateStreamingURL
appsync CreateApiKey ListApiKeys UpdateApiKey
athena CreatePresignedNotebookUrl GetSessionEndpoint GetResourceDashboard
backup-external CreateAppliance GetActivationCredentials
bedrock StartTrustedAccessProgramAccountApplication
    StartTrustedAccessProgramOrganizationApplication StartTrustedAccessProgramProjectApplication
bedrock-agentcore GetResourceOauth2Token GetResourceApiKey GetResourcePaymentToken
    GetWorkloadAccessToken GetWorkloadAccessTokenForJWT GetWorkloadAccessTokenForUserId
    ProcessPayment CreateBuyerApprovalUrl
chime CreateBot RegenerateSecurityToken
chime-sdk-meetings BatchCreateAttendee CreateAttendee CreateMeetingWithAttendees GetAttendee
    UpdateAttendeeCapabilities
cloudextensions CreateProfile CreateProfileEntry UpdateProfile UpdateProfileEntry
cloudwatchomni GetSpaceCredentialsForOrganization GetSpaceDataAccess CreateOneTimeDeepLinkCode
coda-access IssueGrantContext
codeartifact GetAuthorizationToken
codebuild CreateWebhook UpdateWebhook StartSandboxConnection
codepipeline GetJobDetails GetThirdPartyJobDetails PollForJobs
cognito-idp AdminInitiateAuth AdminRespondToAuthChallenge GetClientToken GetDerivedToken
    AddUserPoolClientSecret ListUserPoolClientSecrets
connect GetFederationToken CreateAuthCode CreateParticipant StartAssistantContact StartChatContact
    StartWebRTCContact
connecthealth GetPatientInsightsJob
connectparticipant CreateParticipantConnection
credentialbroker GetOAuthToken StartOAuthSession GetApiKey
datazone GetEnvironmentCredentials GetIamPortalLoginUrl
deadline AssumeFleetRoleForRead AssumeFleetRoleForWorker AssumeQueueRoleForRead
    AssumeQueueRoleForUser AssumeQueueRoleForWorker
devicefarm CreateTestGridUrl CreateRemoteAccessSession
devops-agent AssociateService UpdateAssociation
directconnect AllocatePrivateVirtualInterface AllocatePublicVirtualInterface
    AllocateTransitVirtualInterface AssociateVirtualInterface CreateBGPPeer
    CreatePrivateVirtualInterface CreatePublicVirtualInterface CreateTransitVirtualInterface
    DeleteBGPPeer UpdateVirtualInterfaceAttributes DescribeRouterConfiguration
ec2 CreateKeyPair CreateVpnConnection ModifyVpnConnection ModifyVpnConnectionOptions
    ModifyVpnTunnelCertificate ModifyVpnTunnelOptions GetVpnConnectionDeviceSampleConfiguration
ecs ExecuteCommand
efs CreateMountSession
eks RegisterCluster CreateEksAnywhereSubscription
eks-auth AssumeRoleForPodIdentity
emr GetSessionEndpoint GetOnClusterAppUIPresignedURL GetPersistentAppUIPresignedURL
emr-containers GetManagedEndpointSessionCredentials
emr-serverless GetSessionEndpoint GetDashboardForJobRun GetResourceDashboard
evs GetDepotUrl CreateEnvironment
gamelift GetComputeAccess GetInstanceAccess RequestUploadCredentials CreateBuild
    GetComputeAuthToken GetPlayerConnectionDetails
gameliftstreams CreateStreamSessionAdminShell CreateStreamUrl GetStreamUrl
glue GetSessionEndpoint GetDashboardUrl
grafana CreateWorkspaceApiKey CreateWorkspaceServiceAccountToken
iam CreateVirtualMFADevice
interconnect AcceptConnectionProposal CreateConnection
iot CreateKeysAndCertificate CreateProvisioningClaim
iot-managed-integrations CreateProvisioningProfile
iotsecuretunneling OpenTunnel RotateTunnelAccessToken
iotwireless AssociateAwsAccountWithPartnerAccount
ivs CreateChannel CreateStreamKey GetStreamKey BatchGetStreamKey
ivs-realtime CreateParticipantToken CreateStage CreateIngestConfiguration GetIngestConfiguration
    UpdateIngestConfiguration
ivschat CreateChatToken
kinesis-video-archived-media GetHLSStreamingSessionURL GetDASHStreamingSessionURL
kinesis-video-signaling GetIceServerConfig
kinesisanalyticsv2 CreateApplicationPresignedUrl
lakeformation AssumeDecoratedRoleWithSAML GetTemporaryDataLocationCredentials
    GetTemporaryGlueFunctionCredentials GetTemporaryGluePartitionCredentials
    GetTemporaryGlueTableCredentials
lambda-microvms CreateMicrovmAuthToken CreateMicrovmShellAuthToken
lexv2-models StartBotRecommendation UpdateBotRecommendation
license-manager GetAccessToken CreateToken
lightsail CreateKeyPair CreateGUISessionAccessDetails
location CreateKey DescribeKey
m2 GetSignedBluinsightsUrl
managedblockchain CreateAccessor GetAccessor
marketplace-agreement GetAgreementEntitlements
marketplace-reporting GetBuyerDashboard
mediapackage CreateChannel RotateChannelCredentials RotateIngestEndpointCredentials
mwaa CreateCliToken CreateWebLoginToken
mwaa-serverless CreateAirflowUiUrl
odb GetOciOnboardingStatus
pca-connector-scep CreateChallenge GetChallengePassword
pcs RegisterComputeNodeGroupInstance
pinpoint UpdateGcmChannel UpdateBaiduChannel
qbusiness CreateAnonymousWebExperienceUrl
quicksight GenerateEmbedUrlForAnonymousUser GenerateEmbedUrlForRegisteredUser
    GenerateEmbedUrlForRegisteredUserWithIdentity GetDashboardEmbedUrl GetSessionEmbedUrl
redshift GetIdentityCenterAuthToken
redshift-serverless GetIdentityCenterAuthToken
route53domains RetrieveDomainAuthCode TransferDomainToAnotherAwsAccount
route53globalresolver CreateAccessToken GetAccessToken
s3files CreateMountSession
sagemaker StartSession CreatePresignedDomainUrl CreatePresignedNotebookInstanceUrl
    CreatePresignedMlflowTrackingServerUrl CreatePresignedMlflowAppUrl
    CreatePartnerAppPresignedUrl
securityagent UpdateIntegration
signin CreateBearerToken CreateOAuth2TokenWithIAM
snowball GetJobUnlockCode
socialmessaging AssociateWhatsAppBusinessAccount
ssm CreateActivation StartSession ResumeSession GetAccessToken
sso-oidc CreateTokenWithIAM
storagegateway DescribeChapCredentials
wickr CreateDataRetentionBotChallenge GetOidcInfo GetOpentdfConfig RegisterOidcConfig
    RegisterOpentdfConfig
workmail AssumeImpersonationRole
workspaces-thin-client CreateEnvironment
"""

# About things that need not hold a secret. These are answered, unless a field
# named here has a value: a list of apps should not fail because an app can have
# a password. (An API key's "value" comes only if one asks for it, and a VPN's
# configuration has the shared keys in it.)
WATCH = """
amplify basicAuthCredentials: CreateApp GetApp ListApps UpdateApp DeleteApp CreateBranch GetBranch
    ListBranches UpdateBranch DeleteBranch
apigateway value: GetApiKey GetApiKeys GetUsagePlanKey GetUsagePlanKeys
chime SecurityToken: GetBot ListBots UpdateBot
chime-sdk-meetings JoinToken: ListAttendees
codepipeline SecretToken: ListWebhooks PutWebhook
cognito-idp ClientSecret: CreateUserPoolClient DescribeUserPoolClient UpdateUserPoolClient
cognito-idp client_secret private_key: CreateIdentityProvider DescribeIdentityProvider
    UpdateIdentityProvider
dataexchange ApiKey: CreateJob GetAsset GetJob ListJobs ListRevisionAssets UpdateAsset
datasync Password: DescribeLocationFsxOntap DescribeLocationFsxOpenZfs
datazone accessToken authorizationCode jwtToken refreshToken secretAccessKey sessionToken token
    userManagedClientApplicationClientSecret PASSWORD KAFKA_CLIENT_KEYSTORE_PASSWORD
    KAFKA_CLIENT_KEY_PASSWORD KAFKA_SASL_PLAIN_PASSWORD KAFKA_SASL_SCRAM_PASSWORD:
    CreateConnection GetConnection ListConnections UpdateConnection
devicefarm endpoint interactiveEndpoint remoteDriverEndpoint: GetRemoteAccessSession
    ListRemoteAccessSessions StopRemoteAccessSession
directconnect authKey customerRouterConfig: DescribeVirtualInterfaces
ds SharedSecret: DescribeDirectories
ec2 customerGatewayConfiguration preSharedKey: DescribeVpnConnections
eks token: DeleteEksAnywhereSubscription DescribeEksAnywhereSubscription
    ListEksAnywhereSubscriptions UpdateEksAnywhereSubscription
evs solutionKey vsanKey: DeleteEnvironment GetEnvironment
firehose HECToken: DescribeDeliveryStream
gameliftstreams StreamUrl: ListStreamUrls
glue PASSWORD KAFKA_CLIENT_KEYSTORE_PASSWORD KAFKA_CLIENT_KEY_PASSWORD KAFKA_SASL_PLAIN_PASSWORD
    KAFKA_SASL_SCRAM_PASSWORD: GetConnection GetConnections
interconnect activationKey: DeleteConnection GetConnection UpdateConnection
invoicing ProcurementPortalSharedSecret: GetProcurementPortalPreference
iot-managed-integrations AuthenticationMaterial: ListDiscoveredDevices
iotwireless AppKey AppSKey FNwkSIntKey GenAppKey NwkKey NwkSEncKey NwkSKey SNwkSIntKey Value:
    GetWirelessDevice
ivs passphrase: BatchGetChannel GetChannel GetStreamSession UpdateChannel
lexv2-models associatedTranscriptsPassword botLocaleExportPassword: DescribeBotRecommendation
mediapackage password: ConfigureLogs DescribeChannel ListChannels UpdateChannel
pinpoint Credential: DeleteBaiduChannel DeleteGcmChannel GetBaiduChannel GetGcmChannel
quicksight Password: DescribeAssetBundleImportJob
workspaces-thin-client activationCode: GetEnvironment ListEnvironments UpdateEnvironment
"""

# Everything else the search finds: why it is open, then the service and fields.
OPEN = {
    "leads to one file for some minutes, and the agent may read or write it": """
        agent-registry downloadUrl
        amplify artifactUrl logUrl
        amplifygen3 UploadUrl
        artifact documentPresignedUrl
        auditmanager uploadUrl
        backup-external AgentCertificateBundleDownloadUrl AgentDownloadUrl
            SigningCertificateDownloadUrl
        bedrock s3Uri
        bedrock-agent-runtime presignedUrl
        codebuild deepLink s3DeepLink
        codeguru-security s3Url
        cognito-idp PreSignedUrl
        connect Url
        connectparticipant Url
        customer-profiles Url
        datazone uri
        devicefarm jobDetailsUrl testDetailsUrl url
        dms S3ObjectUrl
        ec2 ImportManifestUrl Url
        ecr-public downloadUrl
        endusermessaging mediaDownloadUrl
        gamelift PreSignedLogUrl PreSignedUrl
        gameliftstreams LogFileLocationUri OutputUri
        glue SystemLogsUrl
        groundstation presignedLogUrl
        imagebuilder url
        invoicing DocumentUrl
        iotsitewise url
        lex-models url
        lexv2-models associatedTranscriptsUrl botLocaleExportUrl downloadArtifactsUrl
            downloadUrl testSetDiscrepancyRawOutputUrl uploadUrl
        mailmanager MessageDownloadLink PreSignedUrl
        mturk FileUploadURL
        notifications attachmentDownloadUrl
        omics parametersUri resourceDigestsUri
        partnercentral-account DownloadUrl
        partnercentral-marketing DownloadUrl PublicUrl Url
        partnercentral-selling Url
        qapps csvFileLink presignedUrl
        qbusiness presignedUrl
        qconnect imageIconUrl imageLink imageUrl link mediaUrl smallImageIconUrl url
        quicksight DownloadUrl S3Uri
        resiliencehubv2 deepLink
        sagemaker Url
        security-ir attachmentPresignedUrl
        sesv2 FailedRecordsS3Url S3Url
        snowball JobCompletionReportURI JobFailureLogURI JobSuccessLogURI ManifestURI
            ReturnShippingLabelURI UpdatesURI
        socialmessaging downloadUrl
        ssm SnapshotDownloadUrl
        support url
        taxsettings presignedS3Url
        transcribe RedactedTranscriptFileUri SubtitleFileUris TranscriptFileUri
        wafv2 Url
        wellarchitected downloadUrl
        wisdom url
        workdocs UploadUrl
    """,
    "an address, at which a login or signature is still needed": """
        account WebsiteUrl
        agent-registry-control authorizationUrl discoveryUrl downloadUrl returnUrl url
        amplifybackend OpenIDIssueURL
        amplifygen3 AuthorizationEndpoint GitProviderAuthorizationUrl TokenEndpoint
        apigateway authorizerUri truststoreUri
        apigatewayv2 TruststoreUri
        appflow authCodeUrl authCodeUrls tokenUrl tokenUrls
        appstream RedirectURL ThemeFaviconURL
        assurance authorizationUrl url
        bedrock-agentcore sessionEndpointUrl streamEndpoint
        bedrock-agentcore-control authorizationEndpoint authorizationUrl discoveryUrl
            downloadUrl tokenEndpoint url
        chime OutboundEventsHTTPSEndpoint
        chime-sdk-media-pipelines Url
        cloudwatchomni authorizationUrl
        codepipeline url
        connect GlobalSignInEndpoint
        connectparticipant AuthenticationUrl
        context authorizationUrl mcpServerUrl signInUrl
        continuum codeDiffLink scriptUrl
        credentialbroker sessionUri
        credentialbroker-control allowedSessionBindingUrls authorizationEndpoint tokenEndpoint
        customer-profiles ImageLink Link
        datazone actionLink tokenUrl
        devops-agent authorizationUrl
        ec2 AuthorizationEndpoint PublicSigningKeyEndpoint PublicSigningKeyUrl TokenEndpoint
        ecr downloadUrl
        eks issuerUrl
        elbv2 AuthorizationEndpoint TokenEndpoint
        emr IdpAuthUrl LogUri ServerUrl
        emr-containers authProxyUrl
        endusermessaging agreementUrl
        eventbridgev2 WebhookUrl
        events AuthorizationEndpoint
        firehose AccountUrl Url
        geo-routes Url
        glue TokenUrl
        iam ConsoleDeepLink
        identitystore ProfileUrl
        inspector2 authorizationUrl instanceUrl
        interconnect activationPageUrl
        iot-managed-integrations OAuthAuthorizationUrl authUrl tokenUrl
        iotsitewise ecrUri portalStartUrl startUrl
        kafka TokenEndpointUrl
        kendra URL
        kiro-admin issuerUrl
        lambda URI
        lambda-microvms endpoint
        managedblockchain HttpEndpoint WebSocketEndpoint
        mediaconnect Url
        mediatailor AdDecisionServerUrl
        partnercentral-account CompletionUrl
        partnercentral-marketing AuthorizationUrl
        partnercentral-selling WebsiteUrl
        qbusiness authenticationUrl authorizationUrl tokenUrl
        qconnect sourceURL
        quicksight AuthorizationEndpoint BaseEndpoint ExternalLoginFederationProviderUrl
            LoginPageUrl OAuthAuthorizationEndpointUrl OAuthTokenEndpointUrl TenantUrl
            TokenEndpoint TokenProviderUrl
        sagemaker AuthorizationEndpoint ModelDataUrl TokenEndpoint
        securityagent webhookUrl
        securityhub ActivationUrl
        sesv2 SetupUrl WebsiteURL
        ssm TargetLocationsURL
        sso-admin ApplicationUrl IssuerUrl
        transfer Url
        wickr authorizationEndpoint endSessionEndpoint logoutEndpoint revocationEndpoint
            tokenEndpoint
        workdocs WebUrl
        workspaces AuthorizationUrl ForgotPasswordLink TokenUrl
        workspaces-thin-client desktopEndpoint
        workspaces-web allowedUrls blockedUrls enforcedUrls exemptUrls globalEnforcedUrls
            globalExemptUrls portalEndpoint
    """,
    "a handle that is worth something only in the next signed request": """
        appconfigdata InitialConfigurationToken NextPollConfigurationToken
        artifact termToken
        bedrock offerToken
        bedrock-agentcore partnerAuthorizationReference
        cloudformation RegistrationToken RegistrationTokenList
        codepipeline token
        cognito-sync SyncSessionToken
        config ResultToken
        ec2 PurchaseToken
        efs CreationToken
        entityresolution token
        glue ViewVersionToken
        inspector previewToken
        kendra FeedbackToken
        kinesisanalyticsv2 ConditionalToken
        kms GrantToken ImportToken
        lakeformation WorkUnitToken
        lambda CheckpointToken
        license-manager LicenseConsumptionToken SignedToken
        lightsail nextBackwardToken nextForwardToken
        logs nextBackwardToken nextForwardToken
        neptunedata token
        payment-cryptography ExportToken ImportToken
        pinpoint UpdatedToken
        qconnect nextChunkToken nextMessageToken
        s3tables versionToken
        sagemaker CallbackToken
        servicecatalog CopyProductToken PortfolioShareToken
        stepfunctions taskToken
        swf taskToken
        taxsettings taxDocumentAccessToken
        xray RetrievalToken
    """,
    "proves that a domain or account is one's own, and is meant to be published": """
        continuum codeChallenge token
        ec2 TokenValue
        iot registrationCode
        marketplace-discovery challenge
        securityagent token
        ses VerificationToken
    """,
    "the name or place of a secret, not the secret": """
        amplifyuibuilder tokenReference
        apigateway authorizerCredentials credentials
        appintegrations CredentialProviderIdentifier
        appmesh privateKey
        apprunner RuntimeEnvironmentSecrets
        batch credentialsParameter
        bedrock-agentcore-control apiKeySecretJsonKey appSecretJsonKey
            authorizationPrivateKeyJsonKey authorizationTokenJsonKey clientSecretJsonKey
            credentialPrefix walletSecretJsonKey
        codebuild credential
        codedeploy tokenNameList
        credentialbroker-control apiKeySecretJsonKey clientSecretJsonKey credentialProvider
        devops-agent apiKeyHeader
        ec2 SqlServerCredentials
        ecs credentialSpecs credentialsParameter
        eventbridgev2 TokenHttpHeader
        fsx DomainJoinServiceAccountSecret
        iam ServiceCredentialAlias
        iot secretKey
        kafka SecretArnList
        kendra Credentials
        license-manager TokenProperties
        lightsail passwordField
        mediaconvert CertificateSecret
        medialive PasswordParam
        mediapackage CdnIdentifierSecret
        mediapackage-vod CdnIdentifierSecret
        mediatailor SecretStringKey
        qbusiness secretsRole
        quicksight PasswordButtonXpath PasswordFieldXpath
        secretsmanager SecretVersionsToStages
        securityhub Credential CredentialProvider CredentialsParameter
        transfer OrderedUserSecretVersionStages
    """,
    "Amazon blanks it or leaves it out": """
        appstream AccountPassword
        cloudextensions literal
        codebuild secret
        dms AsmPassword AuthPassword Password SaslPassword SslClientKeyPassword
        docdb MasterUserPassword
        ec2 ClientSecret
        elbv2 ClientSecret
        emr ADDomainJoinPassword CrossRealmTrustPrincipalPassword KdcAdminPassword
        eventbridgev2 Password SecretValue
        fsx FsxAdminPassword
        iam Base32StringSeed
        lightsail masterUserPassword secretAccessKey
        neptune MasterUserPassword
        rds MasterUserPassword
        redshift MasterUserPassword
        securityhub MasterUserPassword PreSharedKey
    """,
    "a setting that somebody wrote into an ordinary object, and seldom a login": """
        dms SecurityDbEncryption
        glue AuthToken
        grafana grafanaToken
        iot token
        medialive Token
        pipes Database DbUser
        rds InitQuery
    """,
    "worth nothing without a login of its own": """
        chime-sdk-identity DeviceToken VoipDeviceToken
        cloudhsmv2 PreCoPassword
        datasync AccessKey
        ec2 PasswordData
        eks activationCode
        wafv2 APIKey
        workspaces RegistrationCode
    """,
    "data that the agent asked to have decrypted or made up": """
        kms Plaintext PrivateKeyCiphertextBlob PrivateKeyPlaintext SharedSecret
            SharedSecretCiphertextBlob
        payment-cryptography-data PlainText
        secretsmanager RandomPassword
    """,
    "not a secret, whatever its name": """
        accessanalyzer secretPolicy
        amplifygen3 TokenRequestParams TokenValidations
        apigateway authorization
        apigatewayv2 ApiKeySelectionExpression
        appflow tokenUrlCustomProperties
        bedrock-agentcore-control customParameters tokenEndpointAuthMethods
        cloudsearch JapaneseTokenizationDictionary
        cognito-idp CreateAuthChallenge DefineAuthChallenge PreTokenGeneration
            VerifyAuthChallengeResponse
        connect SecondaryEmail
        continuum value
        datazone tokenUrlParametersMap
        devops-agent webIdentityTokenAudiences
        devops-guru LogAnomalyToken
        glue TokenUrlParametersMap
        guardduty AuthorizationAssessment CredentialCompromise
        iot tokenSigningPublicKeys
        iotwireless Fingerprint
        lightsail cookiesAllowList
        location AllowReferers
        logs tokenString
        marketplace-catalog SourceAuthorization
        payment-cryptography-data AuthorizationRequestKeyCheckValue
        quicksight Email PlainText
        rekognition HumanLoopActivationConditionsEvaluationResults HumanLoopActivationReasons
        route53-recovery-readiness CrossAccountAuthorization CrossAccountAuthorizations
        sagemaker HumanLoopActivationConditions
        securityhub ApiKeySelectionExpression ApiKeySource
        textract HumanLoopActivationConditionsEvaluationResults HumanLoopActivationReasons
        verifiedpermissions principalIdClaim
        wafv2 ExcludedCookies IncludedCookies TokenDomains
        wickr tokenEndpointAuthMethodsSupported
    """,
}

# Refused in making.rs in words of its own, as is all of sts but these.
HAND = {("s3", "CreateSession"), ("s3control", "GetDataAccess")}
STS_OPEN = {"DecodeAuthorizationMessage", "GetAccessKeyInfo", "GetCallerIdentity"}

NAME = re.compile(
    r"secret|token|password|passwd|passphrase|credential|private_?key|api_?key|access_?key"
    r"|(auth|mac|license|shared|session|stream)_?key|authorization|activation|(registration|auth"
    r"|user|device|unlock|onetime)_?code|jwt|assertion|plaintext|preshared|challenge|bearer|cookie"
    r"|StringSeed|(?-i:OTP|PSK)",
    re.I,
)
NOT_NAME = re.compile(
    r"(next|pagination|continuation|page|client|request|idempotency|update|revision|lock|change"
    r"|sync|sequence\w*|paging)_?tokens?$"
    r"|(arns?|ids?|names?|types?|status|state|date|time|at|count|enabled|version|format|expir\w*"
    r"|duration|in|days|minutes|hours|seconds|tokens|updated|set|algorithm|spec|size|length|usage"
    r"|method|mode|limit|scopes?)$",
    re.I,
)
LINK = re.compile(r"(ur[li]|link|endpoint)s?$", re.I)
LINK_TEXT = re.compile(
    r"pre-?signed|token|expire|valid for|one-time|single sign|sign[- ]?in|log[- ]?in|temporary"
    r"|authenticat|embed|session|minutes|secure",
    re.I,
)
TEXT = re.compile(
    r"password|passphrase|private key|secret (access )?key|shared secret|api key|bearer"
    r"|(authentication|security|session|access) token|authorization (code|token)|credential",
    re.I,
)


def services(data):
    """Every version of every service: a service answers to the old ones too."""
    for name in sorted(os.listdir(data)):
        if os.path.isdir(os.path.join(data, name)):
            for version in sorted(os.listdir(os.path.join(data, name))):
                files = os.listdir(os.path.join(data, name, version))
                if any(f.startswith("service-2.json") for f in files):
                    yield name, read(os.path.join(data, name, version, "service-2.json"))


def suspects(shapes, shape, seen=(), field=None, text=""):
    """The fields anywhere in an answer that could hold a login."""
    s = shapes[shape]
    if shape in seen:
        return
    seen += (shape,)
    if s["type"] == "structure":
        for name, m in s.get("members", {}).items():
            hidden = "sensitive: " if m.get("sensitive") else ""
            yield from suspects(
                shapes, m["shape"], seen, name, hidden + m.get("documentation", "")
            )
    elif s["type"] in ("list", "map"):
        inner = s["member" if s["type"] == "list" else "value"]["shape"]
        yield from suspects(shapes, inner, seen, field, text)
    elif s["type"] in ("string", "blob") and field and not s.get("enum"):
        hidden = s.get("sensitive") or text.startswith("sensitive: ")
        text = re.sub("<[^>]+>", "", text + " " + s.get("documentation", ""))
        by_name = NAME.search(field) and not NOT_NAME.search(field)
        link = LINK.search(field) and (hidden or LINK_TEXT.search(text))
        by_text = hidden and TEXT.search(field + " " + text) and not NOT_NAME.search(field)
        if by_name or link or by_text:
            yield field


def read(path):
    return json.load(gzip.open(path + ".gz") if os.path.exists(path + ".gz") else open(path))


def addresses(data):
    """Every address of a service, and the name its requests are signed for."""
    for name in sorted(os.listdir(data)):
        for version in sorted(os.listdir(os.path.join(data, name))) if "." not in name else []:
            folder = os.path.join(data, name, version)
            files = {f.split(".")[0] for f in os.listdir(folder)}
            if not files >= {"service-2", "endpoint-rule-set-1"}:
                continue
            meta = read(os.path.join(folder, "service-2.json"))["metadata"]
            usual = meta.get("signingName", meta["endpointPrefix"])
            todo = [read(os.path.join(folder, "endpoint-rule-set-1.json"))]
            while todo:
                x = todo.pop()
                if not isinstance(x, (dict, list)):
                    continue
                todo += x.values() if isinstance(x, dict) else x
                if isinstance(x, dict) and "://" in str(x.get("url")):
                    for how in x.get("properties", {}).get("authSchemes") or [{}]:
                        yield x["url"], how.get("signingName") or usual
    for partition in read(os.path.join(data, "endpoints.json"))["partitions"]:
        for service, x in partition["services"].items():
            for y in [x.get("defaults", {}), *x["endpoints"].values()]:
                signed = y.get("credentialScope", {}).get("service")
                if signed:
                    yield "https://" + y.get("hostname", service + ".amazonaws.com"), signed


def odd_names(data):
    """Services whose name in a signature does not resemble that in the address."""
    odd = set()
    for url, signed in addresses(data):
        host = re.sub(r"\{\w*#\w*[dD]nsSuffix\}", "amazonaws.com", url.split("/")[2])
        host = re.sub(r"\{\w*#?\w*Region\w*\}|\{\w*#name\}", "us-east-1", host)
        found = re.fullmatch(r"(.+?)\.(amazonaws\.(com(\.cn)?|eu)|api\.aws|on\.aws)", host)
        if not found:
            continue
        labels = found[1].split(".")
        region = r"[a-z]{2,4}(-[a-z]+)+-\d+|global|dualstack|vpce|us-gov"
        while labels[1:] and re.fullmatch(region, labels[-1]):
            labels.pop()
        label, signed = labels[-1].removesuffix("-fips"), signed.lower()
        alike = label.startswith(signed) or signed.startswith(label)
        if not (alike or ("-" + label).endswith("-" + signed) or "{" in label):
            odd.add((label, signed))
    return sorted(odd)


def by_service(text):
    """A line for each service, which may go on in deeper lines below it."""
    found = collections.defaultdict(set)
    for line in textwrap.dedent(text).strip().replace("\n    ", " ").split("\n"):
        service, *words = line.split()
        found[service].update(words)
    return found


def wire_names(shapes, shape, seen=()):
    """What an answer calls its texts, keys of tables included; `*` is any key."""
    s = shapes[shape]
    if shape in seen:
        return
    seen += (shape,)
    if s["type"] == "structure":
        for name, m in s.get("members", {}).items():
            if shapes[m["shape"]]["type"] in ("string", "blob"):
                yield m.get("locationName", name)
            yield from wire_names(shapes, m["shape"], seen)
    elif s["type"] == "list":
        yield from wire_names(shapes, s["member"]["shape"], seen)
    elif s["type"] == "map":
        yield from shapes[s["key"]["shape"]].get("enum", "*")
        yield from wire_names(shapes, s["value"]["shape"], seen)


def plain(field):
    return re.sub("[_-]", "", field).lower()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--data")
    parser.add_argument("--all")
    args = parser.parse_args()
    if not args.data:
        import botocore

        args.data = os.path.join(os.path.dirname(botocore.__file__), "data")
    version = re.search(
        r"__version__ = '(.+)'", open(os.path.join(args.data, "..", "__init__.py")).read()
    ).group(1)

    refuse = by_service(REFUSE)
    watch = collections.defaultdict(dict)
    for line in textwrap.dedent(WATCH).strip().replace("\n    ", " ").split("\n"):
        words, calls = line.split(":")
        service, *fields = words.split()
        watch[service].update((c, {plain(f) for f in fields}) for c in calls.split())
    opened = collections.defaultdict(set)
    for text in OPEN.values():
        for service, fields in by_service(text.rstrip()).items():
            opened[service].update(fields)
    # Refused by hand in making.rs, in every service.
    here = os.path.dirname(os.path.abspath(__file__))
    making = open(os.path.join(here, "../src/gate/aws/making.rs")).read()
    by_hand = set(re.findall(r'"(\w+)"', making.split("const MAKING")[1].split("];")[0]))
    # The names that catch.rs looks for in every answer.
    catch = open(os.path.join(here, "../src/gate/http/catch.rs")).read()
    caught = set(re.findall(r'"(\w+)"', catch.split("const NAMES")[1].split("];")[0]))

    table = collections.defaultdict(list)
    names = {}
    every = []
    undecided = []
    found = {}
    left = {s: refuse[s] | set(watch[s]) for s in {*refuse, *watch}}
    for service, model in services(args.data):
        meta = model["metadata"]
        rest = meta["protocol"].startswith("rest")
        signing = meta.get("signingName", meta["endpointPrefix"]).lower()
        names.setdefault(service, set()).update(
            {signing, meta["endpointPrefix"].split(".")[-1].lower()}
        )
        routes = collections.Counter()
        for op in model["operations"].values():
            path, _, query = op["http"].get("requestUri", "/").partition("?")
            routes[op["http"]["method"], path, query.split("=")[0]] += 1
        for name, op in model["operations"].items():
            # Without a signature the gate has no part in it, and the agent
            # needs no key of ours to call it.
            auth = op.get("auth") or [op.get("authtype") or meta.get("signatureVersion", "v4")]
            signed = any("v4" in a or a == "v4" for a in auth)
            refused = name in refuse[service]
            fields = watch[service].get(name, set())
            left.get(service, set()).discard(name)
            method, uri = op["http"]["method"], op["http"].get("requestUri", "/")
            path, _, query = uri.partition("?")
            row = name
            if rest and (refused or fields):
                # The value matters only where it tells two calls apart.
                key = query.split("=")[0]
                query = query if routes[method, path, key] > 1 else key
                if "+}" in path:
                    sys.exit(f"{service} {name}: making.rs cannot match a path like {path}")
                row = f"{name} {method} {path}{'?' + query if query else ''}"
            row += " =" + ",".join(sorted(fields)) if fields else ""
            if (refused or fields) and row not in table[service]:
                table[service].append(row)
            by_name = name.lower() in by_hand or (service, name) in HAND
            by_name |= service == "sts" and name not in STS_OPEN
            every.append(
                (signing, meta["endpointPrefix"], meta["protocol"], name, method, uri,
                 "refused" if refused or by_name else "watched" if fields else "open")
            )
            if refused or by_name or not signed or "output" not in op:
                continue
            for field in sorted(set(suspects(model["shapes"], op["output"]["shape"]))):
                if field not in opened[service] and plain(field) not in fields:
                    undecided.append(f"{service} {name} {field}")
            there = {plain(f) for f in wire_names(model["shapes"], op["output"]["shape"])}
            found.setdefault((service, name), set()).update(there)
            # Of a call in WATCH only the fields named there are looked at.
            cut = there & caught - {plain(f) for f in opened[service]}
            if cut and not fields:
                sys.exit(f"{service} {name} is open but would be cut off at {cut}")
    if any(left.values()):
        sys.exit(f"no such calls: { {s: c for s, c in left.items() if c} }")
    for (service, name), there in found.items():
        missing = watch[service].get(name, set()) - there
        if missing and "*" not in there:
            sys.exit(f"{service} {name} has no field {missing}")
    if undecided:
        sys.exit("undecided:\n" + "\n".join(undecided))
    if args.all:
        with open(args.all, "w") as f:
            f.writelines("\t".join(row) + "\n" for row in every)

    print("//! Made by scripts/aws_key_calls.py, do not edit. The calls whose answer holds")
    print(f"//! a key or a login, from Amazon's descriptions in botocore {version}.")
    print("//!")
    print("//! The names a service goes by, then its calls: the name, and for a service that")
    print("//! goes by method and path, those too. With `=` the call is answered, unless one")
    print("//! of the fields behind it has a value.")
    print()
    print("pub const CALLS: &[(&str, &str)] = &[")
    for service, rows in sorted(table.items()):
        print(f'    (\n        "{" ".join(sorted(names[service]))}",\n        "')
        for row in sorted(rows):
            print(row)
        print('",\n    ),')
    print("];")
    print()
    print("/// The name in a service's address, and one that requests to it are signed for,")
    print("/// where these are not alike.")
    print("pub const SIGNED_AS: &[(&str, &str)] = &[")
    for label, signed in odd_names(args.data):
        print(f'    ("{label}", "{signed}"),')
    print("];")


main()
