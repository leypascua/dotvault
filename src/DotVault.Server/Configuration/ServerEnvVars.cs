namespace DotVault.Server.Configuration;

public static class ServerEnvVars
{
    public const string Initialized = "DOTVAULT_SERVER_INITIALIZED";
    public const string OnboardingToken = "DOTVAULT_SERVER_ONBOARDING_TOKEN";
    public const string PathBase = "DOTVAULT_SERVER_PATH_BASE";
    public const string ForwardedHeadersEnabled = "DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED";
    public const string ExtraCaCert = "DOTVAULT_SERVER_EXTRA_CA_CERT";

    public const string DbProvider = "DOTVAULT_SERVER_DB_PROVIDER";
    public const string DbConnectionString = "DOTVAULT_SERVER_DB_CONNECTION_STRING";
    public const string CacheSecretTtlMinutes = "DOTVAULT_SERVER_CACHE_SECRET_TTL_MINUTES";

    public const string KmsType = "DOTVAULT_SERVER_KMS_TYPE";
    public const string KmsKekLifetimeDays = "DOTVAULT_SERVER_KMS_KEK_LIFETIME_DAYS";
    public const string KmsPath = "DOTVAULT_SERVER_KMS_PATH";
    public const string KmsMasterKey = "DOTVAULT_SERVER_KMS_MASTER_KEY";
    public const string KmsMasterKeyFile = "DOTVAULT_SERVER_KMS_MASTER_KEY_FILE";

    public const string TransportEncryptionMode = "DOTVAULT_SERVER_TRANSPORT_ENCRYPTION_MODE";
    public const string TransportKeyRotationHours = "DOTVAULT_SERVER_TRANSPORT_KEY_ROTATION_HOURS";
    public const string TransportKeyGraceMinutes = "DOTVAULT_SERVER_TRANSPORT_KEY_GRACE_MINUTES";

    public const string AuthMode = "DOTVAULT_SERVER_AUTH_MODE";
    public const string AuthRequestHeader = "DOTVAULT_SERVER_AUTH_REQUEST_HEADER";

    public const string BearerDefaultTokenLifetimeDays = "DOTVAULT_SERVER_BEARER_DEFAULT_TOKEN_LIFETIME_DAYS";
    public const string BearerMaxTokenLifetimeDays = "DOTVAULT_SERVER_BEARER_MAX_TOKEN_LIFETIME_DAYS";
    public const string BearerRotationGraceMinutes = "DOTVAULT_SERVER_BEARER_ROTATION_GRACE_MINUTES";
    public const string BearerAllowSelfRotation = "DOTVAULT_SERVER_BEARER_ALLOW_SELF_ROTATION";

    public const string OAuthMetadataAddress = "DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS";
    public const string OAuthIssuer = "DOTVAULT_SERVER_OAUTH_ISSUER";
    public const string OAuthAudience = "DOTVAULT_SERVER_OAUTH_AUDIENCE";
    public const string OAuthRolesClaim = "DOTVAULT_SERVER_OAUTH_ROLES_CLAIM";
    public const string OAuthAdminRole = "DOTVAULT_SERVER_OAUTH_ADMIN_ROLE";
    public const string OAuthClientIdClaim = "DOTVAULT_SERVER_OAUTH_CLIENT_ID_CLAIM";
    public const string OAuthRequireHttpsMetadata = "DOTVAULT_SERVER_OAUTH_REQUIRE_HTTPS_METADATA";

    public const string Environment = "DOTVAULT_SERVER_ENVIRONMENT";
    public const string ConfigDir = "DOTVAULT_SERVER_CONFIG_DIR";
    public const string InstallDbConnectionString = "DOTVAULT_SERVER_INSTALL_DB_CONNECTION_STRING";
    public const string RuntimeDbConnectionString = "DOTVAULT_SERVER_RUNTIME_DB_CONNECTION_STRING";
}
