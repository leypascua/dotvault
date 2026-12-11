using DotVault.Server.Configuration;
using Xunit;

namespace DotVault.Server.Tests.Configuration;

public sealed class DotEnvWriterTests
{
    [Fact]
    public void SerializeOnboardingEnv_RoundTripsWindowsPathsAndSqlServerConnectionStrings()
    {
        var doc = new OnboardingEnvDocument(
            EnvironmentName: "Production",
            DatabaseProvider: "SqlServer",
            DatabaseConnectionString: @"Server=db\SQLEXPRESS;Database=DotVault;User Id=sa;Password=""P@ss\word"";TrustServerCertificate=True;",
            OAuthMetadataAddress: "https://idp.example.com/.well-known/openid-configuration",
            OAuthIssuer: "https://idp.example.com",
            OAuthAudience: "dotvault-api",
            OAuthRolesClaim: "roles",
            OAuthAdminRole: "dotvault.admin",
            OAuthClientIdClaim: "azp",
            OAuthRequireHttpsMetadata: true,
            CacheSecretTtlMinutes: 30,
            KmsKekLifetimeDays: 60,
            KmsPath: @"C:\ProgramData\DotVault",
            ForwardedHeadersEnabled: true,
            KnownProxies: ["10.0.0.1"],
            KnownNetworks: ["10.20.0.0/16"]);

        var serialized = DotEnvWriter.SerializeOnboardingEnv(doc, new DateTimeOffset(2026, 12, 8, 12, 0, 0, TimeSpan.Zero));
        Assert.True(serialized.IsSuccess);

        var parsed = DotEnvLoader.Parse(serialized.Value.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries));
        Assert.Equal("true", parsed["DOTVAULT_SERVER_INITIALIZED"]);
        Assert.Equal("SqlServer", parsed["DOTVAULT_SERVER_DB_PROVIDER"]);
        Assert.Equal(doc.DatabaseConnectionString, parsed["DOTVAULT_SERVER_DB_CONNECTION_STRING"]);
        Assert.Equal(doc.OAuthMetadataAddress, parsed["DOTVAULT_SERVER_OAUTH_METADATA_ADDRESS"]);
        Assert.Equal(doc.OAuthIssuer, parsed["DOTVAULT_SERVER_OAUTH_ISSUER"]);
        Assert.Equal("30", parsed["DOTVAULT_SERVER_CACHE_SECRET_TTL_MINUTES"]);
        Assert.Equal("60", parsed["DOTVAULT_SERVER_KMS_KEK_LIFETIME_DAYS"]);
        Assert.Equal(@"C:\ProgramData\DotVault", parsed["DOTVAULT_SERVER_KMS_PATH"]);
        Assert.Equal("true", parsed["DOTVAULT_SERVER_FORWARDED_HEADERS_ENABLED"]);
        Assert.Equal("10.0.0.1", parsed["DotVault__Server__Auth__ForwardedHeaders__KnownProxies__0"]);
        Assert.Equal("10.20.0.0/16", parsed["DotVault__Server__Auth__ForwardedHeaders__KnownNetworks__0"]);
    }

    [Theory]
    [InlineData("line1\nINJECTED=true")]
    [InlineData("line1\rINJECTED=true")]
    [InlineData("null\0byte")]
    public void FormatLine_RejectsNewlineAndNullByteInjection(string badValue)
    {
        var result = DotEnvWriter.FormatLine("DOTVAULT_SERVER_OAUTH_ISSUER", badValue);
        Assert.True(result.IsFailure);
        Assert.Equal("InvalidEnvValue", result.Error.Code);
    }
}
