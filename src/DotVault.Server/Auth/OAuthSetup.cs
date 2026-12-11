using System.Net;
using System.Security.Claims;
using System.Text.Json;
using DotVault.Server.Configuration;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

namespace DotVault.Server.Auth;

public static class OAuthSetup
{
    public const string AdminPolicyName = "DotVaultAdmin";
    public const string AuthenticatedPolicyName = "DotVaultAuthenticated";

    public static IServiceCollection AddDotVaultAuth(this IServiceCollection services, IConfiguration configuration)
    {
        var authMode = configuration[$"{DotVaultServerOptions.SectionName}:Auth:Mode"]?.Trim();
        var isBearerMode = string.Equals(authMode, AuthOptions.ModeBearer, StringComparison.OrdinalIgnoreCase);

        if (isBearerMode)
            RegisterBearerAuth(services);
        else
            RegisterOAuthJwtAuth(services);

        services.AddHttpContextAccessor();
        services.AddScoped<AdminAccessEvaluator>();
        services.AddScoped<IAuthorizationHandler, DotVaultAdminAuthorizationHandler>();
        services.AddAuthorization();
        services.AddOptions<AuthorizationOptions>()
            .Configure<IOptions<DotVaultServerOptions>>((auth, serverOpts) =>
                ConfigureAuthorizationPolicies(auth));

        services.AddOptions<ForwardedHeadersOptions>()
            .Configure<IOptions<DotVaultServerOptions>>((forwarded, serverOpts) =>
                ConfigureForwardedHeaders(forwarded, serverOpts.Value.Auth.ForwardedHeaders));

        return services;
    }

    private static void RegisterBearerAuth(IServiceCollection services)
    {
        services.AddAuthentication(DotVaultAuthClaims.SchemeName)
            .AddScheme<DotVaultBearerAuthenticationOptions, DotVaultBearerAuthenticationHandler>(
                DotVaultAuthClaims.SchemeName, _ => { });
    }

    private static void RegisterOAuthJwtAuth(IServiceCollection services)
    {
        services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
        services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
            .Configure<IOptions<DotVaultServerOptions>>((jwt, serverOpts) =>
                ConfigureJwtBearer(jwt, serverOpts.Value.Auth));
    }

    public static void NormalizeRoleClaims(ClaimsPrincipal? principal, string rolesClaim)
    {
        if (principal?.Identity is not ClaimsIdentity identity)
            return;

        var existing = identity.FindAll(ClaimTypes.Role)
            .Select(c => c.Value)
            .ToHashSet(StringComparer.Ordinal);

        foreach (var role in ExtractRoles(identity, rolesClaim).ToList())
        {
            if (existing.Add(role))
                identity.AddClaim(new Claim(ClaimTypes.Role, role));
        }
    }

    private static void ConfigureJwtBearer(JwtBearerOptions jwt, AuthOptions auth)
    {
        var oauth = auth.OAuth;
        jwt.MetadataAddress = oauth.MetadataAddress;
        jwt.RequireHttpsMetadata = oauth.RequireHttpsMetadata;
        jwt.MapInboundClaims = false;
        jwt.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = oauth.Issuer,
            ValidateAudience = true,
            ValidAudience = oauth.Audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            RoleClaimType = ClaimTypes.Role
        };
        jwt.Events = new JwtBearerEvents
        {
            OnMessageReceived = ctx => HandleJwtMessageReceived(ctx, auth.RequestHeader),
            OnTokenValidated = ctx =>
            {
                NormalizeRoleClaims(ctx.Principal, oauth.RolesClaim);
                return Task.CompletedTask;
            }
        };
    }

    private static Task HandleJwtMessageReceived(MessageReceivedContext ctx, string? customHeader)
    {
        if (string.IsNullOrWhiteSpace(customHeader))
            return Task.CompletedTask;

        if (AuthHeaderExtractor.TryExtractBearerToken(ctx.Request.Headers, customHeader, out var token, out var headerPresent))
            ctx.Token = token;
        else if (headerPresent)
            ctx.Fail("Malformed bearer authorization header.");

        return Task.CompletedTask;
    }

    private static void ConfigureAuthorizationPolicies(AuthorizationOptions auth)
    {
        auth.AddPolicy(AuthenticatedPolicyName, policy => policy.RequireAuthenticatedUser());
        auth.AddPolicy(AdminPolicyName, policy => policy
            .RequireAuthenticatedUser()
            .AddRequirements(new DotVaultAdminRequirement()));
    }

    internal static void ConfigureForwardedHeaders(ForwardedHeadersOptions options, ForwardedHeadersConfig config)
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor
            | ForwardedHeaders.XForwardedProto
            | ForwardedHeaders.XForwardedPrefix;
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();
        if (!config.Enabled)
            return;

        foreach (var proxy in config.KnownProxies)
            options.KnownProxies.Add(IPAddress.Parse(proxy));

        foreach (var network in config.KnownNetworks)
            options.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
    }

    private static IEnumerable<string> ExtractRoles(ClaimsIdentity identity, string rolesClaim)
    {
        foreach (var claim in identity.FindAll(rolesClaim))
        {
            foreach (var role in ParseRoleClaimValue(claim.Value))
                yield return role;
        }
    }

    private static IEnumerable<string> ParseRoleClaimValue(string rawValue)
    {
        var trimmed = rawValue.Trim();
        if (trimmed.Length == 0)
            return [];

        if (!trimmed.StartsWith('['))
            return [trimmed];

        try
        {
            var parsed = JsonSerializer.Deserialize<string[]>(trimmed);
            return parsed?.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r.Trim()) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }
}
