#if NETFRAMEWORK
using System.Collections.Specialized;
using System.Configuration;
using System.Net;
using System.ServiceModel.Configuration;
using System.Xml;
using DotVault.Client.Legacy;
using DotVault.Client.Tests.Unit;
using Xunit;

namespace DotVault.Client.Tests.Legacy;

public sealed class DotVaultConfigurationBuilderTests : IDisposable
{
    private readonly string _tempDir;

    public DotVaultConfigurationBuilderTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "dotvault-legacy-cfg-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void ProcessAppSettings_ExpandsPlaceholdersAndLeavesLiteralsUntouched()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Production",
            ["path"] = "/"
        }, client);

        var section = new AppSettingsSection();
        section.Settings.Add("ApiUrl", "${API_URL}");
        section.Settings.Add("ApiTimeoutSeconds", "30");
        section.Settings.Add("WithDefault", "${MISSING_KEY:-fallback-val}");

        builder.ProcessConfigurationSection(section);

        Assert.Equal("https://api.prod.example", section.Settings["ApiUrl"].Value);
        Assert.Equal("30", section.Settings["ApiTimeoutSeconds"].Value);
        Assert.Equal("fallback-val", section.Settings["WithDefault"].Value);
    }

    [Fact]
    public void ProcessAppSettings_MissingSecretThrowsUnlessOptional()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);

        var strictBuilder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Production",
            ["path"] = "/"
        }, client);
        var strictSection = new AppSettingsSection();
        strictSection.Settings.Add("Missing", "${DOES_NOT_EXIST}");

        var ex = Assert.Throws<DotVaultException>(() => strictBuilder.ProcessConfigurationSection(strictSection));
        Assert.Equal("MissingSecret", ex.ErrorCode);

        var optionalBuilder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Production",
            ["path"] = "/",
            ["optional"] = "true"
        }, client);
        var optionalSection = new AppSettingsSection();
        optionalSection.Settings.Add("Missing", "${DOES_NOT_EXIST}");

        optionalBuilder.ProcessConfigurationSection(optionalSection);
        Assert.Equal("${DOES_NOT_EXIST}", optionalSection.Settings["Missing"].Value);
    }

    [Fact]
    public void ProcessConnectionStrings_ReplacesByNameAndExpandsPlaceholders()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Production",
            ["path"] = "/ConnectionStrings"
        }, client);

        var section = new ConnectionStringsSection();
        section.ConnectionStrings.Add(new ConnectionStringSettings("OrdersDatabase", "server=(local);database=placeholder;"));
        section.ConnectionStrings.Add(new ConnectionStringSettings("HybridDb", "Server=sql;Password=${DB_PASS};"));
        section.ConnectionStrings.Add(new ConnectionStringSettings("UntouchedDb", "Server=local;"));

        builder.ProcessConfigurationSection(section);

        Assert.Equal("Server=prod;Database=ops;User Id=svc;", section.ConnectionStrings["OrdersDatabase"].ConnectionString);
        Assert.Equal("Server=sql;Password=s3cr3t;", section.ConnectionStrings["HybridDb"].ConnectionString);
        Assert.Equal("Server=local;", section.ConnectionStrings["UntouchedDb"].ConnectionString);
    }

    [Fact]
    public void ProcessConfigurationSection_DoesNotDeadlockSingleThreadedSynchronizationContext()
    {
        using var handler = CreateStubVaultHandler(asyncDelayMs: 25);
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Production",
            ["path"] = "/"
        }, client);

        var prevContext = SynchronizationContext.Current;
        var hostileContext = new ThrowingSynchronizationContext();
        SynchronizationContext.SetSynchronizationContext(hostileContext);
        try
        {
            var section = new AppSettingsSection();
            section.Settings.Add("ApiUrl", "${API_URL}");

            builder.ProcessConfigurationSection(section);

            Assert.Equal("https://api.prod.example", section.Settings["ApiUrl"].Value);
            Assert.Equal(0, hostileContext.PostCount);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(prevContext);
        }
    }

    [Fact]
    public void ProcessConfigurationSection_ReadsLocalSecretsFileInDevelopmentMode()
    {
        var file = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(file, """
            {
              "context": "Acme.OrdersApi",
              "secrets": {
                "/": { "API_URL": "https://localhost:5055" },
                "/ConnectionStrings": { "OrdersDatabase": "Server=(localdb)\\MSSQLLocalDB;" }
              }
            }
            """);

        var env = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_ACME_ORDERSAPI_DEVELOPMENT_LOCAL_SECRETS"] = file
        };

        var appBuilder = new DotVaultConfigurationBuilder
        {
            EnvironmentReaderOverride = k => env.TryGetValue(k, out var v) ? v : null
        };
        appBuilder.Initialize("OpsLocal", new NameValueCollection
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Development",
            ["path"] = "/"
        });

        var appSection = new AppSettingsSection();
        appSection.Settings.Add("ApiUrl", "${API_URL}");
        appBuilder.ProcessConfigurationSection(appSection);

        Assert.Equal("https://localhost:5055", appSection.Settings["ApiUrl"].Value);
    }

    [Fact]
    public void ProcessRawXml_ExpandsAttributesTextAndCDataWithXmlEscapingAndSkipsComments()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(CreateServiceModelAttrs(), client);

        var xml = LoadElement("""
            <customSection configBuilders="${SHOULD_NOT_EXPAND}" rootUrl="${DataServiceUrl}">
              <!-- <endpoint address="${COMMENTED_OUT_SECRET}" /> -->
              <?custom ${IGNORED_PI} ?>
              <endpoint address="${CloudPiiServiceUrl}" timeout="${MissingTimeout:-00:01:30}" />
              <headerValue>${ApiHeaderValue}</headerValue>
              <rawTemplate><![CDATA[https://${ServiceHost}/v1?a=1&b=${ApiHeaderValue}]]></rawTemplate>
            </customSection>
            """);

        var processed = builder.ProcessRawXml(xml);

        Assert.Equal("${SHOULD_NOT_EXPAND}", processed.Attributes!["configBuilders"]!.Value);
        Assert.Equal("https://svc.prod.example/data.svc?tenant=acme&mode=fast", processed.Attributes["rootUrl"]!.Value);
        Assert.Contains("&amp;", processed.OuterXml);
        Assert.Equal("https://svc.prod.example/pii.svc", processed.SelectSingleNode("endpoint/@address")!.Value);
        Assert.Equal("00:01:30", processed.SelectSingleNode("endpoint/@timeout")!.Value);
        Assert.Equal("hdr&<1>", processed.SelectSingleNode("headerValue")!.InnerText);
        Assert.Equal("https://svc.prod.example/v1?a=1&b=hdr&<1>", processed.SelectSingleNode("rawTemplate")!.InnerText);
        Assert.Contains("${COMMENTED_OUT_SECRET}", processed.OuterXml);
        Assert.Contains("${IGNORED_PI}", processed.OuterXml);
        Assert.Single(handler.Requests);
    }

    [Fact]
    public void ProcessRawXml_SkipsRemoteFetchWhenNoExpandablePlaceholdersExist()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(CreateServiceModelAttrs(), client);

        var plain = LoadElement("""
            <client configBuilders="${IGNORED_BUILDER_ATTR}">
              <!-- <endpoint address="${COMMENT_ONLY}" /> -->
              <?pi ${PI_ONLY} ?>
              <endpoint name="Static" address="https://static.example/svc" />
            </client>
            """);

        var result = builder.ProcessRawXml(plain);

        Assert.Same(plain, result);
        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void ProcessRawXml_MissingSecretAndFetchFailureRespectOptionalFlag()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);

        var strictBuilder = CreateBuilder(CreateServiceModelAttrs(), client);
        var strictXml = LoadElement("""<client><endpoint address="${DOES_NOT_EXIST}" /></client>""");
        var ex = Assert.Throws<DotVaultException>(() => strictBuilder.ProcessRawXml(strictXml));
        Assert.Equal("MissingSecret", ex.ErrorCode);

        var optionalAttrs = CreateServiceModelAttrs();
        optionalAttrs["optional"] = "true";
        var optionalBuilder = CreateBuilder(optionalAttrs, client);
        var optionalXml = LoadElement("""<client><endpoint address="${DOES_NOT_EXIST}" /></client>""");
        optionalBuilder.ProcessRawXml(optionalXml);
        Assert.Equal("${DOES_NOT_EXIST}", optionalXml.SelectSingleNode("endpoint/@address")!.Value);

        using var failingHandler = new StubHttpMessageHandler((_, _) =>
            Task.FromResult(StubHttpMessageHandler.JsonResponse(HttpStatusCode.InternalServerError, """{"title":"down"}""")));
        using var failingClient = new DotVaultClient(new DotVaultClientSettingsBuilder()
            .WithHostUri("https://vault.test")
            .WithAccessToken("jwt")
            .WithRetryPolicy(0, TimeSpan.Zero)
            .WithHttpMessageHandler(failingHandler)
            .Build());
        var failingOptionalBuilder = CreateBuilder(optionalAttrs, failingClient);
        var untouchedXml = LoadElement("""<client><endpoint address="${DataServiceUrl}" /></client>""");
        failingOptionalBuilder.ProcessRawXml(untouchedXml);
        Assert.Equal("${DataServiceUrl}", untouchedXml.SelectSingleNode("endpoint/@address")!.Value);
    }

    [Fact]
    public void ProcessRawXml_DoesNotDeadlockSingleThreadedSynchronizationContext()
    {
        using var handler = CreateStubVaultHandler(asyncDelayMs: 25);
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(CreateServiceModelAttrs(), client);

        var prevContext = SynchronizationContext.Current;
        var hostileContext = new ThrowingSynchronizationContext();
        SynchronizationContext.SetSynchronizationContext(hostileContext);
        try
        {
            var xml = LoadElement("""<client><endpoint address="${DataServiceUrl}" /></client>""");
            builder.ProcessRawXml(xml);

            Assert.Equal("https://svc.prod.example/data.svc?tenant=acme&mode=fast", xml.SelectSingleNode("endpoint/@address")!.Value);
            Assert.Equal(0, hostileContext.PostCount);
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(prevContext);
        }
    }

    [Fact]
    public void ProcessConfigurationSection_SkipsRedundantFetchWhenAppSettingsHasNoPlaceholders()
    {
        using var handler = CreateStubVaultHandler();
        using var client = CreateTestClient(handler);
        var builder = CreateBuilder(new NameValueCollection
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Production",
            ["path"] = "/"
        }, client);

        var appSettings = new AppSettingsSection();
        appSettings.Settings.Add("ApiUrl", "https://already-expanded.example");
        builder.ProcessConfigurationSection(appSettings);

        var emptyConnStrings = new ConnectionStringsSection();
        builder.ProcessConfigurationSection(emptyConnStrings);

        Assert.Empty(handler.Requests);
    }

    [Fact]
    public void OpenMappedExeConfiguration_ExpandsServiceModelClientServerBindingsAndCustomSection()
    {
        var contextName = "ServiceModelE2E" + Guid.NewGuid().ToString("N").Substring(0, 8);
        var envVarName = $"DV_{contextName.ToUpperInvariant()}_DEVELOPMENT_LOCAL_SECRETS";
        var secretsFile = WriteE2ESecretsFile(contextName);
        var configFile = WriteE2EConfigFile(contextName);

        Environment.SetEnvironmentVariable(envVarName, secretsFile);
        try
        {
            var map = new ExeConfigurationFileMap { ExeConfigFilename = configFile };
            var config = ConfigurationManager.OpenMappedExeConfiguration(map, ConfigurationUserLevel.None);

            AssertServiceModelSections(config);
            AssertCustomAndStandardSections(config);
        }
        finally
        {
            Environment.SetEnvironmentVariable(envVarName, null);
            SharedClientRegistry.ClearForTesting();
        }
    }

    [Fact]
    public void OmittedEnvironmentAttribute_FallsBackToDotNetEnvironmentAndReportsResolvedEnvInErrors()
    {
        var contextName = "EnvFallback" + Guid.NewGuid().ToString("N").Substring(0, 8);
        var secretsFile = WriteE2ESecretsFile(contextName);
        var envVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DOTNET_ENVIRONMENT"] = "Development",
            [$"DV_{contextName.ToUpperInvariant()}_DEVELOPMENT_LOCAL_SECRETS"] = secretsFile
        };

        var builder = new DotVaultConfigurationBuilder
        {
            EnvironmentReaderOverride = k => envVars.TryGetValue(k, out var v) ? v : null
        };
        builder.Initialize("DotVault", new NameValueCollection { ["context"] = contextName, ["path"] = "/" });
        try
        {
            var section = new AppSettingsSection();
            section.Settings.Add("ApiUrl", "${API_URL}");
            builder.ProcessConfigurationSection(section);
            Assert.Equal("https://api.dev.example", section.Settings["ApiUrl"].Value);

            var missing = new AppSettingsSection();
            missing.Settings.Add("Missing", "${NO_SUCH_KEY}");
            var ex = Assert.Throws<DotVaultException>(() => builder.ProcessConfigurationSection(missing));
            Assert.Contains($"({contextName}/Development/)", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            SharedClientRegistry.ClearForTesting();
        }
    }

    [Fact]
    public void SharedClientRegistry_IsolatesPooledClientsAcrossEnvironmentsSharingCredentials()
    {
        var contextName = "PoolEnv" + Guid.NewGuid().ToString("N").Substring(0, 8);
        var envVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DOTNET_ENVIRONMENT"] = "Staging",
            ["DV_STAGING_ENDPOINT_URL"] = "https://shared.vault.local",
            ["DV_PRODUCTION_ENDPOINT_URL"] = "https://shared.vault.local",
            ["DV_STAGING_OAUTH_TOKEN_URL"] = "https://shared.idp.local/token",
            ["DV_PRODUCTION_OAUTH_TOKEN_URL"] = "https://shared.idp.local/token",
            [$"DV_{contextName.ToUpperInvariant()}_OAUTH_CLIENT_ID"] = "shared-client",
            [$"DV_{contextName.ToUpperInvariant()}_OAUTH_CLIENT_SECRET"] = "shared-secret"
        };
        string? Lookup(string k) => envVars.TryGetValue(k, out var v) ? v : null;

        try
        {
            var prod = SharedClientRegistry.GetOrCreate(contextName, "Production", null, Lookup);
            var stagingFromEnv = SharedClientRegistry.GetOrCreate(contextName, null, null, Lookup);
            var stagingAgain = SharedClientRegistry.GetOrCreate(contextName, null, null, Lookup);

            Assert.NotSame(prod, stagingFromEnv);
            Assert.Same(stagingFromEnv, stagingAgain);
        }
        finally
        {
            SharedClientRegistry.ClearForTesting();
        }
    }

    [Fact]
    public void SharedClientRegistry_IsolatesPooledClientsAcrossContextsAndBearerAuth()
    {
        var envVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DV_DEVELOPMENT_ENDPOINT_URL"] = "https://shared.vault.local",
            ["DV_APP_A_DEVELOPMENT_AUTH_BEARER_TOKEN"] = "token-a",
            ["DV_APP_B_DEVELOPMENT_AUTH_BEARER_TOKEN"] = "token-b",
            ["DV_APP_A_DEVELOPMENT_AUTH_HEADER"] = "X-Vault-Auth"
        };
        string? Lookup(string k) => envVars.TryGetValue(k, out var v) ? v : null;

        try
        {
            var appAFirst = SharedClientRegistry.GetOrCreate("App.A", "Development", null, Lookup);
            var appASecond = SharedClientRegistry.GetOrCreate("App.A", "Development", null, Lookup);
            var appB = SharedClientRegistry.GetOrCreate("App.B", "Development", null, Lookup);

            envVars["DV_APP_A_DEVELOPMENT_AUTH_HEADER"] = "X-Other-Auth";
            var appAOtherHeader = SharedClientRegistry.GetOrCreate("App.A", "Development", null, Lookup);

            Assert.Same(appAFirst, appASecond);
            Assert.NotSame(appAFirst, appB);
            Assert.NotSame(appAFirst, appAOtherHeader);
        }
        finally
        {
            SharedClientRegistry.ClearForTesting();
        }
    }

    [Fact]
    public void LoadsConfigurationFromDpapiEncryptedConfFile()
    {
        var contextName = "ConfDpapi" + Guid.NewGuid().ToString("N").Substring(0, 8);
        var secretsFile = WriteE2ESecretsFile(contextName);
        var scope = $"{contextName.ToUpperInvariant()}|DEVELOPMENT";
        var raw = System.Text.Encoding.UTF8.GetBytes($"LOCAL_SECRETS=\"{secretsFile.Replace("\\", "\\\\")}\"");
        var entropy = System.Text.Encoding.UTF8.GetBytes($"dotvault-envx-v1|dpapi-local-machine|{scope}");
        var cipher = System.Security.Cryptography.ProtectedData.Protect(raw, entropy, System.Security.Cryptography.DataProtectionScope.LocalMachine);
        var envxPath = Path.Combine(_tempDir, "conf-dev.envx");
        File.WriteAllText(envxPath, $$"""{"v":1,"alg":"dpapi-local-machine","scope":"{{scope}}","ct":"{{DotVault.Client.Internal.WirePayloadCipher.EncodeBase64Url(cipher)}}"}""");

        var envVars = new Dictionary<string, string?>(StringComparer.Ordinal)
        {
            ["DOTNET_ENVIRONMENT"] = "Development",
            [$"DV_{contextName.ToUpperInvariant()}_DEVELOPMENT_CONF"] = envxPath
        };

        var builder = new DotVaultConfigurationBuilder
        {
            EnvironmentReaderOverride = k => envVars.TryGetValue(k, out var v) ? v : null
        };
        builder.Initialize("DotVault", new NameValueCollection { ["context"] = contextName, ["path"] = "/" });
        try
        {
            var section = new AppSettingsSection();
            section.Settings.Add("ApiUrl", "${API_URL}");
            builder.ProcessConfigurationSection(section);
            Assert.Equal("https://api.dev.example", section.Settings["ApiUrl"].Value);
        }
        finally
        {
            SharedClientRegistry.ClearForTesting();
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
            Directory.Delete(_tempDir, recursive: true);
    }

    private string WriteE2ESecretsFile(string contextName)
    {
        var path = Path.Combine(_tempDir, "secrets.json");
        File.WriteAllText(path, $$"""
            {
              "context": "{{contextName}}",
              "secrets": {
                "/": {
                  "API_URL": "https://api.dev.example"
                },
                "/ConnectionStrings": {
                  "PrimaryDb": "Server=dev-sql;Database=app;",
                  "DB_PASS": "p@ssword"
                },
                "/ServiceModel": {
                  "DataServiceUrl": "https://wcf.dev.example/Data.svc?tenant=acme&v=2",
                  "ServiceDnsIdentity": "wcf.dev.example",
                  "OrderServiceBaseAddress": "https://host.dev.example/orders",
                  "OrderEndpointAddress": "v2/endpoint",
                  "MaxMessageSize": "262144",
                  "SendTimeout": "00:02:30"
                },
                "/Custom": {
                  "CustomEndpointUrl": "https://custom.dev.example/api?a=1&b=2",
                  "TimeoutSeconds": "90",
                  "FeatureEnabled": "true",
                  "NestedHost": "nested.dev.example",
                  "Description": "Custom & <validated> section"
                }
              }
            }
            """);
        return path;
    }

    private string WriteE2EConfigFile(string contextName)
    {
        var path = Path.Combine(_tempDir, "app.config");
        var customType = typeof(CustomServiceSettingsSection).AssemblyQualifiedName;
        var builderType = typeof(DotVaultConfigurationBuilder).AssemblyQualifiedName;
        File.WriteAllText(path, $$"""
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <configSections>
                <section name="configBuilders" type="System.Configuration.ConfigurationBuildersSection, System.Configuration, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b03f5f7f11d50a3a" restartOnExternalChanges="false" requirePermission="false" />
                <section name="customServiceSettings" type="{{customType}}" />
              </configSections>
              <configBuilders>
                <builders>
                  <add name="DotVaultRoot" type="{{builderType}}" context="{{contextName}}" environment="Development" path="/" />
                  <add name="DotVaultConn" type="{{builderType}}" context="{{contextName}}" environment="Development" path="/ConnectionStrings" />
                  <add name="DotVaultServiceModel" type="{{builderType}}" context="{{contextName}}" environment="Development" path="/ServiceModel" />
                  <add name="DotVaultCustom" type="{{builderType}}" context="{{contextName}}" environment="Development" path="/Custom" />
                </builders>
              </configBuilders>
              <appSettings configBuilders="DotVaultRoot">
                <add key="ApiUrl" value="${API_URL}" />
              </appSettings>
              <connectionStrings configBuilders="DotVaultConn">
                <add name="PrimaryDb" connectionString="placeholder" />
                <add name="HybridDb" connectionString="Server=sql;Password=${DB_PASS};" />
              </connectionStrings>
              <system.serviceModel>
                <client configBuilders="DotVaultServiceModel">
                  <!-- <endpoint name="Old" address="${REMOVED_ENDPOINT}" binding="basicHttpBinding" contract="IOld" /> -->
                  <endpoint name="DataEndpoint"
                            address="${DataServiceUrl}"
                            binding="wsHttpBinding"
                            contract="IDataService">
                    <identity>
                      <dns value="${ServiceDnsIdentity}" />
                    </identity>
                  </endpoint>
                  <endpoint name="FallbackEndpoint"
                            address="${MissingFallbackUrl:-https://fallback.dev.example/svc}"
                            binding="basicHttpBinding"
                            contract="IFallbackService" />
                </client>
                <services configBuilders="DotVaultServiceModel">
                  <service name="MyApp.OrderService">
                    <host>
                      <baseAddresses>
                        <add baseAddress="${OrderServiceBaseAddress}" />
                      </baseAddresses>
                    </host>
                    <endpoint address="${OrderEndpointAddress}"
                              binding="basicHttpBinding"
                              contract="MyApp.IOrderService" />
                  </service>
                </services>
                <bindings configBuilders="DotVaultServiceModel">
                  <basicHttpBinding>
                    <binding name="VaultBinding"
                             maxReceivedMessageSize="${MaxMessageSize}"
                             sendTimeout="${SendTimeout}" />
                  </basicHttpBinding>
                </bindings>
              </system.serviceModel>
              <customServiceSettings configBuilders="DotVaultCustom"
                                     endpointUrl="${CustomEndpointUrl}"
                                     timeoutSeconds="${TimeoutSeconds}"
                                     enabled="${FeatureEnabled}">
                <!-- <nested host="${IGNORED_COMMENT_HOST}" /> -->
                <nested host="${NestedHost}" />
                <description>${Description}</description>
              </customServiceSettings>
            </configuration>
            """);
        return path;
    }

    private static void AssertServiceModelSections(System.Configuration.Configuration config)
    {
        var clientSection = Assert.IsType<ClientSection>(config.GetSection("system.serviceModel/client"));
        Assert.Equal(2, clientSection.Endpoints.Count);
        Assert.Equal(new Uri("https://wcf.dev.example/Data.svc?tenant=acme&v=2"), clientSection.Endpoints[0].Address);
        Assert.Equal("wcf.dev.example", clientSection.Endpoints[0].Identity.Dns.Value);
        Assert.Equal(new Uri("https://fallback.dev.example/svc"), clientSection.Endpoints[1].Address);

        var servicesSection = Assert.IsType<ServicesSection>(config.GetSection("system.serviceModel/services"));
        var service = servicesSection.Services[0];
        Assert.Equal("https://host.dev.example/orders", service.Host.BaseAddresses[0].BaseAddress);
        Assert.Equal(new Uri("v2/endpoint", UriKind.Relative), service.Endpoints[0].Address);

        var bindingsSection = Assert.IsType<BindingsSection>(config.GetSection("system.serviceModel/bindings"));
        var binding = bindingsSection.BasicHttpBinding.Bindings["VaultBinding"];
        Assert.Equal(262144L, binding.MaxReceivedMessageSize);
        Assert.Equal(TimeSpan.FromMinutes(2.5), binding.SendTimeout);
    }

    private static void AssertCustomAndStandardSections(System.Configuration.Configuration config)
    {
        var custom = Assert.IsType<CustomServiceSettingsSection>(config.GetSection("customServiceSettings"));
        Assert.Equal(new Uri("https://custom.dev.example/api?a=1&b=2"), custom.EndpointUrl);
        Assert.Equal(90, custom.TimeoutSeconds);
        Assert.True(custom.Enabled);
        Assert.Equal("nested.dev.example", custom.Nested.Host);
        Assert.Equal("Custom & <validated> section", custom.Description.Value);

        var appSettings = config.AppSettings;
        Assert.Equal("https://api.dev.example", appSettings.Settings["ApiUrl"].Value);

        var connStrings = config.ConnectionStrings;
        Assert.Equal("Server=dev-sql;Database=app;", connStrings.ConnectionStrings["PrimaryDb"].ConnectionString);
        Assert.Equal("Server=sql;Password=p@ssword;", connStrings.ConnectionStrings["HybridDb"].ConnectionString);
    }

    private static NameValueCollection CreateServiceModelAttrs() =>
        new()
        {
            ["context"] = "Acme.OrdersApi",
            ["environment"] = "Production",
            ["path"] = "/ServiceModel"
        };

    private static XmlElement LoadElement(string xml)
    {
        var doc = new XmlDocument();
        doc.LoadXml(xml);
        return doc.DocumentElement!;
    }

    private static DotVaultConfigurationBuilder CreateBuilder(NameValueCollection attrs, DotVaultClient client)
    {
        var builder = new DotVaultConfigurationBuilder { ClientFactoryOverride = () => client };
        builder.Initialize("TestBuilder", attrs);
        return builder;
    }

    private static DotVaultClient CreateTestClient(StubHttpMessageHandler handler) =>
        new(new DotVaultClientSettingsBuilder()
            .WithHostUri("https://vault.test")
            .WithAccessToken("jwt")
            .WithHttpMessageHandler(handler)
            .Build());

    private static StubHttpMessageHandler CreateStubVaultHandler(int asyncDelayMs = 0) =>
        new(async (req, ct) =>
        {
            if (asyncDelayMs > 0)
                await Task.Delay(asyncDelayMs, ct);

            if (req.RequestUri!.Query.Contains("ConnectionStrings"))
            {
                return StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    """{"context":"Acme.OrdersApi","environment":"Production","path":"/ConnectionStrings","secrets":{"OrdersDatabase":{"value":"Server=prod;Database=ops;User Id=svc;","version":2,"updatedAtUtc":"2026-12-08T00:00:00Z"},"DB_PASS":{"value":"s3cr3t","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}""");
            }

            if (req.RequestUri.Query.Contains("ServiceModel"))
            {
                return StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                    """{"context":"Acme.OrdersApi","environment":"Production","path":"/ServiceModel","secrets":{"DataServiceUrl":{"value":"https://svc.prod.example/data.svc?tenant=acme&mode=fast","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"},"CloudPiiServiceUrl":{"value":"https://svc.prod.example/pii.svc","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"},"ServiceHost":{"value":"svc.prod.example","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"},"ApiHeaderValue":{"value":"hdr&<1>","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}""");
            }

            return StubHttpMessageHandler.JsonResponse(HttpStatusCode.OK,
                """{"context":"Acme.OrdersApi","environment":"Production","path":"/","secrets":{"API_URL":{"value":"https://api.prod.example","version":1,"updatedAtUtc":"2026-12-08T00:00:00Z"}}}""");
        });

    private sealed class ThrowingSynchronizationContext : SynchronizationContext
    {
        public int PostCount { get; private set; }

        public override void Post(SendOrPostCallback d, object? state)
        {
            PostCount++;
            throw new InvalidOperationException("Sync-over-async attempted to marshal back to blocked SynchronizationContext.");
        }
    }
}

public sealed class CustomServiceSettingsSection : ConfigurationSection
{
    [ConfigurationProperty("endpointUrl", IsRequired = true)]
    public Uri EndpointUrl => (Uri)this["endpointUrl"];

    [ConfigurationProperty("timeoutSeconds", DefaultValue = 30)]
    public int TimeoutSeconds => (int)this["timeoutSeconds"];

    [ConfigurationProperty("enabled", DefaultValue = false)]
    public bool Enabled => (bool)this["enabled"];

    [ConfigurationProperty("nested")]
    public NestedHostElement Nested => (NestedHostElement)this["nested"];

    [ConfigurationProperty("description")]
    public TextContentElement Description => (TextContentElement)this["description"];
}

public sealed class NestedHostElement : ConfigurationElement
{
    [ConfigurationProperty("host", IsRequired = true)]
    public string Host => (string)this["host"];
}

public sealed class TextContentElement : ConfigurationElement
{
    public string Value { get; private set; } = string.Empty;

    protected override void DeserializeElement(XmlReader reader, bool serializeCollectionKey)
    {
        Value = reader.ReadElementContentAsString();
    }
}
#endif
