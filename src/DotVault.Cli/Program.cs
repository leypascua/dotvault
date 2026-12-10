using DotVault.Cli;
using DotVault.Cli.Core;

DevelopmentDotEnvBootstrap.LoadIfDebugDevelopment();

return await CliHost.RunAsync(args);
