namespace DotVault.Client.Secrets;

public sealed class ListSecretsOptions
{
    public string? Context { get; set; }

    public string? Environment { get; set; }

    public string SecretPath { get; set; } = "/";

    public bool SetSecretsAsEnvironmentVariables { get; set; }

    public bool BypassCache { get; set; }
}
