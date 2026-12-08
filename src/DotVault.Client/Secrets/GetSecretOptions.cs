namespace DotVault.Client.Secrets;

public sealed class GetSecretOptions
{
    public string SecretKey { get; set; } = string.Empty;

    public string? Context { get; set; }

    public string? Environment { get; set; }

    public string SecretPath { get; set; } = "/";

    public int? Version { get; set; }

    public bool BypassCache { get; set; }
}
