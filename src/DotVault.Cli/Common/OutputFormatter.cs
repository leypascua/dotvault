using System.Text;
using System.Text.Json;
using DotVault.Cli.Core;

namespace DotVault.Cli.Common;

public static class OutputFormatter
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    public static void WriteJson<T>(IConsoleOutput output, T payload) =>
        output.WriteLine(JsonSerializer.Serialize(payload, JsonOptions));

    public static void WriteTable(IConsoleOutput output, IReadOnlyList<string> headers, IReadOnlyList<string[]> rows)
    {
        var widths = ComputeWidths(headers, rows);
        output.WriteLine(FormatRow(headers, widths));
        output.WriteLine(FormatSeparator(widths));
        foreach (var row in rows)
            output.WriteLine(FormatRow(row, widths));
    }

    public static bool IsSensitiveKey(string key) =>
        key.Contains("SECRET", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("TOKEN", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("PASSWORD", StringComparison.OrdinalIgnoreCase) ||
        key.Contains("KEY", StringComparison.OrdinalIgnoreCase);

    public static string MaskValue(string key, string value) =>
        IsSensitiveKey(key) ? "********" : value;

    public static string FormatTimestamp(DateTimeOffset timestamp) =>
        timestamp.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'");

    private static int[] ComputeWidths(IReadOnlyList<string> headers, IReadOnlyList<string[]> rows)
    {
        var widths = headers.Select(h => h.Length).ToArray();
        foreach (var row in rows)
        {
            for (var i = 0; i < widths.Length && i < row.Length; i++)
                widths[i] = Math.Max(widths[i], row[i].Length);
        }

        return widths;
    }

    private static string FormatRow(IReadOnlyList<string> cells, int[] widths)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < widths.Length; i++)
        {
            if (i > 0)
                sb.Append("  ");

            var value = i < cells.Count ? cells[i] : string.Empty;
            sb.Append(i == widths.Length - 1 ? value : value.PadRight(widths[i]));
        }

        return sb.ToString();
    }

    private static string FormatSeparator(int[] widths) =>
        string.Join("  ", widths.Select(w => new string('-', w)));
}
