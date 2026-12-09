using System.Diagnostics;
using System.Globalization;

namespace Vaulty.Vault;

/// <summary>
/// The list of snapshots the vault's snapshot schedule made and has not pruned (written by root with
/// <c>vaulty vault snapshot</c>): one line per snapshot, its name and its creation time in Unix seconds.
/// </summary>
public static class SnapshotLedger
{
    public sealed record Entry(string Name, DateTimeOffset CreatedAt);

    public static IReadOnlyList<Entry> Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        var entries = new List<Entry>();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 2 || !long.TryParse(fields[1], NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)) continue;
            if (fields[0].Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or ':'))) continue;
            entries.Add(new Entry(fields[0], DateTimeOffset.FromUnixTimeSeconds(seconds)));
        }
        return entries;
    }
}

/// <summary>The sessions signed in on the vault right now, one text per session; null when they cannot be read.</summary>
public interface ILoginWatcher
{
    Task<IReadOnlyList<string>?> SessionsAsync(CancellationToken cancellationToken);
}

/// <summary>Reads the sessions with <c>who</c> (the login records every user may read): user, terminal, time and origin.</summary>
public sealed class WhoLoginWatcher : ILoginWatcher
{
    public async Task<IReadOnlyList<string>?> SessionsAsync(CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsLinux()) return null;
        try
        {
            using var process = Process.Start(new ProcessStartInfo("who") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false })!;
            var output = await process.StandardOutput.ReadToEndAsync(cancellationToken).ConfigureAwait(false);
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return process.ExitCode == 0 ? Parse(output) : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException)
        {
            return null;
        }
    }

    /// <summary>"root     tty1         2026-12-09 10:00" becomes "root on tty1 since 2026-12-09 10:00".</summary>
    public static IReadOnlyList<string> Parse(string output)
    {
        ArgumentNullException.ThrowIfNull(output);
        var sessions = new List<string>();
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length < 4) continue;
            var origin = fields.Length > 4 ? $" from {string.Join(' ', fields.Skip(4)).Trim('(', ')')}" : "";
            sessions.Add($"{fields[0]} on {fields[1]} since {fields[2]} {fields[3]}{origin}");
        }
        return sessions;
    }
}
