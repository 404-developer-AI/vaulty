using System.Globalization;
using System.Text.Json;

namespace Vaulty.Web.Browse;

/// <summary>The result of a job in words: what a backup holds and what it changed, what a discovery found, how a restore went.</summary>
public static class JobResults
{
    public static string Text(string kind, string? countsJson)
    {
        var counts = Parse(countsJson);
        if (counts.Count == 0) return "";
        return kind switch
        {
            "backup" => Backup(counts),
            "discovery" => Discovery(counts),
            "restore" => Restore(counts, "restored"),
            "export" => Restore(counts, "exported"),
            _ => string.Join(", ", counts.Select(c => $"{N(c.Value)} {c.Key.Replace('_', ' ')}")),
        };
    }

    private static string Backup(Dictionary<string, long> counts)
    {
        // The snapshot holds everything; the run only changes what changed at the source since the previous one.
        var parts = new List<string> { ObjectLabels.Counts(counts) };
        if (counts.TryGetValue("folders", out var folders) && folders > 0) parts.Add(Count(folders, "folder"));
        var text = string.Join(", ", parts);
        if (counts.TryGetValue("changed", out var changed))
        {
            var removed = counts.GetValueOrDefault("removed");
            text += removed > 0 ? $"; {N(changed)} new or changed, {N(removed)} removed" : $"; {N(changed)} new or changed";
        }
        if (counts.GetValueOrDefault("exceptions") is > 0 and var exceptions) text += $"; {Count(exceptions, "exception")}";
        return text;
    }

    private static string Discovery(Dictionary<string, long> counts)
    {
        var parts = new List<string>
        {
            Count(counts.GetValueOrDefault("mailboxes"), "mailbox", "mailboxes"),
            Count(counts.GetValueOrDefault("drives"), "OneDrive"),
        };
        // The rest only when it happened: a list of zeroes hides the one number that matters.
        Add("shared_mailboxes", "shared mailbox", "shared mailboxes");
        Add("resource_mailboxes", "resource mailbox", "resource mailboxes");
        Add("not_selected", "not selected", "not selected");
        Add("reappeared", "reappeared", "reappeared");
        Add("source_deleted", "deleted at the source", "deleted at the source");
        Add("not_protected", "cannot be protected", "cannot be protected");
        return string.Join(", ", parts);

        void Add(string key, string one, string many)
        {
            if (counts.GetValueOrDefault(key) is > 0 and var value) parts.Add(Count(value, one, many));
        }
    }

    private static string Restore(Dictionary<string, long> counts, string verb)
    {
        var text = $"{N(counts.GetValueOrDefault("restored"))} of {Count(counts.GetValueOrDefault("items"), "item")} {verb}";
        if (counts.GetValueOrDefault("skipped") is > 0 and var skipped) text += $", {N(skipped)} skipped";
        if (counts.GetValueOrDefault("failed") is > 0 and var failed) text += $", {N(failed)} failed";
        return text;
    }

    private static Dictionary<string, long> Parse(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return [];
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return [];
            return doc.RootElement.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetInt64(out _))
                .ToDictionary(p => p.Name, p => p.Value.GetInt64(), StringComparer.Ordinal);
        }
        catch (JsonException)
        {
            return [];
        }
    }

    private static string N(long value) => value.ToString("N0", CultureInfo.InvariantCulture);

    private static string Count(long value, string one, string? many = null) => $"{N(value)} {(value == 1 ? one : many ?? one + "s")}";
}
