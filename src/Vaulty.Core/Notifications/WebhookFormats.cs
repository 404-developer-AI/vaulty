using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Vaulty.Core.Notifications;

/// <summary>
/// What a webhook receives: Vaulty's own signed JSON, a Slack message (Block Kit, for an incoming webhook) or a Microsoft
/// Teams message (an Adaptive Card, for a Teams workflow that posts to a channel).
/// </summary>
public static class WebhookFormats
{
    public const string Json = "json";
    public const string Slack = "slack";
    public const string Teams = "teams";

    public static readonly IReadOnlyList<(string Format, string Label)> All =
    [
        (Json, "JSON, signed (your own receiver, PSA or automation)"),
        (Slack, "Slack (incoming webhook)"),
        (Teams, "Microsoft Teams (workflow that posts to a channel)"),
    ];

    public static bool Exists(string? format) => All.Any(f => f.Format == format);

    public static string Label(string format) => All.FirstOrDefault(f => f.Format == format).Label ?? format;
}

/// <summary>The severities of a notification, from least to most urgent.</summary>
public static class NotificationSeverity
{
    public const string Info = "info";
    public const string Warning = "warning";
    public const string Critical = "critical";

    public static readonly IReadOnlyList<(string Severity, string Label)> All =
    [
        (Info, "Everything, also information"),
        (Warning, "Warnings and critical"),
        (Critical, "Critical only"),
    ];

    public static bool Exists(string? severity) => severity is Info or Warning or Critical;

    public static int Rank(string? severity) => severity switch
    {
        Critical => 2,
        Warning => 1,
        _ => 0,
    };

    /// <summary>True when a notification of <paramref name="severity"/> reaches a receiver that wants <paramref name="minimum"/> or worse.</summary>
    public static bool Reaches(string? severity, string? minimum) => Rank(severity) >= Rank(minimum);
}

/// <summary>One notification as a chat message: a title, where it is about, what happened, and a link.</summary>
/// <param name="Context">Customer, tenant or vault the message is about; empty when it is about the platform.</param>
public sealed record ChatMessage(string Severity, string Title, string Context, string Text, string? Link, string? LinkText = null);

/// <summary>Builds the Slack and Teams bodies of a <see cref="ChatMessage"/>. Plain text only: nothing a receiver renders as markup comes from data.</summary>
public static class ChatMessages
{
    public static byte[] Body(string format, ChatMessage message) => format switch
    {
        WebhookFormats.Slack => Slack(message),
        WebhookFormats.Teams => Teams(message),
        _ => throw new ArgumentOutOfRangeException(nameof(format), format, "Only Slack and Teams messages are chat messages."),
    };

    public static byte[] Slack(ChatMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var blocks = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "header",
                ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = Clip($"{Marker(message.Severity)} {message.Title}", 150), ["emoji"] = true },
            },
        };
        if (message.Context.Length > 0)
        {
            blocks.Add(new JsonObject
            {
                ["type"] = "context",
                ["elements"] = new JsonArray { new JsonObject { ["type"] = "plain_text", ["text"] = Clip(message.Context, 2000) } },
            });
        }
        blocks.Add(new JsonObject
        {
            ["type"] = "section",
            ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = Clip(message.Text, 2900) },
        });
        if (message.Link is { } link)
        {
            blocks.Add(new JsonObject
            {
                ["type"] = "actions",
                ["elements"] = new JsonArray
                {
                    new JsonObject
                    {
                        ["type"] = "button",
                        ["text"] = new JsonObject { ["type"] = "plain_text", ["text"] = message.LinkText ?? "Open in Vaulty" },
                        ["url"] = link,
                    },
                },
            });
        }
        var body = new JsonObject
        {
            // The text is what Slack shows in a notification and where blocks cannot be shown. It is mrkdwn: escaped as Slack
            // asks, so a name from Microsoft 365 cannot become a link or a mention.
            ["text"] = SlackEscape(Clip($"{message.Title}: {message.Text}", 3000)),
            ["blocks"] = blocks,
        };
        return Encoding.UTF8.GetBytes(body.ToJsonString(Json));
    }

    public static byte[] Teams(ChatMessage message)
    {
        ArgumentNullException.ThrowIfNull(message);
        var items = new JsonArray
        {
            new JsonObject
            {
                ["type"] = "TextBlock",
                ["text"] = Escape(Clip(message.Title, 300)),
                ["weight"] = "Bolder",
                ["size"] = "Medium",
                ["wrap"] = true,
                ["color"] = message.Severity switch { NotificationSeverity.Critical => "Attention", NotificationSeverity.Warning => "Warning", _ => "Default" },
            },
        };
        if (message.Context.Length > 0)
        {
            items.Add(new JsonObject { ["type"] = "TextBlock", ["text"] = Escape(Clip(message.Context, 500)), ["isSubtle"] = true, ["spacing"] = "None", ["wrap"] = true });
        }
        items.Add(new JsonObject { ["type"] = "TextBlock", ["text"] = Escape(Clip(message.Text, 4000)), ["wrap"] = true });
        var card = new JsonObject
        {
            ["$schema"] = "http://adaptivecards.io/schemas/adaptive-card.json",
            ["type"] = "AdaptiveCard",
            ["version"] = "1.4",
            ["body"] = items,
        };
        if (message.Link is { } link)
        {
            card["actions"] = new JsonArray { new JsonObject { ["type"] = "Action.OpenUrl", ["title"] = message.LinkText ?? "Open in Vaulty", ["url"] = link } };
        }
        var body = new JsonObject
        {
            ["type"] = "message",
            ["attachments"] = new JsonArray
            {
                new JsonObject { ["contentType"] = "application/vnd.microsoft.card.adaptive", ["contentUrl"] = null, ["content"] = card },
            },
        };
        return Encoding.UTF8.GetBytes(body.ToJsonString(Json));
    }

    // Readable text in the body (no \u escapes for accents or the middle dot); a chat receiver never puts it in HTML.
    private static readonly System.Text.Json.JsonSerializerOptions Json = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    internal static string SlackEscape(string text) =>
        text.Replace("&", "&amp;", StringComparison.Ordinal).Replace("<", "&lt;", StringComparison.Ordinal).Replace(">", "&gt;", StringComparison.Ordinal);

    private static string Marker(string severity) => severity switch
    {
        NotificationSeverity.Critical => ":red_circle:",
        NotificationSeverity.Warning => ":large_orange_circle:",
        _ => ":large_blue_circle:",
    };

    /// <summary>
    /// Adaptive Cards render a little Markdown in a TextBlock and have no escape character. Names come from Microsoft 365 and
    /// can be chosen by anyone with a mailbox, so link syntax is broken up: a name can never become a link in the card.
    /// </summary>
    internal static string Escape(string text) => text.Replace("](", "] (", StringComparison.Ordinal).Replace("<http", "< http", StringComparison.OrdinalIgnoreCase);

    private static string Clip(string text, int max) => text.Length <= max ? text : text[..(max - 1)] + "…";

    /// <summary>The severity a JSON payload carries in its <c>severity</c> property, if any.</summary>
    public static string? SeverityOf(string payloadJson)
    {
        try
        {
            return JsonNode.Parse(payloadJson) is JsonObject o && o["severity"] is JsonValue v && v.TryGetValue<string>(out var s) && NotificationSeverity.Exists(s) ? s : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}

/// <summary>
/// Addresses a webhook may never reach: private, loopback, link-local, carrier-grade NAT and multicast ranges, so a URL
/// cannot be used to reach the network a Vaulty host or a vault stands in.
/// </summary>
public static class NetworkAddresses
{
    public static bool IsInternal(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return true;
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast || address.IsIPv6UniqueLocal;
        }
        var b = address.GetAddressBytes();
        return b[0] switch
        {
            0 or 10 or 127 => true,
            100 => b[1] >= 64 && b[1] <= 127,           // carrier-grade NAT
            169 => b[1] == 254,                          // link-local, cloud metadata
            172 => b[1] >= 16 && b[1] <= 31,
            192 => (b[1] == 168) || (b[1] == 0 && b[2] == 0),
            198 => b[1] == 18 || b[1] == 19,             // benchmarking
            >= 224 => true,                              // multicast and reserved
            _ => false,
        };
    }

    /// <summary>Why <paramref name="url"/> cannot be a webhook, or null when it can (the host's addresses are checked again at connect time).</summary>
    public static string? ValidateWebhookUrl(string url, bool allowPrivate = false)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return "Enter a full URL, for example https://hooks.example.com/vaulty.";
        if (uri.Scheme != Uri.UriSchemeHttps && !(allowPrivate && uri.Scheme == Uri.UriSchemeHttp)) return "Webhooks are sent over https only.";
        if (!string.IsNullOrEmpty(uri.UserInfo)) return "Put credentials in the receiver, not in the URL; Vaulty signs every delivery.";
        if (!allowPrivate && IPAddress.TryParse(uri.Host, out var ip) && IsInternal(ip)) return "Webhooks cannot be sent to a private or local address.";
        return null;
    }

    /// <summary>The URL without its path and query, which often hold the receiver's secret token (Slack, Teams): safe to show.</summary>
    public static string Display(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Authority) + (uri.AbsolutePath.Length > 1 ? "/…" : "") : "(invalid address)";
}

/// <summary>The rules for an alarm webhook of a vault, the same in the portal and on the vault.</summary>
public static class AlarmChannelRules
{
    public const int MaxNameLength = 80;

    public static string? Validate(string? name, string? url, string? format, bool allowPrivate)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Trim().Length > MaxNameLength) return $"Give the alarm channel a name of at most {MaxNameLength} characters.";
        if (!WebhookFormats.Exists(format)) return "Choose JSON, Slack or Teams.";
        return NetworkAddresses.ValidateWebhookUrl(url?.Trim() ?? "", allowPrivate);
    }
}
