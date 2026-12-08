using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace Vaulty.Vault;

/// <summary>Asks one time server for the current time.</summary>
public interface ITimeServerClient
{
    /// <summary>The server's time, or null when it does not answer in time.</summary>
    Task<DateTimeOffset?> QueryAsync(string server, CancellationToken cancellationToken);
}

/// <summary>A minimal SNTP client (RFC 4330): one request, the transmit timestamp corrected by half the round trip.</summary>
public sealed class SntpClient : ITimeServerClient
{
    private static readonly DateTimeOffset NtpEpoch = new(1900, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(3);

    public async Task<DateTimeOffset?> QueryAsync(string server, CancellationToken cancellationToken)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(Timeout);
            var addresses = await Dns.GetHostAddressesAsync(server, timeout.Token).ConfigureAwait(false);
            if (addresses.Length == 0) return null;
            using var udp = new UdpClient(addresses[0].AddressFamily);
            udp.Connect(addresses[0], 123);
            var request = new byte[48];
            request[0] = 0x23; // version 4, client mode
            var started = System.Diagnostics.Stopwatch.GetTimestamp();
            await udp.SendAsync(request, timeout.Token).ConfigureAwait(false);
            var response = await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            var roundTrip = System.Diagnostics.Stopwatch.GetElapsedTime(started);
            var data = response.Buffer;
            if (data.Length < 48 || (data[0] & 0x07) != 4 || data[1] == 0) return null; // not a server answer, or unsynchronised
            var seconds = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(40));
            var fraction = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(44));
            var transmit = NtpEpoch.AddSeconds(seconds).AddTicks((long)(fraction * (double)TimeSpan.TicksPerSecond / 4294967296.0));
            return transmit + roundTrip / 2;
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or IOException)
        {
            return null;
        }
    }
}

/// <summary>The outcome of asking several time servers.</summary>
/// <param name="Agreeing">Servers whose time lies within the tolerance of the median of all answers.</param>
/// <param name="Offset">The median answer minus the system clock; null without answers.</param>
public sealed record TimeServerCheck(int Answered, int Agreeing, TimeSpan? Offset)
{
    /// <summary>At least <paramref name="minimum"/> servers agree with each other and with the system clock.</summary>
    public bool Confirms(int minimum) => Agreeing >= minimum && Offset is { } offset && offset.Duration() <= TrustedClock.Tolerance;
}

public static class TimeServers
{
    public static async Task<TimeServerCheck> CheckAsync(ITimeServerClient client, IReadOnlyList<string> servers, DateTimeOffset systemNow,
        CancellationToken cancellationToken)
    {
        var answers = (await Task.WhenAll(servers.Select(s => client.QueryAsync(s, cancellationToken))).ConfigureAwait(false))
            .OfType<DateTimeOffset>().Order().ToList();
        if (answers.Count == 0) return new TimeServerCheck(0, 0, null);
        var median = answers[answers.Count / 2];
        var agreeing = answers.Count(a => (a - median).Duration() <= TrustedClock.Tolerance);
        return new TimeServerCheck(answers.Count, agreeing, median - systemNow);
    }
}
