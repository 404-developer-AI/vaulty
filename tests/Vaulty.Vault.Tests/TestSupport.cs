using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Vaulty.Vault.Tests;

/// <summary>A temporary data root and state directory, removed afterwards.</summary>
public sealed class TempVaultDirs : IDisposable
{
    public string Root { get; } = Path.Combine(Path.GetTempPath(), "vaulty-vault-tests", Guid.NewGuid().ToString("N"));

    public VaultOptions Options(int port = 0, int healthPort = 0) => new()
    {
        DataRoot = Path.Combine(Root, "objects"),
        StateDirectory = Path.Combine(Root, "state"),
        ListenAddress = "127.0.0.1",
        Port = port,
        HealthPort = healthPort,
        ServerName = "localhost",
        MaxObjectBytes = 8 * 1024 * 1024,
        // Tests drive the monitor themselves and never ask real time servers.
        MonitorInterval = TimeSpan.FromHours(12),
        MoveInterval = TimeSpan.FromHours(12),
        TimeServers = [],
    };

    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

public static class TestCertificates
{
    /// <summary>A self-signed client certificate, round-tripped through PKCS#12 so TLS on Windows can use its key.</summary>
    public static X509Certificate2 Client(string name, DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false));
        using var created = request.CreateSelfSigned(notBefore ?? DateTimeOffset.UtcNow.AddMinutes(-5), notAfter ?? DateTimeOffset.UtcNow.AddYears(5));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null);
    }

    public static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>An HTTP client that presents <paramref name="client"/> and trusts only the vault's own certificate.</summary>
    public static HttpClient HttpClientFor(int port, X509Certificate2? client, string serverThumbprint)
    {
        var handler = new SocketsHttpHandler
        {
            SslOptions =
            {
                ClientCertificates = client is null ? null : new X509CertificateCollection { client },
                LocalCertificateSelectionCallback = client is null ? null : (_, _, _, _, _) => client,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    certificate is not null && CertificateThumbprint.Of(new X509Certificate2(certificate)) == serverThumbprint,
            },
        };
        return new HttpClient(handler) { BaseAddress = new Uri($"https://127.0.0.1:{port}/") };
    }
}

/// <summary>Collects log messages, so tests can check that a refusal was logged.</summary>
public sealed class CollectingLoggerProvider : ILoggerProvider
{
    public ConcurrentQueue<string> Messages { get; } = new();

    public ILogger CreateLogger(string categoryName) => new Collector(this);

    public void Dispose()
    {
    }

    private sealed class Collector(CollectingLoggerProvider owner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel)) owner.Messages.Enqueue(formatter(state, exception));
        }
    }
}

/// <summary>A vault running in the test process on a free port, with real TLS and client certificates.</summary>
public sealed class RunningVault : IAsyncDisposable
{
    private readonly WebApplication _app;

    public TempVaultDirs Dirs { get; }
    public VaultOptions Options { get; }
    public X509Certificate2 ServerCertificate { get; }
    public CollectingLoggerProvider Logs { get; }
    public MetadataStore Metadata { get; }
    public int HealthPort { get; }

    private RunningVault(TempVaultDirs dirs, VaultOptions options, X509Certificate2 server, WebApplication app, CollectingLoggerProvider logs)
    {
        Logs = logs;
        Dirs = dirs;
        Options = options;
        ServerCertificate = server;
        _app = app;
        Metadata = app.Services.GetService(typeof(MetadataStore)) as MetadataStore ?? throw new InvalidOperationException();
        HealthPort = options.HealthPort;
    }

    public static async Task<RunningVault> StartAsync(IObjectSealer? sealer = null, TimeProvider? clock = null,
        IMonotonicClock? monotonic = null, IEnumerable<IAlarmChannel>? alarmChannels = null, IPoolInspector? pool = null,
        Action<Microsoft.AspNetCore.Builder.WebApplicationBuilder>? configure = null, bool admitTenants = true)
    {
        var dirs = new TempVaultDirs();
        var options = dirs.Options(TestCertificates.FreePort(), TestCertificates.FreePort());
        // A running vault takes objects as large as a real one (the repository scenarios write 32 MB packs).
        options.MaxObjectBytes = new VaultOptions().MaxObjectBytes;
        var server = Vault.ServerCertificate.LoadOrCreate(options.ServerCertificatePath, options.ServerName, TimeProvider.System);
        var logs = new CollectingLoggerProvider();
        var app = VaultServer.Build(options, server, sealer ?? new NoSealer(), clock ?? TimeProvider.System,
            builder =>
            {
                builder.Logging.AddProvider(logs);
                if (pool is not null) builder.Services.AddSingleton(pool);
                // Most tests are about other things than placement: there, every tenant a request names is admitted first,
                // as Vaulty does when it places a tenant. The placement tests turn this off.
                if (admitTenants) builder.Services.AddSingleton<Microsoft.AspNetCore.Hosting.IStartupFilter, AdmitEveryTenant>();
                configure?.Invoke(builder);
            }, monotonic, new FakeTimeServers(), alarmChannels ?? []);
        await app.StartAsync();
        return new RunningVault(dirs, options, server, app, logs);
    }

    /// <summary>Creates a client certificate and trusts it with <paramref name="role"/>.</summary>
    public X509Certificate2 AddClient(VaultRole role)
    {
        var certificate = TestCertificates.Client($"test-{role}");
        Metadata.AddClient(new VaultClient(CertificateThumbprint.Of(certificate), role, $"test {role}", DateTimeOffset.UtcNow, null));
        return certificate;
    }

    public T Service<T>() where T : notnull => (T)_app.Services.GetService(typeof(T))!;

    /// <summary>The adapter's view: the vault's address, its pinned certificate and a client certificate.</summary>
    public VaultConnection Connection(X509Certificate2 certificate) =>
        new(new Uri($"https://127.0.0.1:{Options.Port}/"), CertificateThumbprint.Of(ServerCertificate), certificate);

    public HttpClient Client(X509Certificate2? certificate) =>
        TestCertificates.HttpClientFor(Options.Port, certificate, CertificateThumbprint.Of(ServerCertificate));

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
        ServerCertificate.Dispose();
        Dirs.Dispose();
    }
}

/// <summary>Elapsed time the test moves by hand; the system clock can then jump without it.</summary>
public sealed class FakeMonotonicClock : IMonotonicClock
{
    public TimeSpan Elapsed { get; set; }
}

/// <summary>Time servers that answer what the test says (null: no answer).</summary>
public sealed class FakeTimeServers : ITimeServerClient
{
    public Func<string, DateTimeOffset?> Answer { get; set; } = _ => null;

    public Task<DateTimeOffset?> QueryAsync(string server, CancellationToken cancellationToken) => Task.FromResult(Answer(server));
}

/// <summary>Records what the vault sends over its alarm channel; can be made to fail.</summary>
public sealed class RecordingAlarmChannel : IAlarmChannel
{
    public string Name => "recording";
    public bool Fail { get; set; }
    public ConcurrentQueue<VaultEvent> Sent { get; } = new();

    public Task SendAsync(string vaultName, IReadOnlyList<VaultEvent> alarms, CancellationToken cancellationToken)
    {
        if (Fail) throw new HttpRequestException("simulated failure");
        foreach (var alarm in alarms) Sent.Enqueue(alarm);
        return Task.CompletedTask;
    }

    public IEnumerable<string> Kinds => Sent.Select(a => a.Kind);
}

/// <summary>A system clock the test sets by hand, forwards and backwards.</summary>
public sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan span) => _now += span;
}

/// <summary>A pool whose state the test sets; null means no pool configured.</summary>
public sealed class FakePool : IPoolInspector
{
    public PoolInfo? Pool { get; set; }

    public Task<PoolInfo?> InspectAsync(CancellationToken cancellationToken) => Task.FromResult(Pool);
}

/// <summary>Test middleware: admits the tenant a request names (path, prefix or body) before the vault's gate sees it.</summary>
internal sealed class AdmitEveryTenant : Microsoft.AspNetCore.Hosting.IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.Use(async (context, call) =>
        {
            var metadata = context.RequestServices.GetRequiredService<MetadataStore>();
            var path = context.Request.Path.Value ?? "";
            var tenants = new List<Guid>();
            foreach (var text in new[] { path, context.Request.Query["prefix"].ToString() })
            {
                foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(text, "tenants/([0-9a-fA-F-]{36})"))
                {
                    if (Guid.TryParse(m.Groups[1].Value, out var g)) tenants.Add(g);
                }
            }
            if (HttpMethods.IsPost(context.Request.Method) && (path.EndsWith("/releases", StringComparison.Ordinal) || path.Contains("/legal-holds", StringComparison.Ordinal)))
            {
                context.Request.EnableBuffering();
                try
                {
                    using var doc = await System.Text.Json.JsonDocument.ParseAsync(context.Request.Body);
                    foreach (var p in doc.RootElement.EnumerateObject())
                    {
                        if (p.Name.Equals("tenantId", StringComparison.OrdinalIgnoreCase) && p.Value.TryGetGuid(out var g)) tenants.Add(g);
                    }
                }
                catch (System.Text.Json.JsonException)
                {
                }
                context.Request.Body.Position = 0;
            }
            foreach (var tenant in tenants.Where(t => metadata.FindTenant(t) is null && t != MetadataStore.ProbeTenant))
            {
                metadata.AdmitTenant(tenant, DateTimeOffset.UtcNow, "test");
            }
            await call(context);
        });
        next(app);
    };
}
