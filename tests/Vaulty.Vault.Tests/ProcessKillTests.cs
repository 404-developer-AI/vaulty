using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Vaulty.Vault.Tests;

/// <summary>
/// The storage service as a real process, killed while writes are in flight. After a restart every object the vault
/// reports is complete and has the right content; an interrupted object does not exist and can be written again.
/// </summary>
public sealed class ProcessKillTests : IDisposable
{
    private readonly TempVaultDirs _dirs = new();
    private readonly X509Certificate2 _worker = TestCertificates.Client("worker");
    private readonly int _port = TestCertificates.FreePort();

    public void Dispose()
    {
        _worker.Dispose();
        _dirs.Dispose();
    }

    private ProcessStartInfo VaultProcess(params string[] args)
    {
        var start = new ProcessStartInfo("dotnet") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        start.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "vaulty-vault.dll"));
        foreach (var arg in args) start.ArgumentList.Add(arg);
        var options = _dirs.Options(_port);
        start.Environment["VAULTY_VAULT_Vault__DataRoot"] = options.DataRoot;
        start.Environment["VAULTY_VAULT_Vault__StateDirectory"] = options.StateDirectory;
        start.Environment["VAULTY_VAULT_Vault__ListenAddress"] = "127.0.0.1";
        start.Environment["VAULTY_VAULT_Vault__Port"] = _port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        start.Environment["VAULTY_VAULT_Vault__HealthPort"] = "0";
        start.Environment["VAULTY_VAULT_Vault__ServerName"] = "localhost";
        return start;
    }

    private async Task AddWorkerAsync()
    {
        var file = Path.Combine(_dirs.Root, "worker.cer");
        Directory.CreateDirectory(_dirs.Root);
        await File.WriteAllBytesAsync(file, _worker.Export(X509ContentType.Cert));
        using var process = Process.Start(VaultProcess("clients", "add", "--role", "worker", "--name", "test worker", "--certificate", file))!;
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, await process.StandardError.ReadToEndAsync());
    }

    private async Task<(Process Process, HttpClient Client)> StartAsync()
    {
        var process = Process.Start(VaultProcess("serve"))!;
        process.OutputDataReceived += (_, _) => { };
        process.ErrorDataReceived += (_, _) => { };
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (true)
        {
            Assert.False(process.HasExited, "The vault process stopped at start.");
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, _port);
                break;
            }
            catch (SocketException) when (DateTime.UtcNow < deadline)
            {
                await Task.Delay(100);
            }
        }
        using var server = X509CertificateLoader.LoadPkcs12FromFile(_dirs.Options().ServerCertificatePath, null);
        return (process, TestCertificates.HttpClientFor(_port, _worker, CertificateThumbprint.Of(server)));
    }

    private static void Kill(Process process)
    {
        process.Kill(entireProcessTree: true);
        process.WaitForExit();
        process.Dispose();
    }

    /// <summary>Sends some bytes, then waits forever: the request is in flight when the process is killed.</summary>
    private sealed class StallingContent(byte[] head, TaskCompletionSource sent, CancellationToken release) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(head);
            await stream.FlushAsync();
            sent.TrySetResult();
            await Task.Delay(Timeout.Infinite, release);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = head.Length * 4L;
            return true;
        }
    }

    [Fact]
    public async Task A_killed_service_during_put_leaves_no_object_and_the_put_can_be_repeated()
    {
        await AddWorkerAsync();
        var (process, client) = await StartAsync();
        const string key = "tenants/t/packs/aa/aa01.pack";
        var content = RandomNumberGenerator.GetBytes(4 * 1024 * 1024);
        var sent = new TaskCompletionSource();
        using var release = new CancellationTokenSource();
        var put = client.PutAsync($"v1/objects/{key}", new StallingContent(content[..(1024 * 1024)], sent, release.Token), release.Token);
        await sent.Task.WaitAsync(TimeSpan.FromSeconds(30));
        var temp = _dirs.Options().TempDirectory;
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (!Directory.EnumerateFiles(temp).Any(f => new FileInfo(f).Length > 0) && DateTime.UtcNow < deadline) await Task.Delay(50);
        Assert.NotEmpty(Directory.EnumerateFiles(temp));

        Kill(process);
        await release.CancelAsync();
        await Assert.ThrowsAnyAsync<Exception>(() => put.WaitAsync(TimeSpan.FromSeconds(30)));
        client.Dispose();

        (process, client) = await StartAsync();
        try
        {
            Assert.Empty(Directory.EnumerateFiles(temp));
            Assert.Equal(HttpStatusCode.NotFound, (await client.SendAsync(new HttpRequestMessage(HttpMethod.Head, $"v1/objects/{key}"))).StatusCode);
            Assert.Equal(HttpStatusCode.Created, (await client.PutAsync($"v1/objects/{key}", new ByteArrayContent(content))).StatusCode);
            Assert.Equal(content, await client.GetByteArrayAsync($"v1/objects/{key}"));
        }
        finally
        {
            client.Dispose();
            Kill(process);
        }
    }

    [Fact]
    public async Task Repeated_kills_under_concurrent_writes_never_expose_a_damaged_object()
    {
        await AddWorkerAsync();
        var expected = new Dictionary<string, byte[]>();
        var random = new Random(4711);
        for (var round = 0; round < 4; round++)
        {
            var (process, client) = await StartAsync();
            var writes = new List<Task>();
            for (var i = 0; i < 12; i++)
            {
                var key = $"tenants/t/packs/r{round}/o{i}.pack";
                var content = RandomNumberGenerator.GetBytes(random.Next(1, 3 * 1024 * 1024));
                expected[key] = content;
                writes.Add(client.PutAsync($"v1/objects/{key}", new ByteArrayContent(content)));
            }
            await Task.Delay(random.Next(50, 400));
            Kill(process);
            await Task.WhenAll(writes.Select(w => w.ContinueWith(_ => { }, TaskScheduler.Default))).WaitAsync(TimeSpan.FromSeconds(60));
            client.Dispose();
        }

        var (final, reader) = await StartAsync();
        try
        {
            var listed = (await reader.GetFromJsonAsync<ListDto>("v1/list?prefix=tenants/t/&limit=10000"))!;
            foreach (var item in listed.Items)
            {
                var content = expected[item.Key];
                Assert.Equal(content.Length, item.Size);
                Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(content)), item.Sha256);
                Assert.Equal(content, await reader.GetByteArrayAsync($"v1/objects/{item.Key}"));
            }
            // Whatever was not stored can be written now, and nothing half-written is in the way.
            foreach (var (key, content) in expected.Where(e => listed.Items.All(i => i.Key != e.Key)))
            {
                Assert.Equal(HttpStatusCode.Created, (await reader.PutAsync($"v1/objects/{key}", new ByteArrayContent(content))).StatusCode);
            }
            Assert.Empty(Directory.EnumerateFiles(_dirs.Options().TempDirectory));
        }
        finally
        {
            reader.Dispose();
            Kill(final);
        }
    }
}
