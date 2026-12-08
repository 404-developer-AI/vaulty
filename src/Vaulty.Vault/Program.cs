using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Vaulty.Core;
using Vaulty.Vault;

// Vaulty Vault storage service.
//   vaulty-vault [serve]                                                  run the service
//   vaulty-vault clients list                                             trusted client certificates
//   vaulty-vault clients add --role <role> --name <name> --certificate <file>
//   vaulty-vault clients revoke <thumbprint>
//   vaulty-vault version
// Client commands are run on the vault's console; pairing from the Vaulty portal replaces them later.

var configuration = new ConfigurationBuilder()
    .AddJsonFile(Path.Combine(AppContext.BaseDirectory, "appsettings.json"), optional: true)
    .AddJsonFile("/etc/vaulty-vault/vault.json", optional: true)
    .AddEnvironmentVariables("VAULTY_VAULT_")
    .Build();
var options = configuration.GetSection(VaultOptions.Section).Get<VaultOptions>() ?? new VaultOptions();
var command = args.FirstOrDefault() ?? "serve";

switch (command)
{
    case "serve":
    {
        var clock = TimeProvider.System;
        using var certificate = ServerCertificate.LoadOrCreate(options.ServerCertificatePath, options.ServerName, clock);
        IObjectSealer sealer = string.IsNullOrEmpty(options.SealHelper) ? new NoSealer() : new HelperSealer(options.SealHelper, options.DataRoot);
        var app = VaultServer.Build(options, certificate, sealer, clock);
        var logger = app.Services.GetRequiredService<ILogger<FileObjectStore>>();
        if (!sealer.Enabled) logger.LogWarning("Sealing is off: stored objects do not get the immutable flag. Never run a vault like this");
        await app.Services.GetRequiredService<FileObjectStore>().RecoverAsync(CancellationToken.None);
        logger.LogInformation("Vaulty Vault {Version} listening on {Address}:{Port}, server certificate {Thumbprint}",
            ProductInfo.Version, options.ListenAddress, options.Port, CertificateThumbprint.Of(certificate));
        await app.RunAsync();
        return 0;
    }
    case "clients":
        return Clients(args.Skip(1).ToArray(), new MetadataStore(options.MetadataPath));
    case "version":
        Console.WriteLine($"Vaulty Vault {ProductInfo.Version}");
        return 0;
    default:
        Console.Error.WriteLine($"Unknown command '{command}'. Use serve, clients or version.");
        return 2;
}

static int Clients(string[] args, MetadataStore metadata)
{
    switch (args.FirstOrDefault())
    {
        case "list":
            foreach (var c in metadata.ListClients())
            {
                Console.WriteLine($"{c.Thumbprint}  {VaultPermissions.Name(c.Role),-8} {(c.RevokedAt is null ? "active " : "revoked")}  {c.Name}");
            }
            return 0;
        case "add":
        {
            var role = Option(args, "--role");
            var name = Option(args, "--name");
            var file = Option(args, "--certificate");
            if (!VaultPermissions.TryParse(role, out var parsed) || string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(file))
            {
                Console.Error.WriteLine("Usage: clients add --role <worker|reader|gc|admin|recover> --name <name> --certificate <file>");
                return 2;
            }
            using var certificate = X509CertificateLoader.LoadCertificateFromFile(file);
            var thumbprint = CertificateThumbprint.Of(certificate);
            if (metadata.FindClient(thumbprint) is not null)
            {
                Console.Error.WriteLine($"Certificate {thumbprint} is already known; a revoked certificate cannot be added again.");
                return 1;
            }
            metadata.AddClient(new VaultClient(thumbprint, parsed, name, TimeProvider.System.GetUtcNow(), null));
            Console.WriteLine($"Added {thumbprint} as {VaultPermissions.Name(parsed)}.");
            return 0;
        }
        case "revoke" when args.Length == 2:
            if (!metadata.RevokeClient(args[1], TimeProvider.System.GetUtcNow()))
            {
                Console.Error.WriteLine("No active client with that thumbprint.");
                return 1;
            }
            Console.WriteLine($"Revoked {args[1]}.");
            return 0;
        default:
            Console.Error.WriteLine("Usage: clients list | clients add ... | clients revoke <thumbprint>");
            return 2;
    }
}

static string? Option(string[] args, string name)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : null;
}
