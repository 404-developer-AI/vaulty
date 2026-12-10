using Vaulty.Cli;

namespace Vaulty.Integration.Tests.Cli;

/// <summary>What the installation finds out about the host before it relies on it: the TPM, the empty disks, DNS and the certificate.</summary>
public sealed class InstallChecksTests
{
    private static readonly InstallAnswers Answers = new()
    {
        Fqdn = "backup.example.com", AdminEmail = "admin@example.com", Environment = "staging", Workers = 2, DataDisk = "/dev/sdb", StagingDisk = "/dev/sdc",
    };

    [Fact]
    public async Task A_tpm_whose_libraries_are_missing_is_made_usable_and_the_master_key_and_the_disks_are_bound_to_it()
    {
        // A fresh Ubuntu has the TPM device but not the libraries systemd loads for it: has-tpm2 fails until they are installed.
        var host = new FakeHost();
        host.Files[HostProbe.TpmDevicePath] = "";
        var libraries = false;
        host.Script = (file, args) => (file, args.FirstOrDefault()) switch
        {
            ("apt-get", _) when args.Contains("tpm2-tools") => Done(() => libraries = true),
            ("systemd-creds", "has-tpm2") => new ProcessResult(libraries ? 0 : 1, "", ""),
            _ => null,
        };
        var facts = await HostProbe.ReadAsync(host, CancellationToken.None);
        Assert.False(facts.Tpm2);
        Assert.True(facts.TpmDevice);

        using var log = new StringWriter();
        var result = await new Installer().RunAsync(new InstallContext(host, Answers, facts, FakeHost.Release, "0.1.0", log) { SignatureVerified = true }, resume: false);
        Assert.True(result == 0, log.ToString());
        Assert.Contains("TPM 2.0 is usable", log.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("WARNING: no TPM", log.ToString(), StringComparison.Ordinal);
        Assert.Contains(host.Commands, c => c.File == "systemd-creds" && c.Args[0] == "encrypt" && c.Args.Contains("--name=master-key") && c.Args.Contains("--with-key=host+tpm2"));
        Assert.Equal(2, host.Commands.Count(c => c.File == "systemd-cryptenroll"));
        Assert.Contains("tpm2-device=auto", host.Files["/etc/crypttab"], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_host_without_a_tpm_device_gets_no_tpm_packages()
    {
        var host = new FakeHost();
        var facts = await HostProbe.ReadAsync(host, CancellationToken.None);
        Assert.False(facts.TpmDevice);
        using var log = new StringWriter();
        var result = await new Installer().RunAsync(new InstallContext(host, Answers, facts, FakeHost.Release, "0.1.0", log) { SignatureVerified = true }, resume: false);
        Assert.True(result == 0, log.ToString());
        Assert.DoesNotContain(host.Commands, c => c.File == "apt-get" && c.Args.Contains("tpm2-tools"));
        Assert.Contains("WARNING: no TPM 2.0", log.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void The_wizard_offers_only_disks_without_a_partition_table_or_a_file_system()
    {
        // Raw lsblk output leaves an empty column empty: the system disk has no file system of its own, only a partition table.
        const string Lsblk = "sda disk 68719476736  gpt\nsdb disk 274877906944  \nsdc disk 137438953472  \nsdd disk 137438953472 ext4 \nsr0 rom 2147483648  \n";
        var disks = CliApp.EmptyDisks(Lsblk);
        Assert.Equal(2, disks.Count);
        Assert.StartsWith("/dev/sdb ", disks[0], StringComparison.Ordinal);
        Assert.StartsWith("/dev/sdc ", disks[1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_host_name_that_points_elsewhere_is_named_before_the_installation_and_an_unresolved_one_skips_the_certificate_wait()
    {
        var host = new FakeHost();
        var context = Context(host, out var log);
        host.Script = (file, args) => (file, args.FirstOrDefault()) switch
        {
            ("getent", "ahosts") => new ProcessResult(0, "203.0.113.7     STREAM backup.example.com\n203.0.113.7     DGRAM  \n", ""),
            ("hostname", "-I") => new ProcessResult(0, "10.0.0.5 fd00::5 \n", ""),
            _ => null,
        };
        await InstallSteps.DnsCheckAsync(context, CancellationToken.None);
        Assert.Contains("NOTE: backup.example.com resolves to 203.0.113.7, which is not an address of this host", log.ToString(), StringComparison.Ordinal);
        Assert.False(context.CertificateNotExpected);

        host.Script = (file, args) => (file, args.FirstOrDefault()) switch
        {
            ("getent", "ahosts") => new ProcessResult(0, "10.0.0.5 STREAM backup.example.com\n", ""),
            ("hostname", "-I") => new ProcessResult(0, "10.0.0.5 \n", ""),
            _ => null,
        };
        await InstallSteps.DnsCheckAsync(context, CancellationToken.None);
        Assert.Contains("resolves to 10.0.0.5, an address of this host", log.ToString(), StringComparison.Ordinal);

        Assert.False(context.CertificateNotExpected);
        host.Script = (file, args) => file == "getent" ? new ProcessResult(0, "::1 STREAM localhost\n127.0.0.1 STREAM localhost\n", "") : null;
        await InstallSteps.DnsCheckAsync(context, CancellationToken.None);
        Assert.True(context.CertificateNotExpected);
        context.CertificateNotExpected = false;

        host.Script = (_, _) => null; // getent finds nothing
        await InstallSteps.DnsCheckAsync(context, CancellationToken.None);
        Assert.True(context.CertificateNotExpected);
        Assert.Contains("does not resolve in DNS", log.ToString(), StringComparison.Ordinal);
        await InstallSteps.CertificateCheckAsync(context, CancellationToken.None);
        Assert.DoesNotContain(host.Commands, c => c.File == "journalctl");
    }

    [Fact]
    public async Task A_refused_certificate_is_reported_with_the_reason_of_the_certificate_authority()
    {
        const string Refused = """
            {"level":"error","logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"backup.example.com","error":"HTTP 429 urn:ietf:params:acme:error:rateLimited - too many failed authorizations (5) for \"backup.example.com\" in the last 1h0m0s"}
            """;
        var host = new FakeHost();
        var context = Context(host, out var log);
        host.Script = (file, _) => file == "journalctl" ? new ProcessResult(0, "{\"level\":\"info\",\"msg\":\"obtaining certificate\"}\n" + Refused + "\n", "") : null;
        await InstallSteps.CertificateCheckAsync(context, CancellationToken.None);
        Assert.Contains("WARNING: no certificate for backup.example.com yet: HTTP 429", log.ToString(), StringComparison.Ordinal);
        Assert.Contains("rateLimited", log.ToString(), StringComparison.Ordinal);

        host.Script = (file, _) => file == "journalctl" ? new ProcessResult(0, Refused + "\n{\"level\":\"info\",\"msg\":\"certificate obtained successfully\"}\n", "") : null;
        await InstallSteps.CertificateCheckAsync(context, CancellationToken.None);
        Assert.Contains("Certificate for backup.example.com obtained.", log.ToString(), StringComparison.Ordinal);

        // Nothing decided yet: the wait ends at its limit with a warning, and the installation goes on.
        context.CertificateWait = TimeSpan.Zero;
        host.Script = (file, _) => file == "journalctl" ? new ProcessResult(0, "{\"level\":\"info\",\"msg\":\"obtaining certificate\"}\n", "") : null;
        await InstallSteps.CertificateCheckAsync(context, CancellationToken.None);
        Assert.EndsWith("(journalctl -u caddy -f).", log.ToString().TrimEnd(), StringComparison.Ordinal);
        Assert.Equal((false, null), InstallSteps.CertificateOutcome(""));
    }

    private static InstallContext Context(FakeHost host, out StringWriter log)
    {
        log = new StringWriter();
        return new InstallContext(host, Answers, new HostFacts("vaulty-test.example.com", 8, 16000, false, "ubuntu", "24.04", "x86_64"), FakeHost.Release, "0.1.0", log);
    }

    [Fact]
    public void The_vaulty_command_link_is_set_once_follows_the_release_and_leaves_a_file_of_the_administrator_alone()
    {
        var host = new FakeHost();
        Paths.EnsureCommand(host);
        Assert.DoesNotContain(Paths.Command, host.Links.Keys);   // nothing installed: nothing to link to

        host.Links[Paths.Current] = FakeHost.Release;
        Paths.EnsureCommand(host);
        Assert.Equal(Paths.CommandTarget, host.Links[Paths.Command]);
        Paths.UnlinkCommand(host);
        Assert.DoesNotContain(Paths.Command, host.Links.Keys);

        host.Files[Paths.Command] = "#!/bin/sh\n# the administrator's own wrapper\n";
        Paths.LinkCommand(host);
        Assert.DoesNotContain(Paths.Command, host.Links.Keys);
        Paths.UnlinkCommand(host);
        Assert.True(host.Files.ContainsKey(Paths.Command));
    }

    private static ProcessResult Done(Action action)
    {
        action();
        return new ProcessResult(0, "", "");
    }
}
