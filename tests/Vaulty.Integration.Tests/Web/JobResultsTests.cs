using Vaulty.Web.Browse;

namespace Vaulty.Integration.Tests.Web;

/// <summary>The result column of the jobs list: words a person reads, never the raw keys of the counts.</summary>
public sealed class JobResultsTests
{
    [Fact]
    public void A_backup_shows_what_the_snapshot_holds_and_what_the_run_changed()
    {
        Assert.Equal("10 messages, 14 folders; 2 new or changed",
            JobResults.Text("backup", """{"exceptions":0,"folders":14,"items":10,"mail":10,"changed":2,"removed":0}"""));
        Assert.Equal("1 file, 1 folder; 0 new or changed, 3 removed",
            JobResults.Text("backup", """{"exceptions":0,"file":1,"folders":1,"items":1,"changed":0,"removed":3}"""));
        Assert.Equal("0 items, 16 folders; 0 new or changed",
            JobResults.Text("backup", """{"exceptions":0,"folders":16,"items":0,"changed":0,"removed":0}"""));
    }

    [Fact]
    public void A_backup_from_before_the_change_counts_and_one_with_exceptions_read_well()
    {
        Assert.Equal("4 files", JobResults.Text("backup", """{"exceptions":0,"file":4,"folders":0,"items":4}"""));
        Assert.Equal("58 messages, 4 folders; 58 new or changed; 2 exceptions",
            JobResults.Text("backup", """{"exceptions":2,"folders":4,"items":58,"mail":58,"changed":58,"removed":0}"""));
    }

    [Fact]
    public void A_discovery_names_what_it_found_and_only_the_exceptions_that_happened()
    {
        Assert.Equal("2 mailboxes, 2 OneDrives", JobResults.Text("discovery",
            """{"drives":2,"mailboxes":2,"reappeared":0,"not_selected":0,"not_protected":0,"source_deleted":0,"shared_mailboxes":0,"resource_mailboxes":0}"""));
        Assert.Equal("1 mailbox, 1 OneDrive, 1 shared mailbox, 3 not selected, 1 deleted at the source", JobResults.Text("discovery",
            """{"drives":1,"mailboxes":1,"not_selected":3,"source_deleted":1,"shared_mailboxes":1}"""));
    }

    [Fact]
    public void An_export_says_exported_and_a_restore_restored()
    {
        Assert.Equal("1 of 1 item exported", JobResults.Text("export", """{"items":1,"failed":0,"skipped":0,"restored":1}"""));
        Assert.Equal("3 of 5 items restored, 1 skipped, 1 failed", JobResults.Text("restore", """{"items":5,"failed":1,"skipped":1,"restored":3}"""));
    }

    [Fact]
    public void No_counts_or_unreadable_counts_show_nothing()
    {
        Assert.Equal("", JobResults.Text("backup", "{}"));
        Assert.Equal("", JobResults.Text("verification", null));
        Assert.Equal("", JobResults.Text("backup", "not json"));
    }
}
