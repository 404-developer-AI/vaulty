using MudBlazor;

namespace Vaulty.Web.Components.Shared;

public static class DialogExtensions
{
    /// <summary>Asks for confirmation with <see cref="ConfirmDialog"/>; true only when the user confirmed.</summary>
    public static async Task<bool> ConfirmAsync(this IDialogService dialogs, string title, string message, string confirmText,
        bool danger = false, bool stepUp = false, string? typeToConfirm = null, IReadOnlyList<string>? details = null, string cancelText = "Cancel")
    {
        ArgumentNullException.ThrowIfNull(dialogs);
        var parameters = new DialogParameters<ConfirmDialog>
        {
            { d => d.Title, title },
            { d => d.Message, message },
            { d => d.ConfirmText, confirmText },
            { d => d.CancelText, cancelText },
            { d => d.Danger, danger },
            { d => d.StepUp, stepUp },
            { d => d.TypeToConfirm, typeToConfirm },
            { d => d.Details, details },
        };
        var dialog = await dialogs.ShowAsync<ConfirmDialog>(title, parameters,
            new DialogOptions { MaxWidth = MaxWidth.Small, CloseOnEscapeKey = true, NoHeader = false, CloseButton = false });
        var result = await dialog.Result;
        return result is { Canceled: false, Data: true };
    }
}

public static class BackupDataDialogExtensions
{
    /// <summary>
    /// Asks what happens to the backup data of protected objects (<see cref="DeleteBackupDataDialog"/>); null when cancelled.
    /// </summary>
    public static async Task<DeleteBackupDataDialog.Choice?> AskBackupDataDeletionAsync(this IDialogService dialogs, string title, string? message,
        string subject, DateTimeOffset? earliestAt, bool stepUp, bool offerKeep = false, string keepLabel = "Exclude", string? keepText = null,
        DateTimeOffset? vaultWaitEndsAt = null)
    {
        ArgumentNullException.ThrowIfNull(dialogs);
        var parameters = new DialogParameters<DeleteBackupDataDialog>
        {
            { d => d.Title, title },
            { d => d.Message, message },
            { d => d.Subject, subject },
            { d => d.EarliestAt, earliestAt },
            { d => d.StepUp, stepUp },
            { d => d.OfferKeep, offerKeep },
            { d => d.KeepLabel, keepLabel },
            { d => d.VaultWaitEndsAt, vaultWaitEndsAt },
        };
        if (keepText is not null) parameters.Add(d => d.KeepText, keepText);
        var dialog = await dialogs.ShowAsync<DeleteBackupDataDialog>(title, parameters,
            new DialogOptions { MaxWidth = MaxWidth.Small, CloseOnEscapeKey = true, CloseButton = false });
        var result = await dialog.Result;
        return result is { Canceled: false, Data: DeleteBackupDataDialog.Choice choice } ? choice : null;
    }
}
