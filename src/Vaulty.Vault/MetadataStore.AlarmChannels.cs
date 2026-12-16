namespace Vaulty.Vault;

/// <summary>An alarm webhook added from the Vaulty portal. Its removal, once asked, takes effect at <see cref="RemovalEffectiveAt"/>.</summary>
/// <param name="Secret">The key the vault signs JSON alarms with; Vaulty shows it once, when the channel is added.</param>
public sealed record PortalAlarmChannel(string Id, string Name, string Url, string Format, byte[] Secret, DateTimeOffset AddedAt, string AddedBy,
    DateTimeOffset? RemovalRequestedAt, DateTimeOffset? RemovalEffectiveAt, string? RemovalRequestedBy)
{
    /// <summary>The name its delivery status is kept under.</summary>
    public string ChannelKey => $"webhook:{Id}";
}

/// <summary>The last delivery over one alarm channel, and the last error.</summary>
public sealed record AlarmChannelStatus(string Channel, DateTimeOffset? LastSentAt, string? LastError, DateTimeOffset? LastErrorAt);

/// <summary>Alarm webhooks from the portal, and the delivery status of every alarm channel.</summary>
public sealed partial class MetadataStore
{
    public void AddAlarmChannel(PortalAlarmChannel channel)
    {
        ArgumentNullException.ThrowIfNull(channel);
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO alarm_channels (id, name, url, format, secret, added_ms, added_by) VALUES ($id, $name, $url, $format, $secret, $added, $by)
            """;
        command.Parameters.AddWithValue("$id", channel.Id);
        command.Parameters.AddWithValue("$name", channel.Name);
        command.Parameters.AddWithValue("$url", channel.Url);
        command.Parameters.AddWithValue("$format", channel.Format);
        command.Parameters.AddWithValue("$secret", channel.Secret);
        command.Parameters.AddWithValue("$added", channel.AddedAt.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$by", channel.AddedBy);
        command.ExecuteNonQuery();
    }

    public IReadOnlyList<PortalAlarmChannel> ListAlarmChannels()
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, name, url, format, secret, added_ms, added_by, removal_requested_ms, removal_effective_ms, removal_requested_by
              FROM alarm_channels ORDER BY added_ms, id
            """;
        using var reader = command.ExecuteReader();
        var result = new List<PortalAlarmChannel>();
        while (reader.Read())
        {
            result.Add(new PortalAlarmChannel(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3), (byte[])reader.GetValue(4),
                DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(5)), reader.GetString(6),
                reader.IsDBNull(7) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(7)),
                reader.IsDBNull(8) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(8)),
                reader.IsDBNull(9) ? null : reader.GetString(9)));
        }
        return result;
    }

    public PortalAlarmChannel? FindAlarmChannel(string id) => ListAlarmChannels().FirstOrDefault(c => c.Id == id);

    /// <summary>Records a removal request; false when the channel does not exist or its removal is asked already.</summary>
    public bool RequestAlarmChannelRemoval(string id, DateTimeOffset at, DateTimeOffset effective, string requestedBy)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE alarm_channels SET removal_requested_ms = $at, removal_effective_ms = $effective, removal_requested_by = $by
             WHERE id = $id AND removal_requested_ms IS NULL
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$effective", effective.ToUnixTimeMilliseconds());
        command.Parameters.AddWithValue("$by", requestedBy);
        return command.ExecuteNonQuery() == 1;
    }

    /// <summary>Withdraws a pending removal; false when none was pending.</summary>
    public bool CancelAlarmChannelRemoval(string id)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE alarm_channels SET removal_requested_ms = NULL, removal_effective_ms = NULL, removal_requested_by = NULL
             WHERE id = $id AND removal_requested_ms IS NOT NULL
            """;
        command.Parameters.AddWithValue("$id", id);
        return command.ExecuteNonQuery() == 1;
    }

    public bool DeleteAlarmChannel(string id)
    {
        using var connection = Open();
        using var transaction = BeginWrite(connection);
        using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "DELETE FROM alarm_channels WHERE id = $id; DELETE FROM alarm_channel_status WHERE channel = $key;";
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$key", $"webhook:{id}");
        var deleted = command.ExecuteNonQuery() > 0;
        transaction.Commit();
        return deleted;
    }

    public void RecordAlarmDelivery(string channel, DateTimeOffset at, string? error)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = error is null
            ? """
              INSERT INTO alarm_channel_status (channel, last_sent_ms) VALUES ($channel, $at)
              ON CONFLICT (channel) DO UPDATE SET last_sent_ms = excluded.last_sent_ms
              """
            : """
              INSERT INTO alarm_channel_status (channel, last_error, last_error_ms) VALUES ($channel, $error, $at)
              ON CONFLICT (channel) DO UPDATE SET last_error = excluded.last_error, last_error_ms = excluded.last_error_ms
              """;
        command.Parameters.AddWithValue("$channel", channel);
        command.Parameters.AddWithValue("$at", at.ToUnixTimeMilliseconds());
        if (error is not null) command.Parameters.AddWithValue("$error", error.Length > 500 ? error[..500] : error);
        command.ExecuteNonQuery();
    }

    public AlarmChannelStatus? AlarmChannelStatusOf(string channel)
    {
        using var connection = Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT channel, last_sent_ms, last_error, last_error_ms FROM alarm_channel_status WHERE channel = $channel";
        command.Parameters.AddWithValue("$channel", channel);
        using var reader = command.ExecuteReader();
        if (!reader.Read()) return null;
        return new AlarmChannelStatus(reader.GetString(0),
            reader.IsDBNull(1) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(1)),
            reader.IsDBNull(2) ? null : reader.GetString(2),
            reader.IsDBNull(3) ? null : DateTimeOffset.FromUnixTimeMilliseconds(reader.GetInt64(3)));
    }
}
