# kumo.configure_spool_wal

{{since('dev')}}

Choose when RocksDB syncs the write-ahead logs (WALs) for the `data` and
`meta` spools. Call this function once in [init](../events/init.md), before
or after [defining the spools](define_spool/index.md). Both must use RocksDB.
Omitting the call preserves existing behavior for all spool backends.

```lua
kumo.on('init', function()
  kumo.configure_spool_wal {
    wal_sync_policy = 'periodic:5s',
    max_wal_sync_lag = '15s',
  }
end)
```

| `wal_sync_policy` | Behavior |
| --- | --- |
| `system` (default) | Ordinary puts and deletes do not request a WAL sync. The OS and RocksDB determine when writes reach storage. |
| `on_save` | Each put and delete requests a synchronous RocksDB write. The operation waits for that database's WAL sync before returning. |
| `periodic:<interval>` | Writes return without waiting for a sync. A background worker per database groups unsynced puts and deletes and targets a WAL sync one interval after the oldest pending write. It skips clean databases. The interval must be positive. |

[message:set_force_sync(true)](../message/set_force_sync.md) requests a synchronous
save under every policy. A periodic worker conservatively counts only writes it
observed before starting its own sync; writes racing with it may require another
round. On orderly shutdown each worker syncs any pending group without waiting
for the interval; shutdown can still wait for storage. The two databases do not
form an atomic transaction.

A successful ordinary write in `system` or `periodic` mode has passed through
RocksDB to the OS. A host or power failure before sync can lose recent puts or
undo recent deletes, which can cause message loss or duplicate delivery. The
periodic interval is a scheduling target, not a hard durability bound. These
settings do not cause messages held only in memory to be saved sooner.

## Admission and monitoring

`max_wal_sync_lag` is an optional positive duration for `periodic` mode. If
the oldest pending write in either database exceeds it, new SMTP connections
and `MAIL FROM` transactions are temporarily refused. HTTP injection and
`GET /api/check-liveness/v1` return `503`. Set the limit above the interval
with allowance for I/O latency to avoid shedding healthy traffic. An idle,
clean spool has zero lag. Pending age starts when a successful non-sync write
is recorded, and includes time spent waiting for a sync to complete.

A periodic sync error closes the same ingress gate even without a lag limit.
Delivery and sync retries continue. Ingress reopens when neither database has
an outstanding sync error or excessive lag. Storage errors can independently
trigger [spool health protection](suspend_delivery_when_spool_unhealthy.md).

Use [rocks_spool_wal_syncs_total](../metrics/kumod/rocks_spool_wal_syncs_total.md)
(labels `path`, `result`) to see successful syncs and failures. Compare increases
in [rocks_spool_wal_writes_synced_total](../metrics/kumod/rocks_spool_wal_writes_synced_total.md)
with successful syncs for the same path to measure grouping. The spool monitor
samples [rocks_spool_wal_pending_age_milliseconds](../metrics/kumod/rocks_spool_wal_pending_age_milliseconds.md)
and [rocks_spool_wal_ingress_blocked](../metrics/kumod/rocks_spool_wal_ingress_blocked.md)
per path every five seconds; admission checks use current state, not the sampled
gauges. Inspect the daemon log for the underlying error if syncs fail.
