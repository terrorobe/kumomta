# max_unspooled_age

{{since('dev')}}

When [deferred_spool](deferred_spool.md) is `true`, start saving messages that
are still outstanding at the specified age. The age starts at the end of DATA:
reception policy, time in the ready queue and time waiting for the downstream
SMTP reply all count. The save does not cancel delivery. A fast handoff that
never touched the spool needs neither a write nor a delete.

```lua
kumo.start_esmtp_listener {
  deferred_spool = true,
  max_unspooled_age = '5s',
}
```

The listener returns `250` on successful queue insertion. It does not wait for
the downstream reply, the timer or the background save. A transient delivery
failure, memory pressure, scheduling for later or shutdown can trigger an
earlier save. If a save fails, Kumo retains the outstanding message and retries
with backoff. Monitor
[deferred_spool_save_failures_total](../../metrics/kumod/deferred_spool_save_failures_total.md)
and the daemon log for storage failures.

!!! danger
    The age is a target for starting a save, not a durability guarantee. A crash
    can lose accepted mail before the save completes, including while storage is
    unavailable. A crash after a downstream handoff but before the corresponding
    envelope update or delete can also replay a recipient. Once saved, the
    configured spool and [WAL sync policy](../configure_spool_wal.md) apply.

Unset by default (no age timer). An explicit value requires `deferred_spool = true`;
`'0s'` requests a background save immediately and still does not wait before replying.
