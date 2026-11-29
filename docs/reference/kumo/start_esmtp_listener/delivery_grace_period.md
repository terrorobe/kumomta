# delivery_grace_period

Gives delivery a head start before writing an incoming ESMTP message to the spool.
For example:

```lua
kumo.start_esmtp_listener {
  delivery_grace_period = '5s',
}
```

The period starts at the end of DATA. Reception policy, queue resolution, time
in the ready queue and the downstream transaction share that budget. If the
deadline passes, Kumo starts saving the message; `5s` is not a timeout for the
upstream reply or for an in-flight delivery. Under memory pressure, on a
transient failure, or when scheduling a retry, Kumo can spool earlier.

The final `250` waits until every relayed message has completed a downstream
handoff or both its data and metadata have been saved. An unsuccessful or
partial SMTP handoff takes the spool path before status rewriting or retry.
Deferred SMTP injection and HTTP generation spool before running policy. Mail
intentionally discarded at reception (such as the `null` queue) is unchanged.

The setting does not change spool durability or force a disk sync. On an
ambiguous transaction (for example a lost upstream reply, or one recipient
succeeding while another cannot be spooled), retry can duplicate delivery.

Unset by default. `0s` starts spooling immediately. An explicit value,
including `0s`, conflicts with [deferred_spool](deferred_spool.md) set to
`true`. Like other listener parameters, it can be set by `peer`, `via` and
`smtp_server_get_dynamic_parameters` overrides.
