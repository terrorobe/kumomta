# flush

The default is `false`. For LocalDisk, `true` syncs each message file before
moving it into the spool, which can significantly reduce throughput.

For RocksDB, `true` selects `fsync` rather than `fdatasync` where supported;
it does not request a WAL sync after every write. Use
[kumo.configure_spool_wal](../configure_spool_wal.md) to choose when to sync.

```lua
kumo.on('init', function()
  kumo.define_spool {
    -- ..
    flush = false,
  }
end)
```


