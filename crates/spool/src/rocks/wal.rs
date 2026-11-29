use anyhow::Context;
use kumo_prometheus::declare_metric;
use parking_lot::Mutex;
use rocksdb::DB;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WalSyncPolicy {
    #[default]
    System,
    OnSave,
    Periodic {
        interval: Duration,
        max_lag: Option<Duration>,
    },
}

pub(super) enum Wal {
    System,
    OnSave,
    Periodic(Periodic),
}

impl Wal {
    pub(super) fn new(
        policy: WalSyncPolicy,
        db: Arc<DB>,
        runtime: &Handle,
    ) -> anyhow::Result<Self> {
        Ok(match policy {
            WalSyncPolicy::System => Self::System,
            WalSyncPolicy::OnSave => Self::OnSave,
            WalSyncPolicy::Periodic { interval, max_lag } => {
                anyhow::ensure!(
                    !interval.is_zero(),
                    "periodic WAL interval must be positive"
                );
                let tracker = Arc::new(Tracker::default());
                let (stop, stop_rx) = oneshot::channel();
                let path = db.path().display().to_string();
                let task = tokio::task::Builder::new()
                    .name("periodic spool WAL sync")
                    .spawn_on(
                        run(path, tracker.clone(), interval, stop_rx, move || {
                            db.flush_wal(true).context("syncing RocksDB WAL")
                        }),
                        runtime,
                    )?;
                Self::Periodic(Periodic {
                    tracker,
                    max_lag,
                    worker: Mutex::new(Some(Worker { stop, task })),
                })
            }
        })
    }
}

pub(super) struct Periodic {
    tracker: Arc<Tracker>,
    max_lag: Option<Duration>,
    worker: Mutex<Option<Worker>>,
}

struct Worker {
    stop: oneshot::Sender<()>,
    task: JoinHandle<anyhow::Result<()>>,
}

impl Periodic {
    pub(super) fn record_write(&self) {
        let mut state = self.tracker.state.lock();
        if state.record_write(Instant::now()) {
            self.tracker.dirty.notify_one();
        }
    }

    pub(super) fn reason(&self) -> Option<&'static str> {
        self.tracker.state.lock().reason(self.max_lag)
    }

    pub(super) fn sample_metrics(&self, path: &str) {
        let state = self.tracker.state.lock();
        let age = state.age();
        let blocked = state.reason(self.max_lag).is_some();
        drop(state);
        PENDING_AGE
            .with_label_values(&[path])
            .set(age.as_millis() as i64);
        INGRESS_BLOCKED
            .with_label_values(&[path])
            .set(i64::from(blocked));
    }

    pub(super) async fn shutdown(&self) -> anyhow::Result<()> {
        let worker = self.worker.lock().take();
        if let Some(Worker { stop, task }) = worker {
            let _ = stop.send(());
            task.await.context("joining periodic WAL worker")??;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Tracker {
    state: Mutex<Generations>,
    dirty: Notify,
}

struct Generation {
    oldest: Instant,
    writes: u64,
}

#[derive(Default)]
struct Generations {
    pending: Option<Generation>,
    syncing: Option<Generation>,
    failed: bool,
}

impl Generations {
    /// Wake the worker when the first unsynced write enters a generation.
    fn record_write(&mut self, now: Instant) -> bool {
        if let Some(g) = &mut self.pending {
            g.writes += 1;
            false
        } else {
            self.pending = Some(Generation {
                oldest: now,
                writes: 1,
            });
            true
        }
    }

    fn age(&self) -> Duration {
        self.syncing
            .as_ref()
            .or(self.pending.as_ref())
            .map_or(Duration::ZERO, |g| g.oldest.elapsed())
    }

    fn reason(&self, max_lag: Option<Duration>) -> Option<&'static str> {
        if self.failed {
            Some("spool WAL sync failed")
        } else if max_lag.is_some_and(|limit| self.age() > limit) {
            Some("spool WAL sync lag exceeds the limit")
        } else {
            None
        }
    }

    // Only the single worker can rotate generations. Keep the old generation
    // visible to ingress throughout the sync. Concurrent completions populate
    // a new generation even if RocksDB happened to sync them too.
    fn begin_sync(&mut self) -> bool {
        debug_assert!(self.syncing.is_none());
        self.syncing = self.pending.take();
        self.syncing.is_some()
    }

    fn finish_sync(&mut self, success: bool) -> u64 {
        let mut syncing = self.syncing.take().expect("begin_sync with pending writes");
        self.failed = !success;
        if success {
            syncing.writes
        } else {
            if let Some(newer) = self.pending.take() {
                syncing.writes += newer.writes;
            }
            self.pending = Some(syncing);
            0
        }
    }
}

async fn wait_until_due(tracker: &Tracker, interval: Duration) {
    loop {
        let delay = {
            let state = tracker.state.lock();
            state.pending.as_ref().map(|g| {
                if state.failed {
                    interval // Retry at most once per interval, keeping original pending age.
                } else {
                    interval.saturating_sub(g.oldest.elapsed())
                }
            })
        };
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
            return;
        }
        tracker.dirty.notified().await;
    }
}

async fn run(
    path: String,
    tracker: Arc<Tracker>,
    interval: Duration,
    mut stop: oneshot::Receiver<()>,
    sync_wal: impl Fn() -> anyhow::Result<()> + Clone + Send + 'static,
) -> anyhow::Result<()> {
    let successes = SYNCS.with_label_values(&[path.as_str(), "success"]);
    let failures = SYNCS.with_label_values(&[path.as_str(), "failure"]);
    let covered = WRITES_SYNCED.with_label_values(&[path.as_str()]);
    loop {
        let stopping = tokio::select! {
            biased;
            _ = &mut stop => true,
            _ = wait_until_due(&tracker, interval) => false,
        };
        // On orderly shutdown, drain dirty work without waiting for its timer.
        if tracker.state.lock().begin_sync() {
            let result = tokio::task::spawn_blocking(sync_wal.clone())
                .await
                .context("joining RocksDB WAL sync")
                .and_then(|r| r);
            let (was_failing, count) = {
                let mut state = tracker.state.lock();
                (state.failed, state.finish_sync(result.is_ok()))
            };
            match &result {
                Ok(()) => {
                    successes.inc();
                    covered.inc_by(count);
                    if was_failing {
                        tracing::info!(
                            "periodic WAL sync at {path} succeeded after earlier failure"
                        );
                    }
                }
                Err(err) => {
                    failures.inc();
                    if !was_failing {
                        tracing::error!("periodic WAL sync at {path}: {err:#}");
                    }
                }
            }
            if stopping {
                return result;
            }
        } else if stopping {
            return Ok(());
        }
    }
}

declare_metric! {
    /// Number of completed periodic spool WAL sync attempts, by path and result (`success` or `failure`).
    ///
    /// {{since('dev')}}
    static SYNCS: IntCounterVec("rocks_spool_wal_syncs_total", &["path", "result"]);
}
declare_metric! {
    /// Number of asynchronous puts and deletes confirmed by successful periodic WAL syncs.
    ///
    /// {{since('dev')}}
    static WRITES_SYNCED: IntCounterVec("rocks_spool_wal_writes_synced_total", &["path"]);
}
declare_metric! {
    /// Sampled age in milliseconds of the oldest write still awaiting periodic WAL sync, or zero when clean.
    ///
    /// {{since('dev')}}
    static PENDING_AGE: IntGaugeVec("rocks_spool_wal_pending_age_milliseconds", &["path"]);
}
declare_metric! {
    /// One if a periodic WAL sync failure or excessive pending age is blocking ingress, sampled per database.
    ///
    /// {{since('dev')}}
    static INGRESS_BLOCKED: IntGaugeVec("rocks_spool_wal_ingress_blocked", &["path"]);
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn racing_write_needs_its_own_successful_sync() {
        let mut state = Generations::default();
        let limit = Some(Duration::from_secs(10));
        assert!(!state.begin_sync());
        let first = Instant::now() - Duration::from_secs(30);
        assert!(state.record_write(first));
        assert!(!state.record_write(first));
        assert!(state.begin_sync());
        // Starting (or hanging in) the syscall cannot relieve backpressure.
        assert!(state.reason(limit).is_some());
        let racing = Instant::now();
        state.record_write(racing);
        assert_eq!(state.finish_sync(true), 2);
        assert_eq!(state.pending.as_ref().unwrap().oldest, racing);
        assert_eq!(state.reason(limit), None);
        assert!(state.begin_sync());
        assert_eq!(state.finish_sync(true), 1);
        assert!(!state.begin_sync());
        assert_eq!(state.age(), Duration::ZERO);
    }

    #[test]
    fn failed_sync_retains_both_generations_and_blocks_even_without_lag_limit() {
        let mut state = Generations::default();
        let first = Instant::now();
        state.record_write(first);
        assert!(state.begin_sync());
        state.record_write(Instant::now());
        assert_eq!(state.finish_sync(false), 0);
        assert_eq!(state.pending.as_ref().unwrap().oldest, first);
        assert!(state.reason(None).is_some());
        assert!(state.begin_sync());
        assert!(state.reason(None).is_some());
        assert_eq!(state.finish_sync(true), 2);
        assert_eq!(state.reason(None), None);
    }

    #[tokio::test]
    async fn worker_retries_after_error_without_another_write() -> anyhow::Result<()> {
        use std::sync::atomic::{AtomicBool, Ordering};

        let tracker = Arc::new(Tracker::default());
        let error = Arc::new(AtomicBool::new(true));
        let (stop, rx) = oneshot::channel();
        tracker.state.lock().record_write(Instant::now());
        let task = tokio::spawn(run(
            "test:wal-retry".to_string(),
            tracker.clone(),
            Duration::from_millis(5),
            rx,
            {
                let error = error.clone();
                move || {
                    anyhow::ensure!(!error.load(Ordering::Relaxed), "injected sync error");
                    Ok(())
                }
            },
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            while tracker.state.lock().reason(None).is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            error.store(false, Ordering::Relaxed);
            while tracker.state.lock().reason(None).is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        assert_eq!(tracker.state.lock().age(), Duration::ZERO);
        let _ = stop.send(());
        task.await??;
        Ok(())
    }

    #[tokio::test]
    async fn synchronous_write_modes() -> anyhow::Result<()> {
        use crate::rocks::RocksSpool;
        use crate::{Spool, SpoolId};

        for (policy, expected_syncs) in [(WalSyncPolicy::System, 1), (WalSyncPolicy::OnSave, 3)] {
            let dir = tempfile::tempdir()?;
            let spool = RocksSpool::new(dir.path(), false, None, Handle::current())?;
            spool.configure_wal(policy)?;
            let id = SpoolId::new();
            let data = Arc::new(vec![42].into_boxed_slice());
            spool.store(id, data.clone(), false, None).await?;
            spool.store(id, data, true, None).await?;
            spool.remove(id).await?;
            // Inspect RocksDB's own WAL-write statistics rather than inferring
            // synchronous behavior from application bookkeeping.
            let stats = spool
                .db
                .property_value(rocksdb::properties::DBSTATS)?
                .unwrap();
            assert!(
                stats.contains(&format!(
                    "Cumulative WAL: 3 writes, {expected_syncs} syncs,"
                )),
                "{policy:?}: {stats}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn worker_groups_put_and_delete_but_not_forced_sync_or_idle_spools() -> anyhow::Result<()>
    {
        use crate::rocks::RocksSpool;
        use crate::{Spool, SpoolId};

        let dir = tempfile::tempdir()?;
        let spool = RocksSpool::new(dir.path(), false, None, Handle::current())?;
        spool.configure_wal(WalSyncPolicy::Periodic {
            interval: Duration::from_millis(10),
            max_lag: None,
        })?;
        let path = dir.path().to_str().unwrap();
        let covered = WRITES_SYNCED.with_label_values(&[path]);
        let successes = SYNCS.with_label_values(&[path, "success"]);
        let id = SpoolId::new();
        // No awaits yield in the uncontended store/remove fast paths. On the
        // current-thread runtime the group is complete before the worker runs.
        let data = Arc::new(vec![42].into_boxed_slice());
        spool.store(id, data.clone(), false, None).await?;
        // The forced write is durable itself; it must not clear a pending group.
        spool.store(id, data, true, None).await?;
        spool.remove(id).await?;
        tokio::time::timeout(Duration::from_secs(5), async {
            while covered.get() == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await?;
        // A clean shutdown and idle intervals must not issue extra WAL syncs.
        tokio::time::sleep(Duration::from_millis(25)).await;
        spool.shutdown().await?;
        assert_eq!(successes.get(), 1);
        assert_eq!(covered.get(), 2);
        Ok(())
    }
}
