//! Serialize spool writes and terminal cleanup for age-limited deferred messages.
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{watch, Mutex};

/// How to clean up a terminal message. Only a tracked message can prove that
/// there is nothing to delete. The barrier owns no message body or envelope.
pub enum SpoolRemoval {
    Ordinary,
    Skip,
    AfterWrites(SpoolWriteBarrier),
}

pub struct SpoolWriteBarrier(Arc<DeferredSpool>);

impl SpoolWriteBarrier {
    pub async fn touched(self) -> bool {
        *self.0.touched.lock().await
    }
}

#[derive(Debug)]
pub(crate) struct DeferredSpool {
    // Set before starting either write: a failed save can leave a partial pair.
    touched: Mutex<bool>,
    pub(crate) terminal: watch::Sender<bool>,
    revision: AtomicU64,
}

impl Default for DeferredSpool {
    fn default() -> Self {
        Self {
            touched: Mutex::default(),
            terminal: watch::Sender::new(false),
            revision: AtomicU64::default(),
        }
    }
}

impl DeferredSpool {
    pub(crate) fn mark_dirty(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    pub(crate) async fn save(
        self: Arc<Self>,
        write: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<()> {
        // Cancellation of a caller must not release the guard while a backend
        // write is still running. A terminal delete must follow *both* writes.
        tokio::spawn(async move {
            let mut touched = self.touched.lock().await;
            if *self.terminal.borrow() {
                return Ok(());
            }
            *touched = true;
            write.await
        })
        .await?
    }

    pub(crate) fn finish(self: Arc<Self>) -> SpoolRemoval {
        if self.terminal.send_replace(true)
            || self.touched.try_lock().is_ok_and(|touched| !*touched)
        {
            return SpoolRemoval::Skip;
        }
        SpoolRemoval::AfterWrites(SpoolWriteBarrier(self))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use tokio::sync::oneshot;

    async fn unexpected_io() -> anyhow::Result<()> {
        panic!("no spool IO expected")
    }

    #[tokio::test]
    async fn fast_handoff_skips_put_and_delete() -> anyhow::Result<()> {
        let state = Arc::new(DeferredSpool::default());
        assert!(matches!(state.clone().finish(), SpoolRemoval::Skip));
        state.save(unexpected_io()).await
    }

    #[tokio::test]
    async fn terminal_cleanup_follows_cancelled_partial_writer() -> anyhow::Result<()> {
        let state = Arc::new(DeferredSpool::default());
        let (started, writing) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let (finished, mut written) = oneshot::channel();
        let caller = tokio::spawn(state.clone().save(async move {
            started.send(()).unwrap();
            released.await?;
            finished.send(()).unwrap();
            anyhow::bail!("meta store failed")
        }));
        writing.await?;
        caller.abort();
        let SpoolRemoval::AfterWrites(barrier) = state.clone().finish() else {
            panic!("expected a partial write")
        };
        let mut barrier = std::pin::pin!(barrier.touched());
        assert!(futures::poll!(&mut barrier).is_pending());
        release.send(()).unwrap();
        assert!(barrier.await);
        written.try_recv().expect("delete raced the write");
        assert!(matches!(state.clone().finish(), SpoolRemoval::Skip));
        state.save(unexpected_io()).await
    }
}
