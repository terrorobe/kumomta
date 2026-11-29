//! A grace message has one admission decision and one serialized spool IO path.
//! Finishing a message closes that path, including for clones held by policy.
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{watch, Mutex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GraceOutcome {
    Pending,
    Spooled,
    Delivered,
    Failed(String),
}

#[derive(Clone, Copy, Debug)]
pub enum TerminalDisposition {
    Delivered,
    Failed,
}

#[derive(Debug, Default)]
struct IoState {
    touched_spool: bool,
    terminal: bool,
}

#[derive(Debug)]
pub(crate) struct DeliveryGrace {
    io: Mutex<IoState>,
    pub(crate) outcome: watch::Sender<GraceOutcome>,
    revision: AtomicU64,
    intake_deadline: Instant,
}

impl DeliveryGrace {
    pub(crate) fn new(intake_deadline: Instant) -> Self {
        Self {
            io: Mutex::default(),
            intake_deadline,
            outcome: watch::Sender::new(GraceOutcome::Pending),
            revision: AtomicU64::default(),
        }
    }

    pub(crate) fn save_deadline(&self, caller: Option<Instant>) -> Option<Instant> {
        if *self.outcome.borrow() == GraceOutcome::Pending {
            Some(
                caller
                    .unwrap_or(self.intake_deadline)
                    .min(self.intake_deadline),
            )
        } else {
            caller
        }
    }

    pub(crate) fn mark_dirty(&self) {
        self.revision.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    /// Admission is a single decision, independent of IO cleanup. In particular,
    /// a handoff confirmed during a blocked write need not wait for that write.
    fn settle(&self, decision: impl FnOnce() -> GraceOutcome) -> bool {
        self.outcome.send_if_modified(|outcome| {
            if *outcome != GraceOutcome::Pending {
                return false;
            }
            *outcome = decision();
            true
        })
    }

    pub(crate) async fn save(
        self: Arc<Self>,
        save: impl Future<Output = anyhow::Result<()>> + Send + 'static,
        remove: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<()> {
        // A cancelled caller must not drop the IO guard while a backend write
        // is still running. In particular a terminal delete must run *after*
        // both sides of any partial save have settled.
        tokio::spawn(async move {
            let mut io = self.io.lock().await;
            if io.terminal || *self.outcome.borrow() == GraceOutcome::Delivered {
                return match &*self.outcome.borrow() {
                    GraceOutcome::Failed(err) => Err(anyhow::anyhow!("{err}")),
                    _ => Ok(()),
                };
            }
            io.touched_spool = true;
            if let Err(err) = save.await {
                if self.settle(|| GraceOutcome::Failed(format!("{err:#}"))) {
                    io.terminal = true;
                    if let Err(cleanup_err) = remove.await {
                        return Err(
                            err.context(format!("cleaning up failed save: {cleanup_err:#}"))
                        );
                    }
                }
                if *self.outcome.borrow() == GraceOutcome::Delivered {
                    return Ok(()); // The terminal path owns cleanup.
                }
                return Err(err);
            }
            self.settle(|| GraceOutcome::Spooled);
            Ok(())
        })
        .await?
    }

    fn mark_terminal(&self, io: &mut IoState, disposition: TerminalDisposition) {
        io.terminal = true;
        self.settle(|| match disposition {
            TerminalDisposition::Delivered => GraceOutcome::Delivered,
            TerminalDisposition::Failed => GraceOutcome::Failed(
                "message reached a terminal disposition without delivery or spool save".into(),
            ),
        });
    }

    pub(crate) async fn finish(
        self: Arc<Self>,
        disposition: TerminalDisposition,
        remove: impl Future<Output = anyhow::Result<()>> + Send + 'static,
    ) -> anyhow::Result<()> {
        if matches!(disposition, TerminalDisposition::Delivered) {
            self.settle(|| GraceOutcome::Delivered);
        }
        if let Ok(mut io) = self.io.try_lock() {
            if !io.touched_spool {
                self.mark_terminal(&mut io, disposition);
                return Ok(());
            }
        }
        tokio::spawn(async move {
            let mut io = self.io.lock().await;
            if io.terminal {
                return Ok(());
            }
            self.mark_terminal(&mut io, disposition);
            if io.touched_spool {
                remove.await?;
            }
            Ok(())
        })
        .await?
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
    async fn delivery_beats_save() -> anyhow::Result<()> {
        let grace = Arc::new(DeliveryGrace::new(Instant::now()));
        grace
            .clone()
            .finish(TerminalDisposition::Delivered, unexpected_io())
            .await?;
        grace.clone().save(unexpected_io(), unexpected_io()).await?;
        assert_eq!(*grace.outcome.borrow(), GraceOutcome::Delivered);
        Ok(())
    }

    #[tokio::test]
    async fn cancelled_writer_finishes_before_terminal_remove() -> anyhow::Result<()> {
        let grace = Arc::new(DeliveryGrace::new(Instant::now()));
        let (started, writing) = oneshot::channel();
        let (release, released) = oneshot::channel();
        let (finished, mut written) = oneshot::channel();
        let caller = tokio::spawn(grace.clone().save(
            async move {
                started.send(()).unwrap();
                released.await?;
                finished.send(()).unwrap();
                Ok(())
            },
            unexpected_io(),
        ));
        writing.await?;
        caller.abort();
        let _ = caller.await;
        assert_eq!(*grace.outcome.borrow(), GraceOutcome::Pending);
        let cleanup = tokio::spawn(grace.clone().finish(
            TerminalDisposition::Delivered,
            async move {
                written.try_recv().expect("delete raced the write");
                Ok(())
            },
        ));
        let mut outcome = grace.outcome.subscribe();
        outcome.wait_for(|o| *o == GraceOutcome::Delivered).await?;
        release.send(()).unwrap();
        cleanup.await??;
        grace.clone().save(unexpected_io(), unexpected_io()).await?;
        assert_eq!(*grace.outcome.borrow(), GraceOutcome::Delivered);
        Ok(())
    }

    #[tokio::test]
    async fn partial_save_failure_is_not_an_acceptance() {
        let grace = Arc::new(DeliveryGrace::new(Instant::now()));
        let (removed, cleanup) = oneshot::channel();
        grace
            .clone()
            .save(async { anyhow::bail!("meta store failed") }, async move {
                removed.send(()).unwrap();
                Ok(())
            })
            .await
            .unwrap_err();
        cleanup.await.unwrap();
        grace
            .clone()
            .finish(TerminalDisposition::Delivered, unexpected_io())
            .await
            .unwrap();
        assert!(
            matches!(&*grace.outcome.borrow(), GraceOutcome::Failed(err) if err == "meta store failed")
        );
    }
}
