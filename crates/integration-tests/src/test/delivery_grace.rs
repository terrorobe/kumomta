use crate::kumod::{DaemonWithMaildir, DaemonWithMaildirOptions, MailGenParams};

async fn start() -> anyhow::Result<DaemonWithMaildir> {
    // Longer than the client's response timeout: neither scenario should have
    // to wait for the grace timer itself.
    DaemonWithMaildirOptions::new()
        .env("KUMOD_DELIVERY_GRACE_PERIOD", "1m")
        .start()
        .await
}

async fn saves(daemon: &DaemonWithMaildir) -> anyhow::Result<f64> {
    let counts = daemon
        .source
        .api_client()
        .get_metrics(|m| {
            (m.name().as_str() == "message_save_latency").then(|| m.as_histogram().count)
        })
        .await?;
    Ok(counts.into_iter().sum())
}

#[tokio::test]
async fn delivery_grace_immediate_handoff_skips_save() -> anyhow::Result<()> {
    let mut daemon = start().await?;
    let before = saves(&daemon).await?;
    let mut client = daemon.smtp_client().await?;
    let response = MailGenParams::default().send(&mut client).await?;
    assert_eq!(response.code, 250);
    // The sink inserts synchronously into Maildir before *its* final 250.
    // No polling: a queue insertion alone at the source is not acceptance.
    assert_eq!(daemon.extract_maildir_messages()?.len(), 1);
    assert_eq!(saves(&daemon).await?, before);
    daemon.stop_both().await?;
    Ok(())
}

#[tokio::test]
async fn delivery_grace_expiry_does_not_cancel_pending_delivery() -> anyhow::Result<()> {
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir()?;
    let gate = dir.path().join("release");
    let mut daemon = DaemonWithMaildirOptions::new()
        .env("KUMOD_DELIVERY_GRACE_PERIOD", "200ms")
        .env("KUMOD_TEST_DATA_GATE", gate.to_str().unwrap())
        .start()
        .await?;
    let mut client = daemon.smtp_client().await?;
    let before = saves(&daemon).await?;
    let start = Instant::now();
    let response = MailGenParams::default().send(&mut client).await?;
    assert_eq!(response.code, 250);
    assert!(start.elapsed() >= Duration::from_millis(200));
    assert!(saves(&daemon).await? > before);
    std::fs::write(gate, b"")?;
    assert!(
        daemon
            .wait_for_maildir_count(1, Duration::from_secs(10))
            .await
    );
    daemon.stop_both().await?;
    Ok(())
}

#[tokio::test]
async fn delivery_grace_waits_for_handoff_and_transient_sibling_save() -> anyhow::Result<()> {
    let mut daemon = start().await?;
    let before = saves(&daemon).await?;
    let mut client = daemon.smtp_client().await?;
    let response = MailGenParams {
        recip_list: Some(vec!["recip@example.com", "tempfail@example.com"]),
        ..Default::default()
    }
    .send_batch(&mut client)
    .await?;
    assert_eq!(response.response.code, 250);
    assert_eq!(daemon.extract_maildir_messages()?.len(), 1);
    assert!(saves(&daemon).await? > before);
    daemon.stop_both().await?;
    Ok(())
}
