use crate::kumod::{DaemonWithMaildir, DaemonWithMaildirOptions, KumoArgs, MailGenParams};
use anyhow::Context;
use kumo_api_types::InspectMessageV1Request;
use rfc5321::Response;
use std::path::Path;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(15);

fn gated_source(age: &str, gate: &Path) -> DaemonWithMaildirOptions {
    DaemonWithMaildirOptions::new()
        .env("KUMOD_MAX_UNSPOOLED_AGE", age)
        .env("KUMOD_TEST_DATA_GATE", gate.to_str().unwrap())
}

fn inspect_request(response: Response) -> anyhow::Result<InspectMessageV1Request> {
    assert_eq!(response.code, 250);
    let id = response
        .content
        .strip_prefix("OK ids=")
        .context("expected spool id")?;
    Ok(InspectMessageV1Request {
        id: id.to_owned().try_into()?,
        want_body: true,
    })
}

async fn wait_until(description: &str, condition: impl Fn() -> bool) -> anyhow::Result<()> {
    tokio::time::timeout(WAIT, async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .with_context(|| format!("waiting for {description}"))
}

fn spool_file(
    daemon: &DaemonWithMaildir,
    name: &str,
    req: &InspectMessageV1Request,
) -> std::path::PathBuf {
    req.id
        .compute_path(&daemon.source.dir.path().join(name).join("data"))
}

// The source spools are isolated RocksDB instances with no other writers.
// A delete of a never-written ID would still append a WAL tombstone.
fn wal_bytes(daemon: &DaemonWithMaildir) -> anyhow::Result<u64> {
    let mut total = 0;
    for name in ["meta-spool", "data-spool"] {
        for entry in std::fs::read_dir(daemon.source.dir.path().join(name))? {
            let entry = entry?;
            if entry.path().extension().is_some_and(|ext| ext == "log") {
                total += entry.metadata()?.len();
            }
        }
    }
    Ok(total)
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
async fn ack_before_peer_or_age_and_fast_handoff_without_save() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let gate = dir.path().join("release");
    // The source client times out before a minute. Only the test can release the sink.
    let mut daemon = gated_source("1m", &gate).start().await?;
    let before = saves(&daemon).await?;
    let wal_before = wal_bytes(&daemon)?;
    let mut client = daemon.smtp_client().await?;
    inspect_request(MailGenParams::default().send(&mut client).await?)?;
    wait_until("sink DATA", || gate.with_extension("entered").exists()).await?;
    assert_eq!(saves(&daemon).await?, before);
    std::fs::write(&gate, b"")?;
    assert!(daemon.wait_for_maildir_count(1, WAIT).await);
    daemon
        .source
        .wait_for_metric(
            WAIT,
            // Recorded after the dispatcher's terminal cleanup has returned.
            |m| {
                m.name().as_str() == "deliver_message_latency_rollup" && m.as_histogram().count > 0.
            },
            |values| !values.is_empty(),
        )
        .await?;
    assert_eq!(saves(&daemon).await?, before);
    assert_eq!(wal_bytes(&daemon)?, wal_before);
    daemon.stop_both().await
}

#[tokio::test]
async fn age_saves_ready_and_in_flight_messages_without_cancelling_delivery() -> anyhow::Result<()>
{
    let dir = tempfile::tempdir()?;
    let gate = dir.path().join("release");
    let mut daemon = gated_source("2s", &gate)
        .env("KUMOD_TEST_SOURCE_SPOOL_KIND", "LocalDisk")
        .start()
        .await?;
    let mut client = daemon.smtp_client().await?;
    // source.lua limits this route to one connection. The sink holds the first
    // transaction at end of DATA; the second message must age in the ready queue.
    let recipient = "recip@two-hosts.example.com";
    let params = MailGenParams {
        recip: Some(recipient),
        ..Default::default()
    };
    let in_flight = inspect_request(params.send(&mut client).await?)?;
    wait_until("sink DATA", || gate.with_extension("entered").exists()).await?;
    let ready = inspect_request(params.send(&mut client).await?)?;
    let mut files = vec![];
    for req in [in_flight, ready] {
        let meta = spool_file(&daemon, "meta-spool", &req);
        let data = spool_file(&daemon, "data-spool", &req);
        wait_until("age-triggered save of body and envelope", || {
            meta.is_file() && data.is_file()
        })
        .await?;
        let persisted = daemon
            .source
            .api_client()
            .admin_inspect_message_v1(&req)
            .await?;
        assert_eq!(persisted.message.recipient, [recipient]);
        assert!(!persisted.message.data.unwrap().is_empty());
        files.extend([meta, data]);
    }
    std::fs::write(&gate, b"")?;
    assert!(daemon.wait_for_maildir_count(2, WAIT).await);
    wait_until("terminal removal from both spools", || {
        files.iter().all(|p| !p.exists())
    })
    .await?;
    daemon.stop_both().await
}

#[tokio::test]
async fn terminal_handoff_cleans_partial_save_while_storage_is_unavailable() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let gate = dir.path().join("release");
    let mut daemon = gated_source("0s", &gate)
        .env("KUMOD_TEST_SOURCE_SPOOL_KIND", "LocalDisk")
        .start()
        .await?;
    let staging = daemon.source.dir.path().join("meta-spool/new");
    std::fs::remove_dir(&staging)?;
    let mut client = daemon.smtp_client().await?;
    let req = inspect_request(MailGenParams::default().send(&mut client).await?)?;
    daemon
        .source
        .wait_for_metric(
            WAIT,
            |m| m.name().as_str() == "deferred_spool_save_failures_total",
            |values| values.iter().any(|v| *v > 0.),
        )
        .await?;
    let data = spool_file(&daemon, "data-spool", &req);
    let meta = spool_file(&daemon, "meta-spool", &req);
    assert!(data.is_file());
    assert!(!meta.exists());
    std::fs::write(&gate, b"")?;
    assert!(daemon.wait_for_maildir_count(1, WAIT).await);
    wait_until("terminal removal of partial save", || !data.exists()).await?;
    std::fs::create_dir(&staging)?;
    daemon.stop_both().await?;
    assert!(
        !data.exists() && !meta.exists(),
        "save resurrected a delivered message"
    );
    Ok(())
}

#[tokio::test]
async fn partial_save_retries_and_recovers_only_outstanding_recipient() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let gate = dir.path().join("release");
    let mut daemon = gated_source("1m", &gate)
        .env("KUMOD_TEST_SOURCE_SPOOL_KIND", "LocalDisk")
        .env("KUMOD_BATCH_HANDLING", "BatchByDomain")
        .start()
        .await?;
    let mut client = daemon.smtp_client().await?;
    let retry = "greylist-retry-1s@example.com";
    let req = inspect_request(
        MailGenParams {
            recip_list: Some(vec!["recip@example.com", retry]),
            body: Some("retain this accepted body"),
            ..Default::default()
        }
        .send_batch(&mut client)
        .await?
        .response,
    )?;
    wait_until("sink DATA", || gate.with_extension("entered").exists()).await?;

    // Only the metadata store fails. Unlike chmod this works as root, too.
    let staging = daemon.source.dir.path().join("meta-spool/new");
    std::fs::remove_dir(&staging)?;
    let release_time = Instant::now();
    std::fs::write(&gate, b"")?;
    daemon
        .source
        .wait_for_metric(
            WAIT,
            |m| m.name().as_str() == "deferred_spool_save_failures_total",
            |values| values.iter().any(|v| *v >= 2.),
        )
        .await?;
    assert!(
        release_time.elapsed() >= Duration::from_secs(1),
        "retry was not paced"
    );
    let data = spool_file(&daemon, "data-spool", &req);
    let meta = spool_file(&daemon, "meta-spool", &req);
    assert!(data.is_file());
    assert!(!meta.exists());
    std::fs::create_dir(&staging)?;
    wait_until("repaired envelope", || meta.is_file()).await?;
    let persisted = daemon
        .source
        .api_client()
        .admin_inspect_message_v1(&req)
        .await?;
    assert_eq!(persisted.message.recipient, [retry]);
    assert!(persisted
        .message
        .data
        .unwrap()
        .contains("retain this accepted body"));
    assert_eq!(daemon.extract_maildir_messages()?.len(), 1);

    drop(client);
    let stopped = daemon.source.stop_temporarily().await?;
    daemon.source = stopped
        .start(KumoArgs {
            policy_file: "source.lua".into(),
            env: vec![
                ("KUMOD_TEST_SOURCE_SPOOL_KIND".into(), "LocalDisk".into()),
                (
                    "KUMOD_SMTP_SINK_PORT".into(),
                    daemon.sink.listener("smtp").port().to_string(),
                ),
            ],
        })
        .await?;
    daemon
        .source
        .kcli_text([
            "rebind",
            "--everything",
            "--always-flush",
            "--reason",
            "deliver recovered recipient",
        ])
        .await?;
    assert!(daemon.wait_for_maildir_count(2, WAIT).await);
    wait_until("recovered message cleanup", || {
        !meta.exists() && !data.exists()
    })
    .await?;
    daemon.stop_both().await?;
    assert_eq!(daemon.extract_maildir_messages()?.len(), 2);
    Ok(())
}
