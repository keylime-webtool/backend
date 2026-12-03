//! Dev tool: stand-in for the Keylime verifier's revocation PUB socket
//! (FR-096, FR-100).
//!
//! Binds a ZeroMQ PUB socket (default `tcp://127.0.0.1:8992`, the
//! backend's default `zeromq_url`) and publishes the locally generated
//! sample envelopes in rotation, so a running backend ingests them and
//! the frontend receives live `notification.created` WebSocket events.
//!
//! The envelopes are signed by `test-data/generate_notification_fixtures.sh`
//! and are LOCAL-ONLY (gitignored) — run that script first, and start
//! the backend with `NOTIFICATIONS_REVOCATION_CERT` pointing at
//! `test-data/revocation_cert.pem` so the signatures verify (SR-031).
//!
//! Usage:
//! ```text
//! bash test-data/generate_notification_fixtures.sh
//! NOTIFICATIONS_REVOCATION_CERT=test-data/revocation_cert.pem cargo run
//! cargo run --example revocation_publisher            # publishes every 5 s
//! PUBLISH_INTERVAL_SECS=2 cargo run --example revocation_publisher
//! ZEROMQ_BIND_URL=tcp://127.0.0.1:9100 cargo run --example revocation_publisher
//! ```
#![forbid(unsafe_code)]

use std::path::Path;
use std::time::Duration;

use zeromq::{PubSocket, Socket, SocketSend};

const DEFAULT_BIND_URL: &str = "tcp://127.0.0.1:8992";
const DEFAULT_INTERVAL_SECS: u64 = 5;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind_url = std::env::var("ZEROMQ_BIND_URL").unwrap_or_else(|_| DEFAULT_BIND_URL.into());
    let interval = Duration::from_secs(
        std::env::var("PUBLISH_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|secs| *secs > 0)
            .unwrap_or(DEFAULT_INTERVAL_SECS),
    );

    let envelopes = load_environments()?;
    println!(
        "loaded {} sample envelope(s); each event_id/agent appears once — \
         replays are deduplicated by the backend (FR-096)",
        envelopes.len()
    );

    let mut publisher = PubSocket::new();
    let bound = publisher.bind(&bind_url).await?;
    println!("PUB socket bound to {bound}");
    println!("start the backend with NOTIFICATIONS_REVOCATION_CERT=<test-data/revocation_cert.pem> and watch the bell fill up (Ctrl-C to stop)");

    // PUB/SUB slow-joiner: subscribers that connect right after the
    // bind may miss the very first message.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut counter: usize = 0;
    loop {
        let envelope = &envelopes[counter % envelopes.len()];
        publisher.send(envelope.as_str().into()).await?;
        println!(
            "[{}] published envelope {} ({} bytes)",
            counter + 1,
            counter % envelopes.len() + 1,
            envelope.len()
        );
        counter = counter.wrapping_add(1);
        tokio::time::sleep(interval).await;
    }
}

/// Read every `envelope-*.json` the fixture generator produced.
fn load_environments() -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let dir = manifest.join("test-data/notification-samples");
    let mut envelopes: Vec<String> = std::fs::read_dir(&dir)?
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            let name = path.file_name()?.to_str()?;
            (name.starts_with("envelope-") && name.ends_with(".json"))
                .then(|| std::fs::read_to_string(&path).ok())
                .flatten()
        })
        .collect();
    envelopes.sort();

    if envelopes.is_empty() {
        return Err(format!(
            "no envelopes found in {} — run \
             `bash test-data/generate_notification_fixtures.sh` first \
             (the artifacts are local-only and never committed)",
            dir.display()
        )
        .into());
    }
    Ok(envelopes)
}
