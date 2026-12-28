//! The standalone binary as a service manager runs it.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};

const PUBLIC_DID: &str = "did:web:spaces.example.com";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spacesd(settings: &[(&str, String)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_atproto-spacesd"));
    command
        .env_clear()
        .env("SPACESD_BIND", "127.0.0.1:0")
        .envs(settings.iter().map(|(name, value)| (*name, value)))
        .stderr(Stdio::piped());
    command
}

fn public_settings(dir: &std::path::Path) -> Vec<(&'static str, String)> {
    let key = |name: &str, byte: u8| {
        let path = dir.join(name);
        std::fs::write(&path, [byte; 32]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path.display().to_string()
    };
    vec![
        ("SPACESD_SERVICE_DID", PUBLIC_DID.into()),
        ("SPACESD_SIGNING_KEY_FILE", key("signing.key", 0x11)),
        ("SPACESD_KEM_KEY_FILE", key("kem.key", 0x22)),
        (
            "SPACESD_DB_PATH",
            dir.join("spaces.sqlite").display().to_string(),
        ),
    ]
}

/// Start the binary and wait for the line that names its listening address.
fn start(settings: &[(&str, String)]) -> (Process, String) {
    let mut process = Process(spacesd(settings).spawn().unwrap());
    let mut stderr = BufReader::new(process.0.stderr.take().unwrap());
    let base_url = stderr
        .by_ref()
        .lines()
        .map(|line| line.unwrap())
        .find_map(|line| {
            let url = line.split("listening on ").nth(1)?;
            Some(url.split(' ').next()?.to_string())
        })
        .expect("atproto-spacesd exited before it listened");
    // Keep the pipe open, so the service can still write its log.
    process.0.stderr = Some(stderr.into_inner());
    (process, base_url)
}

#[tokio::test]
async fn healthy_until_sigterm_and_same_did_document_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let settings = public_settings(dir.path());
    let mut documents = Vec::new();
    for _ in 0..2 {
        let (mut process, base_url) = start(&settings);
        let health = reqwest::get(format!("{base_url}/health")).await.unwrap();
        assert_eq!(health.status(), 200);
        assert_eq!(
            health.json::<serde_json::Value>().await.unwrap(),
            serde_json::json!({ "status": "ok" })
        );
        let document: serde_json::Value = reqwest::get(format!("{base_url}/.well-known/did.json"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(document["id"], PUBLIC_DID);
        documents.push(document);

        let killed = Command::new("kill")
            .args(["-TERM", &process.0.id().to_string()])
            .status()
            .unwrap();
        assert!(killed.success());
        assert!(
            process.0.wait().unwrap().success(),
            "SIGTERM must end the process cleanly"
        );
    }
    assert_eq!(documents[0], documents[1]);
}

#[test]
fn refuses_a_public_did_with_temporary_keys() {
    let output = spacesd(&[("SPACESD_SERVICE_DID", PUBLIC_DID.into())])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let message = String::from_utf8_lossy(&output.stderr);
    assert!(message.contains("SPACESD_SIGNING_KEY_FILE"), "{message}");
}

#[tokio::test]
async fn unhealthy_when_stored_data_cannot_be_read() {
    let dir = tempfile::tempdir().unwrap();
    let (_process, base_url) = start(&public_settings(dir.path()));
    rusqlite::Connection::open(dir.path().join("spaces.sqlite"))
        .unwrap()
        .execute_batch("DROP TABLE space_records")
        .unwrap();
    let health = reqwest::get(format!("{base_url}/health")).await.unwrap();
    assert_eq!(health.status(), 503);
}
