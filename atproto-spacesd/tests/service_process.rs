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

#[test]
fn preflight_revisions_cli_reports_legacy_and_exhausted_without_rewriting() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("spaces.sqlite");

    // Bootstrap schema via SpacesdState, then populate synthetic legacy & exhausted revisions.
    {
        let _state = atproto_spacesd::SpacesdState::new(
            "did:web:127.0.0.1%3A4100",
            atproto_spacesd::SpacesdDb::File(db_path.clone()),
        )
        .unwrap();
    }
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let state_blob = vec![0u8; 2048];
        let commit_blob = vec![0u8; 32];
        let clean_space =
            "at:space/did:plc:clean00000000000000000000/blue.catbird.partridge.mailbox/main";
        let legacy_space =
            "at:space/did:plc:legacy0000000000000000000/blue.catbird.partridge.conversation/c1";
        let exhausted_space =
            "at:space/did:plc:exhaust000000000000000000/blue.catbird.partridge.conversation/c2";

        conn.execute(
            "INSERT INTO space_writers (space_uri, writer_did, latest_rev, lthash_state, commitment)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                clean_space,
                "did:plc:clean00000000000000000000",
                "3l2aaaaaaaaa2",
                &state_blob,
                &commit_blob,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_writers (space_uri, writer_did, latest_rev, lthash_state, commitment)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                legacy_space,
                "did:plc:legacy0000000000000000000",
                "c222222222222",
                &state_blob,
                &commit_blob,
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_writers (space_uri, writer_did, latest_rev, lthash_state, commitment)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                exhausted_space,
                "did:plc:exhaust000000000000000000",
                "bzzzzzzzzzzzz",
                &state_blob,
                &commit_blob,
            ],
        )
        .unwrap();

        conn.execute(
            "INSERT INTO space_inventory_state (space_uri, latest_rev, writer_count, lthash_state, commitment)
             VALUES (?1, ?2, 1, ?3, ?4)",
            rusqlite::params![clean_space, "3l2aaaaaaaaa2", &state_blob, &commit_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_inventory_state (space_uri, latest_rev, writer_count, lthash_state, commitment)
             VALUES (?1, ?2, 1, ?3, ?4)",
            rusqlite::params![legacy_space, "c222222222222", &state_blob, &commit_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO space_inventory_state (space_uri, latest_rev, writer_count, lthash_state, commitment)
             VALUES (?1, ?2, 1, ?3, ?4)",
            rusqlite::params![exhausted_space, "bzzzzzzzzzzzz", &state_blob, &commit_blob],
        )
        .unwrap();
        conn.pragma_update(None, "journal_mode", "DELETE").unwrap();
    }

    let bytes_before = std::fs::read(&db_path).unwrap();
    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o444)).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_atproto-spacesd"))
        .env_clear()
        .args(["preflight-revisions", db_path.to_str().unwrap()])
        .output()
        .unwrap();

    std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let bytes_after = std::fs::read(&db_path).unwrap();
    assert_eq!(
        bytes_before, bytes_after,
        "preflight must never modify the database file"
    );

    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit code 2 when stop condition triggers, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: atproto_spacesd::db::RevisionPreflightReport =
        serde_json::from_slice(&output.stdout).expect("valid JSON preflight report");
    assert!(!report.safe_to_rollout);
    assert_eq!(report.space_writers.total_rows, 3);
    assert_eq!(report.space_writers.canonical_ok_count, 1);
    assert_eq!(report.space_writers.legacy_c_to_j_count, 1);
    assert_eq!(report.space_writers.exhausted_count, 1);
    assert_eq!(report.space_writers.affected_count, 2);
    assert_eq!(report.space_inventory_state.total_rows, 3);
    assert_eq!(report.space_inventory_state.canonical_ok_count, 1);
    assert_eq!(report.space_inventory_state.legacy_c_to_j_count, 1);
    assert_eq!(report.space_inventory_state.exhausted_count, 1);
    assert_eq!(report.space_inventory_state.affected_count, 2);
    assert!(String::from_utf8_lossy(&output.stderr).contains("preflight stop condition triggered"));
}

#[test]
fn preflight_revisions_cli_passes_on_clean_db_and_fails_on_missing_file() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("clean.sqlite");
    {
        let _state = atproto_spacesd::SpacesdState::new(
            "did:web:127.0.0.1%3A4100",
            atproto_spacesd::SpacesdDb::File(db_path.clone()),
        )
        .unwrap();
    }

    let output = Command::new(env!("CARGO_BIN_EXE_atproto-spacesd"))
        .env_clear()
        .env("SPACESD_DB_PATH", db_path.to_str().unwrap())
        .arg("preflight-revisions")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "clean DB must exit 0, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: atproto_spacesd::db::RevisionPreflightReport =
        serde_json::from_slice(&output.stdout).expect("valid JSON preflight report");
    assert!(report.safe_to_rollout);
    assert_eq!(report.space_writers.affected_count, 0);
    assert_eq!(report.space_inventory_state.affected_count, 0);

    // Missing file must fail with exit code 1 and must not create the file.
    let missing_path = dir.path().join("does-not-exist.sqlite");
    let missing = Command::new(env!("CARGO_BIN_EXE_atproto-spacesd"))
        .env_clear()
        .args(["preflight-revisions", missing_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(1));
    assert!(!missing_path.exists());
}
