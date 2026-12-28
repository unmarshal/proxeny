use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::PermissionsExt,
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::Duration,
};

fn command(dir: &Dir, origin: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_proxeny-coordinator"));
    cmd.args([
        "serve-v2",
        "--origin",
        origin,
        "--client-origin",
        CLIENT,
        "--bind",
        "127.0.0.1:0",
        "--data-dir",
    ])
    .arg(dir.0.join("data"))
    .arg("--vkeys-dir")
    .arg(&dir.0);
    cmd
}

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        self.0.wait().unwrap();
    }
}

const GET_HEAD: &[u8] =
    b"GET /v2/checkpoint/head HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";

fn exchange(cmd: &mut Command, request: &[u8]) -> String {
    let mut server = Server(cmd.stdout(Stdio::piped()).spawn().unwrap());
    let out = server.0.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        BufReader::new(out).read_line(&mut line).unwrap();
        let _ = tx.send(line);
    });
    let line = rx
        .recv_timeout(Duration::from_secs(15))
        .expect("serve-v2 readiness deadline");
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("Coordinator ready at http://")
        .unwrap()
        .parse()
        .unwrap();
    let mut tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.write_all(request).unwrap();
    let mut response = String::new();
    tcp.read_to_string(&mut response).unwrap();
    response
}

fn live_checkpoint(cmd: &mut Command) -> Vec<u8> {
    let response = exchange(cmd, GET_HEAD);
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 "));
    let note = tlog::parse_signed_note(body).unwrap();
    let head = tlog::CheckpointBody::parse_body(&note.body).unwrap();
    assert_eq!(head.origin, "test-log");
    assert_eq!(head.tree_size, 0);
    body.as_bytes().to_vec()
}

fn files(dir: &Dir, signer: &SigningKey) -> (PathBuf, PathBuf) {
    let genesis = dir.0.join("genesis.json");
    let seed = dir.0.join("test-seed.hex");
    fs::write(&genesis, V2GenesisDoc::from(&config()).to_string()).unwrap();
    fs::write(&seed, hex::encode(signer.to_bytes())).unwrap();
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o600)).unwrap();
    for circuit in ["join_gate", "claim_gate", "ban_chunk_gate", "member_gate"] {
        fs::write(
            dir.0.join(format!("{circuit}_vkey.json")),
            VECTORS["vkeys"][circuit].to_string(),
        )
        .unwrap();
    }
    (genesis, seed)
}

#[test]
fn serve_v2_creates_then_reopens_with_local_key() {
    let dir = Dir::new();
    let (genesis, seed) = files(&dir, &key(2));
    let pin = live_checkpoint(
        command(&dir, "test-log")
            .arg("--genesis-file")
            .arg(&genesis)
            .arg("--coord-seed-file")
            .arg(&seed),
    );
    assert_eq!(
        pin,
        live_checkpoint(
            command(&dir, "test-log")
                .args([
                    "--witness-floor-size",
                    "0",
                    "--witness-floor-root",
                    &tlog::EMPTY_TREE_ROOT.to_hex()
                ])
                .args(["--deployment", "slice-test", "--coord-seed-file"])
                .arg(&seed)
        )
    );
    let conflicting = command(&dir, "test-log")
        .args(["--deployment", "slice-test", "--coord-seed-file"])
        .arg(&seed)
        .args([
            "--witness-floor-size",
            "0",
            "--witness-floor-root",
            &Sha256Digest::ZERO.to_hex(),
        ])
        .output()
        .unwrap();
    assert_eq!(conflicting.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&conflicting.stderr)
            .contains("Witness floor conflicts with local log root")
    );
    assert_eq!(
        pin,
        live_checkpoint(
            command(&dir, "test-log")
                .args(["--deployment", "slice-test", "--coord-seed-file"])
                .arg(&seed)
        )
    );
    let future = exchange(
        command(&dir, "test-log")
            .args(["--deployment", "slice-test", "--coord-seed-file"])
            .arg(&seed)
            .args([
                "--witness-floor-size",
                "1",
                "--witness-floor-root",
                &Sha256Digest::ZERO.to_hex(),
            ]),
        GET_HEAD,
    );
    assert_backup_restore_response(&future);
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o644)).unwrap();
    let loose = command(&dir, "test-log")
        .args(["--deployment", "slice-test", "--coord-seed-file"])
        .arg(&seed)
        .output()
        .unwrap();
    assert_eq!(loose.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&loose.stderr).contains("owner-only"));
    fs::set_permissions(&seed, fs::Permissions::from_mode(0o600)).unwrap();
    let dup = command(&dir, "test-log")
        .arg("--genesis-file")
        .arg(genesis)
        .arg("--coord-seed-file")
        .arg(&seed)
        .output()
        .unwrap();
    assert_eq!(dup.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&dup.stderr).contains("already initialized"));
}

#[test]
fn serve_v2_rejects_missing_or_conflicting_creation_arguments() {
    let dir = Dir::new();
    for args in [
        &[][..],
        &["--genesis-file", "genesis"],
        &[
            "--genesis-file",
            "genesis",
            "--coord-seed-hex",
            "ab",
            "--coord-seed-file",
            "seed",
        ],
        &["--deployment", "slice-test", "--coord-seed-hex", "ab"],
    ] {
        let out = command(&dir, "test-log").args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("Usage:"));
    }
}

#[test]
fn cli_imports_with_only_the_new_key_and_reopens_under_the_new_origin() {
    let dir = Dir::new();
    let (genesis, seed) = files(&dir, &key(8));
    let run = |origin| {
        let mut cmd = command(&dir, origin);
        cmd.args(["--migration-import", "--genesis-file"])
            .arg(&genesis)
            .arg("--coord-seed-file")
            .arg(&seed);
        cmd
    };
    let frozen = exchange(&mut run("test-log"), GET_HEAD);
    assert_backup_restore_response(&frozen);
    let req_val = migration_request("new-log");
    let body = req_val.to_string();
    for seed_byte in [2, 8] {
        let seed = key(seed_byte).to_bytes();
        assert!(!body.contains(&hex::encode(seed)));
        assert!(!body.contains(&tlog::encode_base64(&seed)));
    }
    let op_sig = reseed_sig(
        &config().deployment_id,
        req_val["signed_checkpoint"].as_str().unwrap(),
        8,
    );
    let unsigned_request = post_request("/v2/state-log/reseed", &body, None);
    let denied = exchange(&mut run("test-log"), unsigned_request.as_bytes());
    assert!(denied.starts_with("HTTP/1.1 403 "), "{denied}");
    let request = post_request("/v2/state-log/reseed", &body, Some(&op_sig));
    let result = exchange(&mut run("test-log"), request.as_bytes());
    assert!(result.starts_with("HTTP/1.1 200 "), "{result}");
    let result = exchange(
        command(&dir, "new-log")
            .args(["--deployment", "slice-test", "--coord-seed-file"])
            .arg(&seed),
        GET_HEAD,
    );
    let (headers, body) = result.split_once("\r\n\r\n").unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 "));
    let note = tlog::parse_signed_note(body).unwrap();
    tlog::verify_witnessed_checkpoint(&note, "new-log", &pk(8), &[], 0).unwrap();
    assert_eq!(
        tlog::CheckpointBody::parse_body(&note.body)
            .unwrap()
            .tree_size,
        1
    );
    assert_eq!(
        note.signatures[0].key_id,
        tlog::ed25519_note_key_id("new-log", *pk(8).as_bytes())
    );
}

fn post_request(path: &str, body: &str, operator_sig: Option<&str>) -> String {
    let sig_header = operator_sig
        .map(|sig| format!("X-Proxeny-Operator-Sig: {sig}\r\n"))
        .unwrap_or_default();
    format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{sig_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[test]
fn serve_v2_restore_flag_persists_a_freeze_on_an_intact_copy() {
    let dir = Dir::new();
    let (genesis, seed) = files(&dir, &key(2));
    live_checkpoint(
        command(&dir, "test-log")
            .arg("--genesis-file")
            .arg(genesis)
            .arg("--coord-seed-file")
            .arg(&seed),
    );
    let restored = Dir::new();
    let (_, seed) = files(&restored, &key(2));
    let data = restored.0.join("data");
    fs::create_dir(&data).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();
    let backup = data.join("slice-test.db");
    Connection::open(dir.0.join("data/slice-test.db"))
        .unwrap()
        .execute("VACUUM INTO ?", [backup.to_str().unwrap()])
        .unwrap();
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o600)).unwrap();
    let g = config();
    let r = AuthorityGovRecord {
        expected_auth_seq: AuthSeq::new(0),
        nonce: [1; 16],
        payload: AuthorityGovPayload::SetPolicy(g.policy),
    };
    let body =
        json!({"record":r,"authorization":["quorum",authority::quorum(&g.deployment_id,&r)]});
    let append = post_request("/v2/governance", &body.to_string(), None);
    for (args, request) in [
        (vec!["--restored-from-backup"], append.as_bytes()),
        (vec![], GET_HEAD),
    ] {
        let mut cmd = command(&restored, "test-log");
        cmd.args(["--deployment", "slice-test", "--coord-seed-file"])
            .arg(&seed)
            .args(args);
        let response = exchange(&mut cmd, request);
        assert_backup_restore_response(&response);
    }
}

fn assert_backup_restore_response(response: &str) {
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    let status = headers
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse::<StatusCode>()
        .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::from_str::<Value>(body).unwrap(),
        json!({"error":"backup_restore"})
    );
}
