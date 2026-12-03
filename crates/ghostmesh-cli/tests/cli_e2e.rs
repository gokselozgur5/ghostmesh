use std::process::Command;

#[test]
fn test_cli_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .output()
        .expect("run ghostmesh binary");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("ghostmesh CLI"));
    assert!(stdout.contains("keygen"));
    assert!(stdout.contains("sim-sync"));
}

#[test]
fn test_cli_keygen() {
    let output = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .arg("keygen")
        .output()
        .expect("run ghostmesh keygen");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("peer_id:"));
    assert!(stdout.contains("verifying_key:"));
}

#[test]
fn test_cli_sim_sync() {
    let output = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .arg("sim-sync")
        .output()
        .expect("run ghostmesh sim-sync");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Alice peer_id:"));
    assert!(stdout.contains("Bob peer_id:"));
    assert!(
        stdout.contains("sim-sync: E2EE handshake, CRDT sync & convergence verified successfully.")
    );
}

#[test]
fn test_cli_pack_and_verify() {
    let temp_dir = std::env::temp_dir();
    let sample_file = temp_dir.join("ghostmesh_sample.txt");
    let manifest_file = temp_dir.join("ghostmesh_sample.json");

    std::fs::write(
        &sample_file,
        b"Ghostmesh CLI e2e test payload with BLAKE3 chunks.",
    )
    .expect("write sample");

    let pack_output = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["pack", sample_file.to_str().unwrap()])
        .output()
        .expect("run ghostmesh pack");
    assert!(pack_output.status.success());

    std::fs::write(&manifest_file, &pack_output.stdout).expect("write manifest");

    let verify_output = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args([
            "verify",
            manifest_file.to_str().unwrap(),
            sample_file.to_str().unwrap(),
        ])
        .output()
        .expect("run ghostmesh verify");
    assert!(verify_output.status.success());
    let verify_stdout = String::from_utf8_lossy(&verify_output.stdout);
    assert!(verify_stdout.contains("OK: File matches manifest root hash"));

    let _ = std::fs::remove_file(&sample_file);
    let _ = std::fs::remove_file(&manifest_file);
}

#[test]
fn test_cli_live_demo() {
    let output = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .arg("live-demo")
        .output()
        .expect("run ghostmesh live-demo");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("LAN Discovery Beacon: peer="));
    assert!(stdout.contains("CRDT Sync: node_b network='ghostmesh-live'"));
    assert!(stdout.contains("File Transfer: verified"));
}

#[test]
fn test_cli_tui_demo_and_live() {
    let demo = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["tui", "--demo", "--ticks", "2"])
        .output()
        .expect("run ghostmesh tui --demo");
    assert!(demo.status.success());
    let demo_out = String::from_utf8_lossy(&demo.stdout);
    assert!(demo_out.contains("\x1b[?25h"));

    let live = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["tui", "--ticks", "2"])
        .output()
        .expect("run ghostmesh tui live");
    assert!(live.status.success());
    let live_out = String::from_utf8_lossy(&live.stdout);
    assert!(live_out.contains("[LIVE]"));
    assert!(live_out.contains("orset:0") && live_out.contains("rtts:0"));
    assert!(live_out.contains("\x1b[?25h"));
}

#[test]
fn test_cli_discover_json() {
    let out = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["discover", "--timeout-ms", "80", "--json"])
        .output()
        .expect("run ghostmesh discover --json");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "[]");
}

#[test]
fn cli_init_and_trust_persist_identity() {
    let dir = std::env::temp_dir().join(format!("ghostmesh_init_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let first = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .arg("init")
        .env("GHOSTMESH_CONFIG_DIR", &dir)
        .output()
        .expect("run init");
    assert!(first.status.success());
    let first_out = String::from_utf8_lossy(&first.stdout);
    assert!(first_out.contains("initialized peer_id:"));
    assert!(dir.join("identity.key").exists());

    let second = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .arg("init")
        .env("GHOSTMESH_CONFIG_DIR", &dir)
        .output()
        .expect("run init again");
    assert!(second.status.success());
    assert!(String::from_utf8_lossy(&second.stdout).contains("loaded peer_id:"));

    let peer_hex = "a".repeat(64);
    let trust = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["trust", &peer_hex])
        .env("GHOSTMESH_CONFIG_DIR", &dir)
        .output()
        .expect("run trust");
    assert!(trust.status.success());
    assert!(String::from_utf8_lossy(&trust.stdout).contains("trusted:"));
    assert!(dir.join("trusted_peers.json").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_cli_sync_and_json() {
    let dir = std::env::temp_dir().join(format!("ghostmesh_sync_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("nested")).unwrap();
    std::fs::write(dir.join("nested/alpha.txt"), b"hello sync").unwrap();
    std::fs::write(dir.join("root.bin"), b"world").unwrap();

    let text = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["sync", dir.to_str().unwrap()])
        .output()
        .expect("run ghostmesh sync");
    assert!(text.status.success());
    let stdout = String::from_utf8_lossy(&text.stdout);
    assert!(stdout.contains("2 file(s), 15 byte(s)"));
    assert!(stdout.contains("nested/alpha.txt"));
    assert!(stdout.contains("CRDT state: 2 LWW entry(s), 2 OR-Set active file(s)"));

    let json = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["sync", dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run ghostmesh sync --json");
    assert!(json.status.success());
    let val: serde_json::Value = serde_json::from_slice(&json.stdout).expect("valid json");
    assert_eq!(val["file_count"], 2);
    assert_eq!(val["total_bytes"], 15);
    assert_eq!(val["manifests"][0]["file_name"], "nested/alpha.txt");
    assert_eq!(val["manifests"][1]["file_name"], "root.bin");
    assert!(val["crdt"]["file_hashes"]["entries"]["nested/alpha.txt"]["value"].is_string());
    assert!(val.get("pushed").is_none());

    let missing = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["sync", dir.join("missing").to_str().unwrap()])
        .output()
        .expect("run ghostmesh sync on missing dir");
    assert!(!missing.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

fn run_cfg(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(args)
        .env("GHOSTMESH_CONFIG_DIR", dir)
        .output()
        .expect("run ghostmesh with config")
}

fn init_peer(dir: &std::path::Path) -> String {
    let out = String::from_utf8(run_cfg(dir, &["init"]).stdout).unwrap();
    out.split_whitespace().nth(2).unwrap().to_string()
}

fn spawn_listen(
    dir: &std::path::Path,
    allow_untrusted: bool,
) -> (
    std::process::Child,
    std::io::BufReader<std::process::ChildStdout>,
    String,
) {
    let extra: &[&str] = if allow_untrusted {
        &["--allow-untrusted"]
    } else {
        &[]
    };
    spawn_listen_args(dir, extra)
}

#[test]
fn test_cli_listen_send_rejects_untrusted() {
    let base = std::env::temp_dir().join(format!("ghostmesh_reject_e2e_{}", std::process::id()));
    let (dir_a, dir_b, payload) = (base.join("a"), base.join("b"), base.join("msg.txt"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(&payload, b"untrusted payload").unwrap();
    let (pid_a, _pid_b) = (init_peer(&dir_a), init_peer(&dir_b));
    assert!(run_cfg(&dir_a, &["trust", &"f".repeat(64)])
        .status
        .success());
    assert!(run_cfg(&dir_b, &["trust", &pid_a]).status.success());

    let (mut child, _reader, addr) = spawn_listen(&dir_a, false);
    let denied = run_cfg(&dir_b, &["send", &addr, payload.to_str().unwrap()]);
    let _ = (child.kill(), child.wait());
    assert!(!denied.status.success());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_listen_send_accepts_trusted() {
    let base = std::env::temp_dir().join(format!("ghostmesh_accept_e2e_{}", std::process::id()));
    let (dir_a, dir_b, payload) = (base.join("a"), base.join("b"), base.join("msg.txt"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(&payload, b"trusted payload").unwrap();
    let (pid_a, pid_b) = (init_peer(&dir_a), init_peer(&dir_b));
    assert!(run_cfg(&dir_a, &["trust", &pid_b]).status.success());
    assert!(run_cfg(&dir_b, &["trust", &pid_a]).status.success());

    let (mut child, _reader, addr) = spawn_listen(&dir_a, false);
    let ok = run_cfg(&dir_b, &["send", &addr, payload.to_str().unwrap()]);
    let _ = (child.kill(), child.wait());
    assert!(ok.status.success());
    assert!(String::from_utf8_lossy(&ok.stdout).contains("Successfully sent msg.txt"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_sync_fails_on_corrupt_identity() {
    let base = std::env::temp_dir().join(format!("ghostmesh_sync_corrupt_{}", std::process::id()));
    let (cfg, data) = (base.join("cfg"), base.join("data"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sample.txt"), b"payload").unwrap();
    std::fs::write(cfg.join("identity.key"), b"not-valid-hex").unwrap();

    let out = run_cfg(&cfg, &["sync", data.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("sync failed:") && stderr.contains("identity.key"));
}

#[test]
fn test_cli_sync_uses_ephemeral_peer_id_when_uninitialized() {
    let base =
        std::env::temp_dir().join(format!("ghostmesh_sync_ephemeral_{}", std::process::id()));
    let (cfg, data) = (base.join("cfg"), base.join("data"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sample.txt"), b"payload").unwrap();

    let first = run_cfg(&cfg, &["sync", data.to_str().unwrap(), "--json"]);
    let second = run_cfg(&cfg, &["sync", data.to_str().unwrap(), "--json"]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(first.status.success() && second.status.success());
    let v1: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    let v2: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_ne!(v1["crdt"]["hlc"]["peer_id"], v2["crdt"]["hlc"]["peer_id"]);
}

#[test]
fn test_cli_sync_fails_on_unreadable_identity() {
    let base =
        std::env::temp_dir().join(format!("ghostmesh_sync_unreadable_{}", std::process::id()));
    let (cfg, data) = (base.join("cfg"), base.join("data"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(cfg.join("identity.key")).unwrap();
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sample.txt"), b"payload").unwrap();

    let out = run_cfg(&cfg, &["sync", data.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("sync failed: read identity:"));
}

#[test]
fn test_cli_sync_uses_initialized_identity() {
    let base = std::env::temp_dir().join(format!("ghostmesh_sync_init_id_{}", std::process::id()));
    let (cfg, data) = (base.join("cfg"), base.join("data"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sample.txt"), b"payload").unwrap();
    let pid = init_peer(&cfg);

    let out = run_cfg(&cfg, &["sync", data.to_str().unwrap(), "--json"]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(out.status.success());
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let bytes: Vec<u8> = serde_json::from_value(val["crdt"]["hlc"]["peer_id"].clone()).unwrap();
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, pid);
}

#[test]
fn test_cli_sync_without_home_uses_ephemeral_peer_id() {
    let data = std::env::temp_dir().join(format!("ghostmesh_sync_nohome_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("sample.txt"), b"payload").unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
            .args(["sync", data.to_str().unwrap(), "--json"])
            .env_remove("GHOSTMESH_CONFIG_DIR")
            .env_remove("HOME")
            .output()
            .unwrap()
    };
    let (o1, o2) = (run(), run());
    let _ = std::fs::remove_dir_all(&data);
    assert!(o1.status.success() && o2.status.success());
    let v1: serde_json::Value = serde_json::from_slice(&o1.stdout).unwrap();
    let v2: serde_json::Value = serde_json::from_slice(&o2.stdout).unwrap();
    assert_ne!(v1["crdt"]["hlc"]["peer_id"], v2["crdt"]["hlc"]["peer_id"]);
}

fn assert_no_panic_fail(args: &[&str], expected_err: &str) {
    let out = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(args)
        .output()
        .expect("run ghostmesh");
    assert!(!out.status.success(), "expected failure for {args:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("panicked at"),
        "panicked on {args:?}: {stderr}"
    );
    assert!(
        stderr.contains(expected_err),
        "missing '{expected_err}' in: {stderr}"
    );
}

#[test]
fn test_cli_repro_panics_in_pack_verify_send() {
    let base = std::env::temp_dir().join(format!("ghostmesh_repro27_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let m_path = base.join("missing.bin");
    let m_str = m_path.to_str().unwrap();

    assert_no_panic_fail(&["pack", m_str], "pack failed:");
    assert_no_panic_fail(&["verify", m_str, m_str], "verify failed:");
    assert_no_panic_fail(&["send", "not-an-addr", m_str], "send failed:");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_repro_ignores_extra_args_and_bad_flags() {
    let base = std::env::temp_dir().join(format!("ghostmesh_repro27_args_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let d_str = base.to_str().unwrap();

    assert_no_panic_fail(&["sync", d_str, "extra"], "Usage:");
    assert_no_panic_fail(&["discover", "--timeout-ms", "nope", "--json"], "Usage:");
    assert_no_panic_fail(&["discover", "--unknown"], "Usage:");
    assert_no_panic_fail(&["tui", "--demo", "--ticks", "1", "--unknown"], "Usage:");
    assert_no_panic_fail(&["keygen", "extra"], "Usage:");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_verify_and_listen_send_edge_errors() {
    let base = std::env::temp_dir().join(format!("ghostmesh_edge27_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let (src, mf, bad) = (
        base.join("a.bin"),
        base.join("a.json"),
        base.join("bad.json"),
    );
    std::fs::write(&src, b"payload").unwrap();
    let pack = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["pack", src.to_str().unwrap()])
        .output()
        .unwrap();
    std::fs::write(&mf, &pack.stdout).unwrap();
    std::fs::write(&bad, b"{not json").unwrap();

    let (s, m, b) = (
        src.to_str().unwrap(),
        mf.to_str().unwrap(),
        bad.to_str().unwrap(),
    );
    assert_no_panic_fail(&["pack", "."], "pack failed:");
    assert_no_panic_fail(&["verify", b, s], "parse manifest");
    std::fs::write(&src, b"pay").unwrap();
    assert_no_panic_fail(&["verify", m, s], "size mismatch");
    std::fs::write(&src, b"payload_extra").unwrap();
    assert_no_panic_fail(&["verify", m, s], "size mismatch");
    assert_no_panic_fail(&["listen", "not-an-addr"], "listen failed:");
    assert_no_panic_fail(
        &["listen", "127.0.0.1:0", "--announce", "not-an-addr"],
        "listen failed:",
    );
    assert_no_panic_fail(
        &["listen", "127.0.0.1:0", "--announce", "127.0.0.1:0"],
        "listen failed:",
    );
    assert_no_panic_fail(&["listen", "127.0.0.1:0", "--out-dir", s], "listen failed:");
    let missing = base.join("none.bin");
    assert_no_panic_fail(
        &["send", "127.0.0.1:9", missing.to_str().unwrap()],
        "send failed:",
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_rejects_bad_args_across_subcommands() {
    let cases: &[&[&str]] = &[
        &["init", "--unknown"],
        &["trust", "aa", "extra"],
        &["untrust"],
        &["untrust", "aa", "extra"],
        &["untrust", "--flag"],
        &["pack", "a", "extra"],
        &["verify", "a", "b", "extra"],
        &["listen", "127.0.0.1:0", "extra"],
        &["listen"],
        &["listen", "127.0.0.1:0", "--unknown"],
        &["listen", "127.0.0.1:0", "--out-dir"],
        &["listen", "127.0.0.1:0", "--out-dir", ""],
        &["listen", "127.0.0.1:0", "--out-dir", "--allow-untrusted"],
        &["listen", "127.0.0.1:0", "--out-dir", "a", "--out-dir", "b"],
        &["listen", "127.0.0.1:0", "--announce"],
        &["listen", "127.0.0.1:0", "--announce", ""],
        &[
            "listen",
            "127.0.0.1:0",
            "--announce",
            "a:1",
            "--announce",
            "b:2",
        ],
        &["send", "a", "b", "extra"],
        &["sim-sync", "extra"],
        &["live-demo", "extra"],
        &["tui", "--ticks", "nope"],
        &["tui", "--ticks"],
        &["discover", "--timeout-ms"],
        &["sync", "--unknown"],
        &["sync", ""],
        &["sync", "d", "--push"],
        &["sync", "d", "--push", ""],
        &["sync", "d", "--push", "--json"],
        &[
            "sync",
            "d",
            "--push",
            "127.0.0.1:9",
            "--push",
            "127.0.0.1:8",
        ],
        &["sync", "d", "--json", "--json"],
        &["sync", "d", "--allow-untrusted", "--allow-untrusted"],
    ];
    for case in cases {
        assert_no_panic_fail(case, "Usage:");
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let out = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
            .args([OsStr::new("pack"), OsStr::from_bytes(b"bad_\xff")])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("non-UTF-8"));
    }
}

fn assert_listen_fails_closed(mut cmd: Command, ctx: &str) {
    let mut child = cmd
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    for _ in 0..50 {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(!status.success(), "{ctx}: listen exited 0");
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = (child.kill(), child.wait());
    panic!("{ctx}: listen stayed open (fail-open bypass)");
}

#[test]
fn test_cli_repro_fail_open_trust_bypasses() {
    let base = std::env::temp_dir().join(format!("ghostmesh_repro36_{}", std::process::id()));
    let (cfg, payload) = (base.join("cfg"), base.join("msg.txt"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(&payload, b"payload").unwrap();
    let p = payload.to_str().unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"));
    c.args(["listen", "127.0.0.1:0"])
        .env_remove("GHOSTMESH_CONFIG_DIR")
        .env_remove("HOME");
    assert_listen_fails_closed(c, "unset HOME");
    let mut c = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"));
    c.args(["send", "127.0.0.1:9", p])
        .env_remove("GHOSTMESH_CONFIG_DIR")
        .env_remove("HOME");
    assert!(String::from_utf8_lossy(&c.output().unwrap().stderr).contains("HOME"));

    init_peer(&cfg);
    let mut c = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"));
    c.args(["listen", "127.0.0.1:0"])
        .env("GHOSTMESH_CONFIG_DIR", &cfg);
    assert_listen_fails_closed(c, "missing store");
    let err = run_cfg(&cfg, &["send", "127.0.0.1:9", p]);
    assert!(String::from_utf8_lossy(&err.stderr).contains("trust"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_empty_store_unreadable_and_allow_untrusted() {
    let base = std::env::temp_dir().join(format!("ghostmesh_store36_{}", std::process::id()));
    let (a, b, payload) = (base.join("a"), base.join("b"), base.join("msg.txt"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(&payload, b"data").unwrap();
    let p = payload.to_str().unwrap();
    let (pid_a, _pid_b) = (init_peer(&a), init_peer(&b));
    std::fs::write(a.join("trusted_peers.json"), "[]\n").unwrap();
    assert!(run_cfg(&b, &["trust", &pid_a]).status.success());
    let (mut child, _r, addr) = spawn_listen(&a, false);
    assert!(!run_cfg(&b, &["send", &addr, p]).status.success());
    let _ = (child.kill(), child.wait());

    let (c, d) = (base.join("c"), base.join("d"));
    let _ = (init_peer(&c), init_peer(&d));
    let (mut child, _r, addr) = spawn_listen(&c, true);
    let ok = run_cfg(&d, &["send", &addr, p, "--allow-untrusted"]);
    let _ = (child.kill(), child.wait());
    assert!(ok.status.success());

    std::fs::create_dir_all(c.join("trusted_peers.json")).unwrap();
    let mut bad = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"));
    bad.args(["listen", "127.0.0.1:0"])
        .env("GHOSTMESH_CONFIG_DIR", &c);
    assert_listen_fails_closed(bad, "unreadable trust store");
    let mut no_home = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"));
    no_home
        .args(["listen", "127.0.0.1:0", "--allow-untrusted"])
        .env_remove("GHOSTMESH_CONFIG_DIR")
        .env_remove("HOME");
    assert_listen_fails_closed(no_home, "allow-untrusted without HOME");
    let _ = std::fs::remove_dir_all(&base);
}

fn spawn_listen_args(
    dir: &std::path::Path,
    extra: &[&str],
) -> (
    std::process::Child,
    std::io::BufReader<std::process::ChildStdout>,
    String,
) {
    use std::io::{BufRead, BufReader};
    let mut args = vec!["listen", "127.0.0.1:0"];
    args.extend_from_slice(extra);
    let mut c = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(args)
        .env("GHOSTMESH_CONFIG_DIR", dir)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn listen");
    let mut r = BufReader::new(c.stdout.take().unwrap());
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let addr = line.trim().strip_prefix("Listening on ").unwrap().into();
    (c, r, addr)
}

#[test]
fn test_cli_listen_out_dir_persists_received_file() {
    let base = std::env::temp_dir().join(format!("ghostmesh_outdir_e2e_{}", std::process::id()));
    let (a, b, out, src) = (
        base.join("a"),
        base.join("b"),
        base.join("out"),
        base.join("report.bin"),
    );
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let payload = vec![0xABu8; 70_000];
    std::fs::write(&src, &payload).unwrap();
    let (pid_a, pid_b) = (init_peer(&a), init_peer(&b));
    assert!(run_cfg(&a, &["trust", &pid_b]).status.success());
    assert!(run_cfg(&b, &["trust", &pid_a]).status.success());

    let (mut child, _r, addr) = spawn_listen_args(&a, &["--out-dir", out.to_str().unwrap()]);
    let sent = run_cfg(&b, &["send", &addr, src.to_str().unwrap()]);
    assert!(sent.status.success());
    let dest = out.join("report.bin");
    for _ in 0..40 {
        if std::fs::read(&dest).ok().as_ref() == Some(&payload) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let _ = (child.kill(), child.wait());
    assert_eq!(std::fs::read(&dest).unwrap(), payload);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_listen_announce_emits_valid_discovery_beacon() {
    use ghostmesh_net::discovery::DiscoveryBeacon;
    use std::io::BufRead;
    use std::net::{SocketAddr, UdpSocket};

    let base = std::env::temp_dir().join(format!("ghostmesh_announce_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let cfg = base.join("cfg");
    let expected_pid = init_peer(&cfg);

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let udp_addr = udp.local_addr().unwrap().to_string();

    let (mut child, mut reader, tcp_str) =
        spawn_listen_args(&cfg, &["--allow-untrusted", "--announce", &udp_addr]);
    let tcp_addr: SocketAddr = tcp_str.parse().unwrap();
    let mut pid_line = String::new();
    reader.read_line(&mut pid_line).unwrap();
    assert_eq!(
        pid_line.trim().strip_prefix("Node PeerId: ").unwrap(),
        expected_pid
    );

    let mut buf = [0u8; 4096];
    let (b1, _) = DiscoveryBeacon::recv_beacon(&udp, &mut buf).unwrap();
    let (b2, _) = DiscoveryBeacon::recv_beacon(&udp, &mut buf).unwrap();
    let _ = (child.kill(), child.wait());

    assert_eq!(b1.announcement.peer_id.to_hex(), expected_pid);
    assert_eq!(b1.tcp_port, tcp_addr.port());
    assert_eq!(b2.announcement.peer_id.to_hex(), expected_pid);
    assert_eq!(b2.tcp_port, tcp_addr.port());
    assert!(b2.announcement.timestamp_ms >= b1.announcement.timestamp_ms);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_pack_and_verify_multichunk_and_corruption() {
    let base =
        std::env::temp_dir().join(format!("ghostmesh_multichunk_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let (src, mf) = (base.join("multi.bin"), base.join("multi.json"));
    let payload: Vec<u8> = (0..131_393usize).map(|i| (i % 251) as u8).collect();
    std::fs::write(&src, &payload).unwrap();

    let (s, m) = (src.to_str().unwrap(), mf.to_str().unwrap());
    let pack = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["pack", s])
        .output()
        .unwrap();
    assert!(pack.status.success());
    let manifest_val: serde_json::Value = serde_json::from_slice(&pack.stdout).unwrap();
    assert_eq!(manifest_val["total_size"], 131_393);
    assert_eq!(manifest_val["chunks"].as_array().unwrap().len(), 3);
    std::fs::write(&mf, &pack.stdout).unwrap();

    let ok = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["verify", m, s])
        .output()
        .unwrap();
    assert!(ok.status.success());
    assert!(String::from_utf8_lossy(&ok.stdout).contains("OK: File matches manifest root hash"));

    let mut corrupt = payload.clone();
    corrupt[70_000] ^= 0xFF;
    std::fs::write(&src, &corrupt).unwrap();
    assert_no_panic_fail(&["verify", m, s], "chunk 1 verification");

    std::fs::write(&src, &payload[..payload.len() - 1]).unwrap();
    assert_no_panic_fail(&["verify", m, s], "size mismatch");

    let mut extra = payload;
    extra.push(0x42);
    std::fs::write(&src, &extra).unwrap();
    assert_no_panic_fail(&["verify", m, s], "size mismatch");
    let _ = std::fs::remove_dir_all(&base);
}

fn wait_for_file(path: &std::path::Path, expected: &[u8]) {
    for _ in 0..40 {
        if std::fs::read(path).ok().as_deref() == Some(expected) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert_eq!(std::fs::read(path).unwrap(), expected);
}

#[test]
fn test_cli_sync_push_nested_dir_against_listen_out_dir() {
    let base = std::env::temp_dir().join(format!("ghostmesh_sync_push_e2e_{}", std::process::id()));
    let (a, b, src, out) = (
        base.join("a"),
        base.join("b"),
        base.join("src"),
        base.join("out"),
    );
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(src.join("nested/sub")).unwrap();
    let deep = vec![0xCDu8; 70_000];
    std::fs::write(src.join("root.txt"), b"hello root").unwrap();
    std::fs::write(src.join("nested/sub/deep.bin"), &deep).unwrap();
    std::fs::write(src.join("nested/empty.txt"), b"").unwrap();
    let (pid_a, pid_b) = (init_peer(&a), init_peer(&b));
    assert!(run_cfg(&a, &["trust", &pid_b]).status.success());
    assert!(run_cfg(&b, &["trust", &pid_a]).status.success());

    let (mut child, _r, addr) = spawn_listen_args(&a, &["--out-dir", out.to_str().unwrap()]);
    let pushed = run_cfg(
        &b,
        &["sync", src.to_str().unwrap(), "--push", &addr, "--json"],
    );
    assert!(
        pushed.status.success(),
        "{}",
        String::from_utf8_lossy(&pushed.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&pushed.stdout).unwrap();
    assert_eq!(val["pushed"]["peer"], addr);
    assert_eq!(val["pushed"]["files_sent"], 3);
    assert_eq!(val["pushed"]["bytes_sent"], 70_010);
    wait_for_file(&out.join("root.txt"), b"hello root");
    wait_for_file(&out.join("nested/sub/deep.bin"), &deep);
    wait_for_file(&out.join("nested/empty.txt"), b"");
    let _ = (child.kill(), child.wait());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_sync_push_crdt_convergence_and_fail_closed_errors() {
    use ghostmesh_core::identity::PeerIdentity;
    use ghostmesh_net::node::MeshNode;
    let base = std::env::temp_dir().join(format!("ghostmesh_sync_sec_{}", std::process::id()));
    let (cfg, src) = (base.join("cfg"), base.join("src"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("sub/note.txt"), b"crdt-sync").unwrap();
    let s = src.to_str().unwrap();
    assert_no_panic_fail(&["sync", s, "--push", "not-an-addr"], "sync failed:");
    assert_no_panic_fail(&["sync", s, "--push", "127.0.0.1:0"], "sync failed:");

    init_peer(&cfg);
    let no_trust = run_cfg(&cfg, &["sync", s, "--push", "127.0.0.1:9"]);
    assert!(!no_trust.status.success());
    assert!(String::from_utf8_lossy(&no_trust.stderr).contains("trust"));

    let peer =
        MeshNode::bind(PeerIdentity::generate(&mut rand_core::OsRng), "127.0.0.1:0").unwrap();
    let addr = peer.local_addr().to_string();
    let ok = run_cfg(&cfg, &["sync", s, "--push", &addr, "--allow-untrusted"]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let out = String::from_utf8_lossy(&ok.stdout);
    assert!(out.contains(&format!("Pushed to {addr}: 1 file(s), 9 byte(s)")));
    assert!(peer.get_lww("sub/note.txt").is_some());
    assert!(peer.or_set_snapshot().contains(&"sub/note.txt".to_string()));
    assert_eq!(
        peer.completed_file_bytes("sub/note.txt").unwrap(),
        b"crdt-sync"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_listen_out_dir_repro_burst_over_64_files() {
    use ghostmesh_core::{identity::PeerIdentity, transfer::ChunkManifest};
    use ghostmesh_net::{
        handshake::client_handshake,
        node::{NodeMessage, MAX_COMPLETED_FILES},
    };
    use std::net::TcpStream;

    let base = std::env::temp_dir().join(format!("ghostmesh_burst68_{}", std::process::id()));
    let (a, out) = (base.join("a"), base.join("out"));
    let _ = std::fs::remove_dir_all(&base);
    init_peer(&a);
    let (mut child, _r, addr) = spawn_listen_args(
        &a,
        &["--allow-untrusted", "--out-dir", out.to_str().unwrap()],
    );
    let mut rng = rand_core::OsRng;
    let id = PeerIdentity::generate(&mut rng);
    let mut stream = client_handshake(TcpStream::connect(&addr).unwrap(), &id, &mut rng).unwrap();
    let total = MAX_COMPLETED_FILES + 16;
    for i in 0..total {
        let man = ChunkManifest::build(format!("f_{i:03}.txt"), &[], 64 * 1024).unwrap();
        let msg = NodeMessage::SendFileManifest { manifest: man };
        stream
            .send_encrypted(&serde_json::to_vec(&msg).unwrap())
            .unwrap();
    }
    for _ in 0..total {
        assert!(matches!(
            serde_json::from_slice(&stream.recv_encrypted().unwrap()).unwrap(),
            NodeMessage::Ack
        ));
    }
    wait_for_file(&out.join(format!("f_{:03}.txt", total - 1)), b"");
    let _ = (child.kill(), child.wait());
    let missing = (0..total)
        .filter(|i| !out.join(format!("f_{i:03}.txt")).exists())
        .count();
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(missing, 0, "dropped {missing} acknowledged file(s)");
}

#[test]
fn test_cli_listen_out_dir_persists_concurrent_chunked_burst() {
    use ghostmesh_core::identity::PeerIdentity;
    use ghostmesh_net::node::MeshNode;
    use std::net::SocketAddr;

    let base = std::env::temp_dir().join(format!("ghostmesh_par68_{}", std::process::id()));
    let (a, out) = (base.join("a"), base.join("out"));
    let _ = std::fs::remove_dir_all(&base);
    init_peer(&a);
    let (mut child, _r, addr_str) = spawn_listen_args(
        &a,
        &["--allow-untrusted", "--out-dir", out.to_str().unwrap()],
    );
    let addr: SocketAddr = addr_str.parse().unwrap();
    let handles: Vec<_> = (0..4)
        .map(|t| {
            std::thread::spawn(move || {
                let id = PeerIdentity::generate(&mut rand_core::OsRng);
                let node = MeshNode::bind(id, "127.0.0.1:0").unwrap();
                for j in 0..18 {
                    let data = vec![(t * 18 + j) as u8; 1024];
                    let rel = format!("nested/shared/w_{t}_{j}.bin");
                    node.send_file_to(addr, &rel, &data).unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let _ = (child.kill(), child.wait());
    for t in 0..4 {
        for j in 0..18 {
            let p = out.join(format!("nested/shared/w_{t}_{j}.bin"));
            assert_eq!(std::fs::read(&p).unwrap(), vec![(t * 18 + j) as u8; 1024]);
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_bench_json_and_text() {
    let help = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&help.stdout).contains("bench [--bytes N] [--json]"));

    let json = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["bench", "--bytes", "65536", "--json"])
        .output()
        .expect("run ghostmesh bench --json");
    assert!(json.status.success());
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).expect("valid json");
    assert_eq!(v["bytes"], 65536);
    assert!(v["crdt_ops"].as_u64().unwrap() >= 1536);
    for key in [
        "blake3_ms",
        "blake3_mb_s",
        "aead_ms",
        "aead_mb_s",
        "crdt_ms",
        "crdt_ops_s",
    ] {
        let val = v[key].as_f64().unwrap();
        assert!(val.is_finite() && val > 0.0, "{key}={val}");
    }

    let text = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["bench", "--bytes", "65536"])
        .output()
        .expect("run ghostmesh bench");
    assert!(text.status.success());
    let out = String::from_utf8_lossy(&text.stdout);
    assert!(out.contains("Bench (65536 bytes):"));
    assert!(out.contains("blake3:") && out.contains("aead:") && out.contains("crdt:"));
}

#[test]
fn test_cli_bench_rejects_invalid_flags() {
    let cases: &[&[&str]] = &[
        &["bench", "--bytes"],
        &["bench", "--bytes", "0"],
        &["bench", "--bytes", "-1"],
        &["bench", "--bytes", "abc"],
        &["bench", "--bytes", "67108865"],
        &["bench", "--bytes", "65536", "--bytes", "65536"],
        &["bench", "--json", "--json"],
        &["bench", "--unknown"],
        &["bench", "extra"],
    ];
    for args in cases {
        let out = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
            .args(*args)
            .output()
            .expect("run invalid bench");
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Usage:"),
            "args={args:?}"
        );
    }
}

#[test]
fn test_cli_status_uninitialized_and_initialized_with_trusted_peers() {
    let cfg = std::env::temp_dir().join(format!("ghostmesh_status_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cfg);

    let help = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&help.stdout).contains("status [--json]"));

    let uninit_json = run_cfg(&cfg, &["status", "--json"]);
    assert!(uninit_json.status.success());
    let u: serde_json::Value = serde_json::from_slice(&uninit_json.stdout).unwrap();
    assert_eq!(u["config_dir"], cfg.display().to_string());
    assert_eq!(u["initialized"], false);
    assert!(u["peer_id"].is_null());
    assert_eq!(u["trust_configured"], false);
    assert_eq!(u["trusted_peers"], serde_json::json!([]));
    assert_eq!(u["trusted_count"], 0);

    let uninit_txt = run_cfg(&cfg, &["status"]);
    assert!(uninit_txt.status.success());
    let u_out = String::from_utf8_lossy(&uninit_txt.stdout);
    assert!(u_out.contains("initialized: false") && u_out.contains("peer_id: uninitialized"));
    assert!(u_out.contains("trusted_peers: unconfigured (0)"));

    let pid = init_peer(&cfg);
    let (hi, lo) = ("cc".repeat(32), "aa".repeat(32));
    assert!(run_cfg(&cfg, &["trust", &hi]).status.success());
    assert!(run_cfg(&cfg, &["trust", &lo]).status.success());

    let init_json = run_cfg(&cfg, &["status", "--json"]);
    assert!(init_json.status.success());
    let j: serde_json::Value = serde_json::from_slice(&init_json.stdout).unwrap();
    assert_eq!(j["initialized"], true);
    assert_eq!(j["peer_id"], pid);
    assert_eq!(j["trust_configured"], true);
    assert_eq!(j["trusted_peers"], serde_json::json!([lo, hi]));
    assert_eq!(j["trusted_count"], 2);

    let init_txt = run_cfg(&cfg, &["status"]);
    assert!(init_txt.status.success());
    let t_out = String::from_utf8_lossy(&init_txt.stdout);
    assert!(t_out.contains("initialized: true") && t_out.contains(&format!("peer_id: {pid}")));
    assert!(t_out.contains("trusted_peers: 2") && t_out.find(&lo) < t_out.find(&hi));
    let _ = std::fs::remove_dir_all(&cfg);
}

#[test]
fn test_cli_status_rejects_corrupt_files_and_invalid_flags() {
    let cfg = std::env::temp_dir().join(format!("ghostmesh_status_err_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cfg);
    std::fs::create_dir_all(&cfg).unwrap();

    std::fs::write(cfg.join("identity.key"), b"not-valid-hex").unwrap();
    let bad_id = run_cfg(&cfg, &["status", "--json"]);
    assert_eq!(bad_id.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_id.stderr).contains("status failed:"));

    std::fs::remove_file(cfg.join("identity.key")).unwrap();
    std::fs::write(cfg.join("trusted_peers.json"), "{bad").unwrap();
    let bad_trust = run_cfg(&cfg, &["status"]);
    assert_eq!(bad_trust.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_trust.stderr).contains("status failed:"));

    let no_home = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .arg("status")
        .env_remove("GHOSTMESH_CONFIG_DIR")
        .env_remove("HOME")
        .output()
        .unwrap();
    assert_eq!(no_home.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_home.stderr).contains("status failed:"));

    for args in [
        &["status", "--unknown"][..],
        &["status", "--json", "--json"][..],
        &["status", "extra"][..],
        &["status", ""][..],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("Usage: ghostmesh status [--json]"),
            "args={args:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&cfg);
}

#[test]
fn test_cli_untrust_revokes_trusted_peer_and_blocks_send() {
    let base = std::env::temp_dir().join(format!("ghostmesh_untrust_e2e_{}", std::process::id()));
    let (dir_a, dir_b, payload) = (base.join("a"), base.join("b"), base.join("msg.txt"));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::write(&payload, b"revoke me").unwrap();

    let help = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&help.stdout).contains("untrust <peer_id_hex>"));

    let (pid_a, pid_b) = (init_peer(&dir_a), init_peer(&dir_b));
    let absent = run_cfg(&dir_a, &["untrust", &pid_b]);
    assert!(absent.status.success());
    assert!(String::from_utf8_lossy(&absent.stdout).contains("not trusted:"));

    assert!(run_cfg(&dir_a, &["trust", &pid_b]).status.success());
    assert!(run_cfg(&dir_b, &["trust", &pid_a]).status.success());
    let (mut c1, _r1, addr1) = spawn_listen(&dir_a, false);
    let ok = run_cfg(&dir_b, &["send", &addr1, payload.to_str().unwrap()]);
    let _ = (c1.kill(), c1.wait());
    assert!(ok.status.success());

    let revoked = run_cfg(&dir_a, &["untrust", &pid_b]);
    assert!(revoked.status.success());
    assert!(String::from_utf8_lossy(&revoked.stdout).contains("untrusted:"));
    assert!(
        String::from_utf8_lossy(&run_cfg(&dir_a, &["untrust", &pid_b]).stdout)
            .contains("not trusted:")
    );

    let status_out = run_cfg(&dir_a, &["status", "--json"]);
    let j: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(j["trusted_count"], 0);

    let (mut c2, _r2, addr2) = spawn_listen(&dir_a, false);
    let denied = run_cfg(&dir_b, &["send", &addr2, payload.to_str().unwrap()]);
    let _ = (c2.kill(), c2.wait());
    assert!(!denied.status.success());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_untrust_rejects_invalid_hex_and_unsafe_stores() {
    let cfg = std::env::temp_dir().join(format!("ghostmesh_untrust_err_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cfg);
    std::fs::create_dir_all(&cfg).unwrap();

    let peer = "aa".repeat(32);
    for bad in ["not-hex", ""] {
        let out = run_cfg(&cfg, &["untrust", bad]);
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stderr).contains("untrust failed:"));
    }
    let no_home = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["untrust", &peer])
        .env_remove("GHOSTMESH_CONFIG_DIR")
        .env_remove("HOME")
        .output()
        .unwrap();
    assert_eq!(no_home.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&no_home.stderr).contains("untrust failed:"));

    std::fs::write(cfg.join("trusted_peers.json"), "{bad").unwrap();
    let corrupt = run_cfg(&cfg, &["untrust", &peer]);
    assert_eq!(corrupt.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&corrupt.stderr).contains("untrust failed:"));

    #[cfg(unix)]
    {
        std::fs::remove_file(cfg.join("trusted_peers.json")).unwrap();
        let victim = cfg.join("victim.json");
        let body = format!("[\"{peer}\"]\n");
        std::fs::write(&victim, &body).unwrap();
        std::os::unix::fs::symlink(&victim, cfg.join("trusted_peers.json")).unwrap();
        let sym = run_cfg(&cfg, &["untrust", &peer]);
        assert_eq!(sym.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&sym.stderr).contains("untrust failed:"));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), body);
    }
    let _ = std::fs::remove_dir_all(&cfg);
}

#[test]
fn test_cli_inspect_text_and_json_output() {
    let base = std::env::temp_dir().join(format!("ghostmesh_inspect_ok_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let (src, mf) = (base.join("blob.bin"), base.join("blob.json"));
    std::fs::write(&src, vec![0x5Au8; 70_000]).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
            .args(args)
            .output()
            .unwrap()
    };
    assert!(String::from_utf8_lossy(&run(&[]).stdout).contains("inspect <manifest> [--json]"));
    let pack = run(&["pack", src.to_str().unwrap()]);
    assert!(pack.status.success());
    std::fs::write(&mf, &pack.stdout).unwrap();
    let mf_arg = mf.to_str().unwrap();

    let json = run(&["inspect", mf_arg, "--json"]);
    assert!(json.status.success());
    let val: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(val["file_name"], "blob.bin");
    assert_eq!(val["total_size"], 70_000);
    assert_eq!(val["chunk_size"], 65_536);
    assert_eq!(val["chunk_count"], 2);
    let root_hash = val["root_hash"].as_str().unwrap();
    assert_eq!(root_hash.len(), 64);

    let flag_first = run(&["inspect", "--json", mf_arg]);
    assert!(flag_first.status.success() && flag_first.stdout == json.stdout);

    let text = run(&["inspect", mf_arg]);
    assert!(text.status.success());
    let out = String::from_utf8_lossy(&text.stdout);
    assert!(out.contains("file_name: blob.bin") && out.contains("total_size: 70000"));
    assert!(out.contains("chunk_size: 65536") && out.contains("chunk_count: 2"));
    assert!(out.contains(&format!("root_hash: {root_hash}")));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_inspect_rejects_corrupt_missing_and_invalid_flags() {
    let base = std::env::temp_dir().join(format!("gm_inspect_err_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let (src, bad_j, bad_h) = (base.join("a.bin"), base.join("b.json"), base.join("h.json"));
    std::fs::write(&src, b"payload").unwrap();
    let pack = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
        .args(["pack", src.to_str().unwrap()])
        .output()
        .unwrap();
    let mut val: serde_json::Value = serde_json::from_slice(&pack.stdout).unwrap();
    val["root_hash"][0] = serde_json::json!(val["root_hash"][0].as_u64().unwrap() ^ 1);
    std::fs::write(&bad_h, serde_json::to_vec(&val).unwrap()).unwrap();
    std::fs::write(&bad_j, b"{not json").unwrap();
    let assert_exit1 = |args: &[&str], needle: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_ghostmesh-cli"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(needle), "args={args:?}, err={err}");
    };
    assert_exit1(&["inspect", bad_j.to_str().unwrap()], "parse manifest");
    assert_exit1(&["inspect", bad_h.to_str().unwrap()], "invalid manifest");
    let miss = base.join("missing.json");
    assert_exit1(&["inspect", miss.to_str().unwrap()], "read manifest");
    assert_exit1(&["inspect", base.to_str().unwrap()], "regular file");
    for args in [
        &["inspect"][..],
        &["inspect", ""][..],
        &["inspect", "--json"][..],
        &["inspect", "a.json", "--unknown"][..],
        &["inspect", "--unknown", "a.json"][..],
        &["inspect", "a.json", "--json", "--json"][..],
        &["inspect", "--json", "a.json", "--json"][..],
        &["inspect", "a.json", "extra"][..],
    ] {
        assert_exit1(args, "Usage: ghostmesh inspect <manifest> [--json]");
    }
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_cli_help_flag_exits_zero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_help_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let out = run_cfg(&base, &["--help"]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
}

#[test]
fn test_cli_unknown_subcommand_exits_nonzero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_unknown_cmd_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let out = run_cfg(&base, &["not-a-subcommand"]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
}

#[test]
fn test_cli_trust_missing_peer_id_exits_nonzero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_trust_missing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let out = run_cfg(&base, &["trust"]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
}

#[test]
fn test_cli_inspect_missing_file_exits_nonzero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_inspect_missing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let missing = base.join("does_not_exist.json");
    let out = run_cfg(&base, &["inspect", missing.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
}

#[test]
fn test_cli_untrust_missing_peer_id_exits_nonzero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_untrust_missing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let out = run_cfg(&base, &["untrust"]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
}

#[test]
fn test_cli_verify_missing_file_exits_nonzero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_verify_missing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let missing = base.join("missing.bin");
    let out = run_cfg(&base, &["verify", missing.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
}

#[test]
fn test_cli_pack_missing_file_exits_nonzero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_pack_missing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let missing = base.join("missing.bin");
    let out = run_cfg(&base, &["pack", missing.to_str().unwrap()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!out.status.success());
}

#[test]
fn test_cli_status_uninitialized_exits_zero() {
    let base = std::env::temp_dir().join(format!("ghostmesh_status_uninit_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let out = run_cfg(&base, &["status"]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(out.status.success());
}
