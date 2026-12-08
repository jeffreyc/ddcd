use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

const TOKEN: &str = "a_test_token_with_at_least_32_characters";

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join("ddcd-test.XXXXXXXX");
        let output = std::process::Command::new("/usr/bin/mktemp")
            .args(["-d"])
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "mktemp failed");
        Self(PathBuf::from(
            String::from_utf8(output.stdout).unwrap().trim_end(),
        ))
    }

    fn write_config(&self, token: &str, command: &str, mode: u32) -> PathBuf {
        let path = self.0.join("ddcd.toml");
        fs::write(
            &path,
            format!(
                r#"
display_uuid = "10ACB8A0-0000-0000-1419-0104A2435078"
display_probe_executable = "/usr/bin/true"
interface = "en0"
bind_ip = "192.168.1.20"
port = 8443
token = "{token}"
tls_cert = "/unused/cert.pem"
tls_key = "/unused/key.pem"

[[routes]]
path = "/switch-to-usb-c"
executable = "{command}"
args = ["set", "input", "27"]
"#
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn interface_requires_the_configured_ipv4_address() {
    let dir = TestDir::new();
    let config = Config::load(&dir.write_config(TOKEN, "/usr/bin/true", 0o600)).unwrap();
    assert!(config.matches_ip(Some("192.168.1.20")));
    for ip in [None, Some("192.168.1.21"), Some("invalid")] {
        assert!(!config.matches_ip(ip));
    }
}

#[test]
fn display_gate_matches_only_the_configured_system_uuid() {
    let dir = TestDir::new();
    let config = Config::load(&dir.write_config(TOKEN, "/usr/bin/true", 0o600)).unwrap();
    let uuid = &config.display_uuid;
    assert!(config.matches_display(&format!(
        "Display 1:\n - System UUID:   {}",
        uuid.to_lowercase()
    )));
    for output in [
        String::new(),
        format!(" - EDID UUID: {uuid}"),
        format!(" - System UUID: {uuid}-extra"),
        format!(" - Product: {uuid}"),
        " - System UUID: 10ACB8A0-0000-0000-1419-0104A2435079".into(),
    ] {
        assert!(!config.matches_display(&output), "{output}");
    }
    assert!(valid_display_uuid(uuid));
    assert!(!valid_display_uuid("1"));
    assert!(!valid_display_uuid("10ACB8AG-0000-0000-1419-0104A2435078"));
}

#[test]
fn configuration_accepts_a_private_valid_file() {
    let dir = TestDir::new();
    let config = Config::load(&dir.write_config(TOKEN, "/usr/bin/true", 0o600)).unwrap();
    assert_eq!(config.port, 8443);
    assert_eq!(config.routes[0].path, "/switch-to-usb-c");
    assert_eq!(config.routes[0].args, ["set", "input", "27"]);
}

#[test]
fn configuration_rejects_unsafe_settings() {
    let dir = TestDir::new();
    for (token, command, mode, expected) in [
        (
            "REPLACE_WITH_OUTPUT_OF_OPENSSL_RAND_HEX_32",
            "/usr/bin/true",
            0o600,
            "token must be at least 32 characters",
        ),
        (TOKEN, "m1ddc", 0o600, "executable must be absolute"),
        (TOKEN, "/usr/bin/true", 0o640, "chmod 600"),
        (TOKEN, "/usr/bin/true", 0o604, "chmod 600"),
    ] {
        let path = dir.write_config(token, command, mode);
        let error = Config::load(&path).err().unwrap().to_string();
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains(token));
    }
}

#[test]
fn configuration_rejects_duplicate_empty_and_dynamic_routes() {
    let dir = TestDir::new();
    let path = dir.write_config(TOKEN, "/usr/bin/true", 0o600);
    let original = fs::read_to_string(&path).unwrap();
    let globals = original.split("[[routes]]").next().unwrap();
    for (contents, expected) in [
        (
            format!("{original}{}", &original[globals.len()..]),
            "duplicate route path",
        ),
        (
            format!("{globals}routes = []"),
            "configure at least one route",
        ),
        (
            original.replace("/switch-to-usb-c", "/{action}"),
            "route 1 path",
        ),
    ] {
        fs::write(&path, contents).unwrap();
        let error = Config::load(&path).err().unwrap().to_string();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn malformed_toml_reports_location_without_source_text() {
    let dir = TestDir::new();
    let path = dir.write_config(TOKEN, "/usr/bin/true", 0o600);
    fs::write(&path, format!("port = 8443\ntoken = \"{TOKEN}\n")).unwrap();
    let error = Config::load(&path).err().unwrap().to_string();
    assert!(error.contains(&format!("{}:2", path.display())), "{error}");
    assert!(!error.contains(TOKEN));
}

#[tokio::test]
async fn monitor_command_distinguishes_spawn_error_and_unsuccessful_exit() {
    let dir = TestDir::new();
    let path = dir.write_config(TOKEN, "/usr/bin/false", 0o600);
    let mut config = Config::load(&path).unwrap();

    let error = run_monitor_command(&config.routes[0], MONITOR_COMMAND_TIMEOUT)
        .await
        .unwrap_err();
    assert!(error.contains("exited unsuccessfully"), "{error}");
    assert!(error.contains("exit status: 1"), "{error}");

    config.routes[0].executable = dir.0.join("missing-m1ddc");
    let error = run_monitor_command(&config.routes[0], MONITOR_COMMAND_TIMEOUT)
        .await
        .unwrap_err();
    assert!(error.contains("failed to start"), "{error}");
    assert!(
        error.contains(config.routes[0].executable.to_str().unwrap()),
        "{error}"
    );
}

fn wrapper_config(dir: &TestDir, started: &Path, released: &Path, action: &Path) -> Config {
    let mut config = Config::load(&dir.write_config(TOKEN, "/bin/sh", 0o600)).unwrap();
    config.routes[0].args = vec![
        "-c".into(),
        r#"(
            : > "$1"
            remaining=150
            while [ ! -e "$2" ] && [ "$remaining" -gt 0 ]; do
                /bin/sleep 0.02
                remaining=$((remaining - 1))
            done
            if [ -e "$2" ]; then : > "$3"; fi
        ) & wait"#
            .into(),
        "test-wrapper".into(),
        started.to_str().unwrap().into(),
        released.to_str().unwrap().into(),
        action.to_str().unwrap().into(),
    ];
    config
}

async fn wait_for_path(path: &Path, duration: Duration) -> bool {
    time::timeout(duration, async {
        while !path.exists() {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test]
async fn monitor_command_timeout_stops_wrapper_descendants() {
    let dir = TestDir::new();
    let started = dir.0.join("started");
    let released = dir.0.join("release");
    let action = dir.0.join("action");
    let config = wrapper_config(&dir, &started, &released, &action);

    let error = run_monitor_command(&config.routes[0], Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(error.contains("timed out"), "{error}");
    assert!(started.exists(), "the wrapper descendant did not start");
    fs::write(released, "").unwrap();
    assert!(!wait_for_path(&action, Duration::from_secs(1)).await);
}

#[tokio::test]
async fn monitor_command_cancellation_stops_wrapper_descendants() {
    let dir = TestDir::new();
    let started = dir.0.join("started");
    let released = dir.0.join("release");
    let action = dir.0.join("action");
    let config = wrapper_config(&dir, &started, &released, &action);

    let operation = tokio::spawn(async move {
        run_monitor_command(&config.routes[0], MONITOR_COMMAND_TIMEOUT).await
    });
    assert!(wait_for_path(&started, Duration::from_secs(2)).await);
    operation.abort();
    assert!(operation.await.unwrap_err().is_cancelled());
    fs::write(released, "").unwrap();
    assert!(!wait_for_path(&action, Duration::from_secs(1)).await);
}

#[test]
fn parse_mode_recognizes_check_flags_and_rejects_invalid_arguments() {
    use std::os::unix::ffi::OsStrExt;

    assert_eq!(parse_mode(None), Ok(Mode::Run));
    assert_eq!(
        parse_mode(Some(OsStr::new("--check-display"))),
        Ok(Mode::CheckDisplay)
    );
    assert_eq!(
        parse_mode(Some(OsStr::new("--check-config"))),
        Ok(Mode::CheckConfig)
    );
    assert_eq!(parse_mode(Some(OsStr::new("--unknown"))), Err(USAGE));
    assert_eq!(parse_mode(Some(OsStr::from_bytes(b"\xff"))), Err(USAGE));
}

#[test]
fn executable_check_does_not_execute_the_configured_program() {
    let dir = TestDir::new();
    let path = dir.0.join("m1ddc");
    assert!(check_executable(&path).is_err());
    assert!(check_executable(&dir.0).is_err());
    fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(check_executable(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(check_executable(&path).is_ok());
}

#[test]
fn tls_key_rejects_group_and_other_permissions_before_parsing() {
    let dir = TestDir::new();
    let path = dir.0.join("key.pem");
    fs::write(&path, "invalid PEM").unwrap();

    for mode in [0o640, 0o604] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let error = load_tls_key(&path).unwrap_err().to_string();
        assert!(error.contains(path.to_str().unwrap()), "{error}");
        assert!(error.contains("chmod 600"), "{error}");
    }
}

#[test]
fn tls_key_rejects_a_directory() {
    let dir = TestDir::new();
    let error = load_tls_key(&dir.0).unwrap_err().to_string();
    assert!(error.contains("must be a regular file"), "{error}");
}

#[cfg(target_os = "macos")]
#[test]
fn secret_files_reject_extended_acls_even_with_private_mode_bits() {
    let dir = TestDir::new();
    let config = dir.write_config(TOKEN, "/usr/bin/true", 0o600);
    let key = dir.0.join("key.pem");
    fs::write(&key, "invalid PEM").unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();

    for path in [&config, &key] {
        let status = std::process::Command::new("/bin/chmod")
            .args(["+a", "group:everyone allow read"])
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    for error in [
        Config::load(&config).err().unwrap(),
        load_tls_key(&key).unwrap_err(),
    ] {
        let message = error.to_string();
        assert!(message.contains("extended ACL"), "{message}");
        assert!(message.contains("chmod -N"), "{message}");
    }
}

#[test]
fn leaf_certificate_checks_dates_and_requires_matching_ip_san() {
    let dir = TestDir::new();
    let output = std::process::Command::new("/bin/sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/generate-cert.sh"
        ))
        .arg("192.168.1.20")
        .arg(dir.0.join("tls"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let path = dir.0.join("tls/ddcd-cert.pem");
    let der = CertificateDer::from_pem_file(path).unwrap();
    let (_, cert) = X509Certificate::from_der(der.as_ref()).unwrap();
    let validity = cert.validity();
    let expected = Ipv4Addr::new(192, 168, 1, 20);
    assert!(check_leaf_certificate(&der, expected, validity.not_before).is_ok());

    let early = ASN1Time::from_timestamp(validity.not_before.timestamp() - 1).unwrap();
    let late = ASN1Time::from_timestamp(validity.not_after.timestamp() + 1).unwrap();
    assert!(
        check_leaf_certificate(&der, expected, early)
            .unwrap_err()
            .contains("not valid until")
    );
    assert!(
        check_leaf_certificate(&der, expected, late)
            .unwrap_err()
            .contains("expired")
    );
    assert!(
        check_leaf_certificate(&der, Ipv4Addr::new(192, 168, 1, 21), validity.not_before)
            .unwrap_err()
            .contains("IP subject alternative name")
    );
}

async fn post(
    address: std::net::SocketAddr,
    cert: &Path,
    path: &str,
    token: Option<&str>,
) -> String {
    let mut command = Command::new("/usr/bin/curl");
    command
        .args([
            "-q",
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--max-time",
            "5",
        ])
        .args([
            "--request",
            "POST",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
        ])
        .arg("--cacert")
        .arg(cert)
        .arg(format!("https://{address}{path}"));
    if let Some(token) = token {
        command
            .arg("--header")
            .arg(format!("Authorization: Bearer {token}"));
    }
    let output = command.output().await.unwrap();
    assert!(
        output.status.success(),
        "curl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[tokio::test]
async fn https_switch_authenticates_and_follows_display_presence() {
    let dir = TestDir::new();
    let calls = dir.0.join("calls");
    let mut config = Config::load(&dir.write_config(TOKEN, "/bin/sh", 0o600)).unwrap();
    config.routes[0].args = vec![
        "-c".into(),
        "printf '%s\\n' \"$2\" \"$3\" \"$4\" >> \"$1\"".into(),
        "dummy-m1ddc".into(),
        calls.to_str().unwrap().into(),
        "set".into(),
        "input".into(),
        "27".into(),
    ];

    let second_calls = dir.0.join("second-route");
    config.routes.push(Route {
        path: "/switch-to-hdmi".into(),
        executable: "/usr/bin/touch".into(),
        args: vec![second_calls.to_str().unwrap().into()],
    });

    let output = Command::new("/bin/sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/generate-cert.sh"
        ))
        .arg("127.0.0.1")
        .arg(dir.0.join("tls"))
        .output()
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "certificate generation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    config.bind_ip = Ipv4Addr::LOCALHOST;
    config.tls_cert = dir.0.join("tls/ddcd-cert.pem");
    config.tls_key = dir.0.join("tls/ddcd-key.pem");
    for mode in [0o600, 0o400] {
        fs::set_permissions(&config.tls_key, fs::Permissions::from_mode(mode)).unwrap();
        assert!(
            tls(&config).is_ok(),
            "TLS rejected a key with mode {mode:o}"
        );
    }
    let acceptor = tls(&config).unwrap();
    let cert = config.tls_cert.clone();

    let reservation = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let std::net::SocketAddr::V4(address) = reservation.local_addr().unwrap() else {
        panic!("expected an IPv4 loopback address");
    };
    drop(reservation);
    let mut app = App::new(config);
    app.display_override = Some(AtomicBool::new(false));
    let app = Arc::new(app);
    let display = app.display_override.as_ref().unwrap();
    let server = tokio::spawn(run(app.clone(), acceptor, address));
    let address = address.into();

    // Give the daemon a scheduling turn, then observe its startup without the display.
    tokio::task::yield_now().await;
    let startup = time::Instant::now() + Duration::from_millis(250);
    while time::Instant::now() < startup {
        let error = tokio::net::TcpStream::connect(address).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionRefused);
        time::sleep(Duration::from_millis(25)).await;
    }

    display.store(true, Ordering::Relaxed);
    wait_for_listener(address, true).await;
    assert_eq!(post(address, &cert, "/switch-to-usb-c", None).await, "401");
    assert_eq!(
        post(address, &cert, "/switch-to-usb-c", Some("wrong-token")).await,
        "401"
    );
    assert!(!calls.exists());
    assert_eq!(
        post(address, &cert, "/switch-to-usb-c", Some(TOKEN)).await,
        "204"
    );
    assert_eq!(fs::read_to_string(&calls).unwrap(), "set\ninput\n27\n");

    assert!(!second_calls.exists());
    assert_eq!(post(address, &cert, "/switch-to-hdmi", None).await, "401");
    assert_eq!(
        post(address, &cert, "/unconfigured", Some(TOKEN)).await,
        "404"
    );
    assert!(!second_calls.exists());
    assert_eq!(
        post(address, &cert, "/switch-to-hdmi", Some(TOKEN)).await,
        "204"
    );
    assert!(second_calls.exists());

    display.store(false, Ordering::Relaxed);
    wait_for_listener(address, false).await;

    display.store(true, Ordering::Relaxed);
    wait_for_listener(address, true).await;
    assert_eq!(post(address, &cert, "/switch-to-usb-c", None).await, "401");
    assert_eq!(fs::read_to_string(&calls).unwrap(), "set\ninput\n27\n");

    server.abort();
    assert!(server.await.unwrap_err().is_cancelled());
}

async fn wait_for_listener(address: std::net::SocketAddr, listening: bool) {
    time::timeout(Duration::from_secs(5), async {
        loop {
            match tokio::net::TcpStream::connect(address).await {
                Ok(_) if listening => break,
                Err(error) if !listening && error.kind() == ErrorKind::ConnectionRefused => break,
                Ok(_) => {}
                // A probe racing listener shutdown can be reset before the port refuses connections.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset
                    ) => {}
                Err(error) => panic!("unexpected connection error: {error}"),
            }
            time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("listener did not reach expected state: listening={listening}"));
}

#[test]
fn startup_signal_publishes_current_pid_with_private_permissions() {
    let dir = TestDir::new();
    let path = dir.0.join(".launchd-ready");
    fs::write(&path, "stale\n").unwrap();

    publish_startup(&path).unwrap();

    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        format!("{}\n", std::process::id())
    );
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}
