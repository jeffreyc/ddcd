use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Output,
    time::Duration,
};
use tokio::{process::Command, time::timeout};

const IP: &str = "192.168.1.20";
const GENERATOR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/generate-cert.sh");

struct Fixture(PathBuf);

impl Fixture {
    async fn new() -> Self {
        let output = Command::new("/usr/bin/mktemp")
            .arg("-d")
            .arg(std::env::temp_dir().join("ddcd-preflight.XXXXXXXX"))
            .output()
            .await
            .unwrap();
        assert!(output.status.success(), "mktemp failed");
        Self(PathBuf::from(
            String::from_utf8(output.stdout).unwrap().trim_end(),
        ))
    }

    async fn generate_certificate(&self, script: &Path, destination: &Path) {
        let output = Command::new("/bin/sh")
            .arg(script)
            .arg(IP)
            .arg(destination)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn config(&self, certificate: &Path, key: &Path) -> PathBuf {
        let path = self.0.join("ddcd.toml");
        fs::write(
            &path,
            format!(
                r#"display_uuid = "10ACB8A0-0000-0000-1419-0104A2435078"
display_probe_executable = "/usr/bin/true"
interface = "en0"
bind_ip = "{IP}"
port = 8443
token = "a_test_token_with_at_least_32_characters"
tls_cert = "{}"
tls_key = "{}"

[[routes]]
path = "/switch-to-usb-c"
executable = "/usr/bin/true"
args = ["dummy"]
"#,
                certificate.display(),
                key.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn preflight(config: &Path) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ddcd"));
    command.arg(config).arg("--check-config");
    run_to_exit(command).await
}

async fn run_to_exit(mut command: Command) -> Output {
    command.kill_on_drop(true);
    timeout(Duration::from_secs(3), command.output())
        .await
        .expect("ddcd did not exit")
        .unwrap()
}

#[tokio::test]
async fn preflight_rejects_named_pipes_without_waiting_for_a_writer() {
    let fixture = Fixture::new().await;
    let destination = fixture.0.join("tls");
    fixture
        .generate_certificate(Path::new(GENERATOR), &destination)
        .await;
    let certificate = destination.join("ddcd-cert.pem");
    let key = destination.join("ddcd-key.pem");
    let pipe = fixture.0.join("pipe");
    assert!(
        Command::new("/usr/bin/mkfifo")
            .arg(&pipe)
            .status()
            .await
            .unwrap()
            .success()
    );

    let key_pipe = preflight(&fixture.config(&certificate, &pipe)).await;
    let cert_pipe = preflight(&fixture.config(&pipe, &key)).await;
    let config_pipe = preflight(&pipe).await;
    for (output, kind) in [
        (key_pipe, "TLS private key"),
        (cert_pipe, "TLS certificate"),
        (config_pipe, "configuration"),
    ] {
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains(kind), "{error}");
        assert!(error.contains("must be a regular file"), "{error}");
    }
}

#[tokio::test]
async fn preflight_rejects_certificates_limited_to_client_authentication() {
    let fixture = Fixture::new().await;
    let script = fixture.0.join("generate-client-certificate.sh");
    let generator = fs::read_to_string(GENERATOR).unwrap();
    assert!(generator.contains("extendedKeyUsage = serverAuth"));
    fs::write(
        &script,
        generator.replace(
            "extendedKeyUsage = serverAuth",
            "extendedKeyUsage = clientAuth",
        ),
    )
    .unwrap();
    let destination = fixture.0.join("tls");
    fixture.generate_certificate(&script, &destination).await;
    let config = fixture.config(
        &destination.join("ddcd-cert.pem"),
        &destination.join("ddcd-key.pem"),
    );

    let output = preflight(&config).await;
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("extended key usage must include TLS server authentication"),
        "{error}"
    );
}

#[tokio::test]
async fn preflight_rejects_relative_tls_paths() {
    let fixture = Fixture::new().await;
    let absolute = fixture.0.join("absolute.pem");
    let relative = Path::new("relative.pem");
    for (cert, key, field) in [
        (relative, absolute.as_path(), "tls_cert"),
        (absolute.as_path(), relative, "tls_key"),
    ] {
        let output = preflight(&fixture.config(cert, key)).await;
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains(&format!("{field} must be absolute")),
            "{error}"
        );
    }
}

#[tokio::test]
async fn startup_rejects_missing_command_without_signaling_readiness() {
    let fixture = Fixture::new().await;
    let destination = fixture.0.join("tls");
    fixture
        .generate_certificate(Path::new(GENERATOR), &destination)
        .await;
    let config = fixture.config(
        &destination.join("ddcd-cert.pem"),
        &destination.join("ddcd-key.pem"),
    );
    let contents = fs::read_to_string(&config).unwrap();
    let missing = fixture.0.join("missing-command");
    fs::write(
        &config,
        format!(
            "{contents}\n[[routes]]\npath = \"/second\"\nexecutable = \"{}\"\nargs = []\n",
            missing.display()
        ),
    )
    .unwrap();
    let checked = preflight(&config).await;
    assert!(!checked.status.success());
    let error = String::from_utf8(checked.stderr).unwrap();
    assert!(error.contains("route /second"), "{error}");
    let ready = fixture.0.join(".launchd-ready");
    let mut command = Command::new(env!("CARGO_BIN_EXE_ddcd"));
    command.arg(config).env("DDCD_READY_FILE", &ready);
    let output = run_to_exit(command).await;

    assert!(!output.status.success());
    assert!(!ready.exists());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("cannot inspect executable"), "{error}");
    assert!(error.contains(missing.to_str().unwrap()), "{error}");
}
