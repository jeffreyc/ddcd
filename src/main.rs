use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    routing::post,
};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use serde::Deserialize;
#[cfg(target_os = "macos")]
use std::os::fd::AsRawFd;
use std::{
    collections::HashSet,
    error::Error,
    ffi::OsStr,
    fs,
    io::{BufReader, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, process::Command, sync::Mutex, task::JoinSet, time};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

use x509_parser::{
    extensions::GeneralName,
    prelude::{ASN1Time, FromDer, X509Certificate},
};

fn open_regular_file(path: &Path, kind: &str) -> Result<fs::File, Box<dyn Error>> {
    // A FIFO can block on open, before the descriptor can be checked.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("cannot open {kind} {}: {error}", path.display()))?;
    if !file.metadata()?.is_file() {
        return Err(format!("{kind} {} must be a regular file", path.display()).into());
    }
    Ok(file)
}

fn open_private_file(path: &Path, kind: &str) -> Result<fs::File, Box<dyn Error>> {
    let file = open_regular_file(path, kind)?;
    let metadata = file.metadata()?;
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!("{kind} {} must be private (chmod 600)", path.display()).into());
    }
    #[cfg(target_os = "macos")]
    if macos_has_extended_acl(&file)
        .map_err(|error| format!("cannot check ACL on {kind} {}: {error}", path.display()))?
    {
        return Err(format!(
            "{kind} {} has an extended ACL (remove it with chmod -N)",
            path.display()
        )
        .into());
    }
    Ok(file)
}

#[cfg(target_os = "macos")]
fn macos_has_extended_acl(file: &fs::File) -> std::io::Result<bool> {
    use std::ffi::{c_int, c_void};
    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100; // macOS sys/acl.h
    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> *mut c_void;
        fn acl_free(acl: *mut c_void) -> c_int;
    }

    // The open File owns the descriptor throughout the query. A non-null ACL
    // is an owned copy that must be freed exactly once.
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = std::io::Error::last_os_error();
        return match error.kind() {
            ErrorKind::NotFound | ErrorKind::Unsupported => Ok(false),
            _ => Err(error),
        };
    }
    if unsafe { acl_free(acl) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(true)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    display_uuid: String,
    display_probe_executable: PathBuf,
    interface: String,
    bind_ip: Ipv4Addr,
    port: u16,
    token: String,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    routes: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    path: String,
    executable: PathBuf,
    args: Vec<String>,
}

impl Config {
    fn load(path: &Path) -> Result<Self, Box<dyn Error>> {
        let mut file = open_private_file(path, "configuration")?;
        // TOML parse errors can include source text containing secrets.
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        let config: Self = toml::from_str(&contents).map_err(|error| {
            let location = match error.span() {
                Some(span) => {
                    let line = 1 + contents
                        .bytes()
                        .take(span.start)
                        .filter(|&b| b == b'\n')
                        .count();
                    format!("{}:{line}", path.display())
                }
                None => path.display().to_string(),
            };
            format!("{location}: invalid TOML or missing, unknown, or mistyped configuration field")
        })?;
        config
            .validate()
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), String> {
        if !valid_display_uuid(&self.display_uuid) {
            return Err("display_uuid must be a canonical display UUID".into());
        }
        if !self.display_probe_executable.is_absolute() {
            return Err("display_probe_executable must be absolute".into());
        }
        if self.interface.is_empty() {
            return Err("interface must not be empty".into());
        }
        if !(self.bind_ip.is_private() || self.bind_ip.is_link_local()) {
            return Err("bind_ip must be a private or link-local IPv4 address".into());
        }
        if self.port == 0 {
            return Err("port must be nonzero".into());
        }
        if self.token.len() < 32
            || self.token == "REPLACE_WITH_OUTPUT_OF_OPENSSL_RAND_HEX_32"
            || !self
                .token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(
                "token must be at least 32 characters (ASCII letters, digits, - or _); generate one with openssl rand -hex 32".into(),
            );
        }
        if !self.tls_cert.is_absolute() {
            return Err("tls_cert must be absolute".into());
        }
        if !self.tls_key.is_absolute() {
            return Err("tls_key must be absolute".into());
        }
        if self.routes.is_empty() {
            return Err("configure at least one route".into());
        }
        let mut paths = HashSet::new();
        for (index, route) in self.routes.iter().enumerate() {
            if !route.path.starts_with('/')
                || !route
                    .path
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/-_".contains(&b))
            {
                return Err(format!(
                    "route {} path must start with / and contain only ASCII letters, digits, /, -, or _",
                    index + 1
                ));
            }
            if !paths.insert(&route.path) {
                return Err(format!("duplicate route path {}", route.path));
            }
            if !route.executable.is_absolute() {
                return Err(format!("route {} executable must be absolute", route.path));
            }
        }
        Ok(())
    }

    async fn check_display(&self) -> Result<(), &'static str> {
        let ip = probe(
            Path::new("/usr/sbin/ipconfig"),
            &["getifaddr", &self.interface],
        )
        .await;
        if !self.matches_ip(ip.as_deref()) {
            return Err("interface IPv4 address does not match bind_ip or is unavailable");
        }
        let displays = probe(
            &self.display_probe_executable,
            &["display", "list", "detailed"],
        )
        .await
        .ok_or("display probe failed or timed out")?;
        if !self.matches_display(&displays) {
            return Err("configured display UUID was not reported by the display probe");
        }
        Ok(())
    }

    fn matches_ip(&self, ip: Option<&str>) -> bool {
        ip.and_then(|value| value.parse().ok()) == Some(self.bind_ip)
    }

    fn matches_display(&self, output: &str) -> bool {
        output.lines().any(|line| {
            line.trim_start()
                .strip_prefix("- System UUID:")
                .is_some_and(|uuid| uuid.trim().eq_ignore_ascii_case(&self.display_uuid))
        })
    }
}

fn valid_display_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

async fn probe(program: &Path, args: &[&str]) -> Option<String> {
    let output = time::timeout(
        Duration::from_secs(1),
        Command::new(program)
            .args(args)
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(
        String::from_utf8(output.stdout)
            .ok()?
            .trim_end_matches(['\r', '\n'])
            .to_owned(),
    )
}

struct App {
    config: Config,
    switching: Mutex<()>,
    #[cfg(test)]
    display_override: Option<std::sync::atomic::AtomicBool>,
}

impl App {
    fn new(config: Config) -> Self {
        Self {
            config,
            switching: Mutex::new(()),
            #[cfg(test)]
            display_override: None,
        }
    }

    async fn display_gate_open(&self) -> bool {
        #[cfg(test)]
        if let Some(display_present) = &self.display_override {
            return display_present.load(std::sync::atomic::Ordering::Relaxed);
        }
        self.config.check_display().await.is_ok()
    }

    fn router(self: &Arc<Self>) -> Router {
        let mut router = Router::new();
        for (index, route) in self.config.routes.iter().enumerate() {
            router = router.route(&route.path, post(switch).with_state((self.clone(), index)));
        }
        router
    }
}

async fn switch(
    State((app, route_index)): State<(Arc<App>, usize)>,
    headers: HeaderMap,
) -> StatusCode {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "));
    if !token.is_some_and(|token| bool::from(token.ct_eq(app.config.token.as_bytes()))) {
        return StatusCode::UNAUTHORIZED;
    }
    let Ok(_guard) = app.switching.try_lock() else {
        return StatusCode::CONFLICT;
    };
    if !app.display_gate_open().await {
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    match run_monitor_command(&app.config.routes[route_index], MONITOR_COMMAND_TIMEOUT).await {
        Ok(()) => StatusCode::NO_CONTENT,
        Err(error) => {
            eprintln!("{error}");
            StatusCode::BAD_GATEWAY
        }
    }
}

const MONITOR_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

struct MonitorChild(tokio::process::Child);

impl Drop for MonitorChild {
    fn drop(&mut self) {
        let Some(pid) = self.0.id().and_then(|pid| libc::pid_t::try_from(pid).ok()) else {
            // A successful wait already reaped the child.
            return;
        };
        if pid <= 0 {
            return;
        }
        // A pending Child still owns this PID. The command is the leader of
        // its own process group, so a negative PID signals only that group.
        if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                eprintln!("failed to stop monitor command group {pid}: {error}");
            }
        }
    }
}

async fn run_monitor_command(route: &Route, command_timeout: Duration) -> Result<(), String> {
    let executable = route.executable.display();
    let child = Command::new(&route.executable)
        .args(&route.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("failed to start monitor command {executable}: {error}"))?;
    let mut child = MonitorChild(child);
    match time::timeout(command_timeout, child.0.wait()).await {
        Ok(Ok(status)) if status.success() => Ok(()),
        Ok(Ok(status)) => Err(format!(
            "monitor command {executable} exited unsuccessfully ({status})"
        )),
        Ok(Err(error)) => Err(format!(
            "failed to wait for monitor command {executable}: {error}"
        )),
        Err(_) => Err(format!(
            "monitor command {executable} timed out after {} seconds",
            command_timeout.as_secs()
        )),
    }
}

fn load_tls_key(path: &Path) -> Result<PrivateKeyDer<'static>, Box<dyn Error>> {
    let file = open_private_file(path, "TLS private key")?;
    Ok(PrivateKeyDer::from_pem_reader(BufReader::new(file))?)
}

fn check_leaf_certificate(
    der: &CertificateDer<'_>,
    ip: Ipv4Addr,
    now: ASN1Time,
) -> Result<(), String> {
    let (remaining, cert) = X509Certificate::from_der(der.as_ref())
        .map_err(|error| format!("invalid leaf certificate: {error}"))?;
    if !remaining.is_empty() {
        return Err("invalid trailing data in leaf certificate".into());
    }
    if now < cert.validity().not_before {
        return Err(format!(
            "leaf certificate is not valid until {}",
            cert.validity().not_before
        ));
    }
    if now > cert.validity().not_after {
        return Err(format!(
            "leaf certificate expired on {}",
            cert.validity().not_after
        ));
    }
    let usage = cert
        .extended_key_usage()
        .map_err(|error| format!("invalid extended key usage: {error}"))?;
    if usage.is_some_and(|usage| !usage.value.server_auth) {
        return Err(
            "leaf certificate extended key usage must include TLS server authentication".into(),
        );
    }
    let octets = ip.octets();
    let names = cert
        .subject_alternative_name()
        .map_err(|error| format!("invalid subject alternative name: {error}"))?;
    if !names.is_some_and(|names| {
        names
            .value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::IPAddress(bytes) if *bytes == octets))
    }) {
        return Err(format!(
            "leaf certificate must include bind_ip {ip} as an IP subject alternative name"
        ));
    }
    Ok(())
}

fn tls(config: &Config) -> Result<TlsAcceptor, Box<dyn Error>> {
    let certificate = open_regular_file(&config.tls_cert, "TLS certificate")?;
    let chain = CertificateDer::pem_reader_iter(certificate).collect::<Result<Vec<_>, _>>()?;
    let leaf = chain
        .first()
        .ok_or_else(|| format!("{}: no TLS certificate found", config.tls_cert.display()))?;
    check_leaf_certificate(leaf, config.bind_ip, ASN1Time::now())
        .map_err(|error| format!("{}: {error}", config.tls_cert.display()))?;
    let key = load_tls_key(&config.tls_key)?;
    let tls = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    Ok(TlsAcceptor::from(Arc::new(tls)))
}

async fn serve(listener: TcpListener, app: Arc<App>, tls: TlsAcceptor, router: Router) {
    let mut connections = JoinSet::new();
    let mut check = time::interval(Duration::from_secs(2));
    check.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = check.tick() => {
                if !app.display_gate_open().await {
                    eprintln!("display or interface check failed; closing listener");
                    break;
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            result = listener.accept(), if connections.len() < 16 => {
                let (socket, _) = match result {
                    Ok(connection) => connection,
                    Err(error) if matches!(
                        error.kind(),
                        ErrorKind::ConnectionAborted | ErrorKind::Interrupted | ErrorKind::WouldBlock
                    ) => {
                        eprintln!("transient TCP accept error: {error}");
                        time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                    Err(error) => {
                        eprintln!("TCP accept failed; closing listener: {error}");
                        break;
                    }
                };
                let tls = tls.clone();
                let router = router.clone();
                connections.spawn(async move {
                    let _ = time::timeout(Duration::from_secs(12), async {
                        if let Ok(stream) = tls.accept(socket).await {
                            let _ = http1::Builder::new().keep_alive(false).serve_connection(
                                TokioIo::new(stream), TowerToHyperService::new(router)
                            ).await;
                        }
                    }).await;
                });
            }
        }
    }
    drop(listener);
    connections.shutdown().await;
}

const USAGE: &str = "usage: ddcd CONFIG.toml [--check-display | --check-config]";

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Run,
    CheckDisplay,
    CheckConfig,
}

fn parse_mode(arg: Option<&OsStr>) -> Result<Mode, &'static str> {
    match arg {
        None => Ok(Mode::Run),
        Some(arg) if arg == OsStr::new("--check-display") => Ok(Mode::CheckDisplay),
        Some(arg) if arg == OsStr::new("--check-config") => Ok(Mode::CheckConfig),
        Some(_) => Err(USAGE),
    }
}

fn check_executable(path: &Path) -> Result<(), Box<dyn Error>> {
    let metadata = fs::metadata(path)
        .map_err(|error| format!("cannot inspect executable {}: {error}", path.display()))?;
    if !metadata.is_file()
        || !std::process::Command::new("/bin/test")
            .arg("-x")
            .arg(path)
            .status()?
            .success()
    {
        return Err(format!(
            "executable {} must be an executable regular file",
            path.display()
        )
        .into());
    }
    Ok(())
}

fn publish_startup(path: &Path) -> Result<(), Box<dyn Error>> {
    let pid = std::process::id();
    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temporary = path.with_extension(format!("{pid}.{timestamp}.tmp"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    if let Err(error) = writeln!(file, "{pid}").and_then(|()| fs::rename(&temporary, path)) {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().ok_or(USAGE)?;
    let mode = parse_mode(args.next().as_deref())?;
    if args.next().is_some() {
        return Err(USAGE.into());
    }
    let config = Config::load(Path::new(&path))?;
    if mode == Mode::CheckDisplay {
        config.check_display().await?;
        println!("configured display UUID and interface IPv4 address match");
        return Ok(());
    }
    let tls = tls(&config)?;
    check_executable(&config.display_probe_executable)
        .map_err(|error| format!("display_probe_executable: {error}"))?;
    for route in &config.routes {
        check_executable(&route.executable)
            .map_err(|error| format!("route {}: {error}", route.path))?;
    }
    if mode == Mode::CheckConfig {
        println!("configuration is valid");
        return Ok(());
    }
    let address = SocketAddrV4::new(config.bind_ip, config.port);
    let app = Arc::new(App::new(config));
    if let Some(path) = std::env::var_os("DDCD_READY_FILE") {
        let path = Path::new(&path);
        publish_startup(path)
            .map_err(|error| format!("cannot publish startup to {}: {error}", path.display()))?;
    }
    run(app, tls, address).await
}

async fn run(app: Arc<App>, tls: TlsAcceptor, address: SocketAddrV4) -> ! {
    let router = app.router();
    loop {
        if app.display_gate_open().await {
            match TcpListener::bind(address).await {
                Ok(listener) => {
                    eprintln!("display and interface matched; listening on {address}");
                    serve(listener, app.clone(), tls.clone(), router.clone()).await;
                }
                Err(error) => eprintln!("cannot bind {address}: {error}"),
            }
        }
        time::sleep(Duration::from_secs(2)).await;
    }
}

#[cfg(test)]
mod tests;
