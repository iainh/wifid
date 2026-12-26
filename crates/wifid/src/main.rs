//! wifid: a small network manager for systemd systems.

mod config;
mod dbus;
mod dhcp;
mod ipc;
mod log;
mod logind;
mod manager;
mod netlink;
mod nm;
mod packet;
mod profiles;
mod resolved;
mod rfkill;
mod sd;
mod secrets;
mod wifi;

use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UnixListener;
use tokio::sync::{mpsc, watch};

struct Args {
    socket: PathBuf,
    state_dir: PathBuf,
    config: PathBuf,
    /// Start even when another network manager is running.
    force: bool,
}

const USAGE: &str = "usage: wifid [--socket PATH] [--state-dir DIR] [--config FILE] [--force]";

fn args() -> Args {
    let mut a = Args {
        socket: wifid_proto::DEFAULT_SOCKET.into(),
        state_dir: std::env::var_os("STATE_DIRECTORY").map(PathBuf::from).unwrap_or_else(|| "/var/lib/wifid".into()),
        config: "/etc/wifid/wifid.toml".into(),
        force: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().unwrap_or_else(|| exit(&format!("{arg} needs a value")));
        match arg.as_str() {
            "--socket" => a.socket = value().into(),
            "--state-dir" => a.state_dir = value().into(),
            "--config" => a.config = value().into(),
            "--force" => a.force = true,
            "--version" => {
                println!("wifid {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            _ => exit(&format!("unknown argument {arg}\n{USAGE}")),
        }
    }
    a
}

/// Names (as in /proc/PID/comm, cut at 15 bytes) of daemons that manage
/// the same links. Running beside one tears down the user's connection.
const RIVALS: [&str; 4] = ["NetworkManager", "iwd", "wpa_supplicant", "systemd-network"];

fn running_rival() -> Option<String> {
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let comm = std::fs::read_to_string(e.path().join("comm")).ok()?;
        let comm = comm.trim_end();
        RIVALS.contains(&comm).then(|| comm.to_string())
    })
}

fn exit(msg: &str) -> ! {
    eprintln!("wifid: {msg}");
    std::process::exit(2)
}

fn listener(path: &std::path::Path) -> std::io::Result<UnixListener> {
    if let Some(fd) = sd::listen_fd() {
        let std = std::os::unix::net::UnixListener::from(fd);
        std.set_nonblocking(true)?;
        return UnixListener::from_std(std);
    }
    log::info!("listening on {}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    }
    let _ = std::fs::remove_file(path);
    let l = UnixListener::bind(path)?;
    // Everyone may connect; each call checks the caller's credentials.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(l)
}

fn main() {
    log::init();
    let args = args();
    if !args.force
        && let Some(rival) = running_rival() {
            exit(&format!("{rival} is running and manages the same links; stop it first, or pass --force"));
        }
    let cfg = config::load(&args.config);
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
    if let Err(e) = rt.block_on(run(args, cfg)) {
        log::error!("{e}");
        std::process::exit(1);
    }
}

async fn run(args: Args, cfg: config::Config) -> std::io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&args.state_dir)?;
    let vault = secrets::Vault::open(&args.state_dir).await;
    let store = profiles::Store::load(&args.state_dir, vault)?;
    let admin_gid = ipc::group_id(&cfg.admin_group);
    if admin_gid.is_none() {
        log::warn!("admin group {:?} not found; only root may change settings", cfg.admin_group);
    }
    let (tx, rx) = mpsc::unbounded_channel();
    let (state_tx, state_rx) = watch::channel(Arc::new(wifid_proto::State::default()));
    let manager = manager::Manager::new(cfg, store, tx.clone(), state_tx).await?;

    resolved::check_resolv_conf();
    let listener = listener(&args.socket)?;
    let ctx = Arc::new(ipc::Ctx { tx: tx.clone(), state: state_rx.clone(), admin_gid });
    tokio::spawn(ipc::serve(listener, ctx));
    tokio::spawn(nm::serve(state_rx));

    let shutdown = tx.clone();
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else { return };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        let _ = shutdown.send(manager::Input::Shutdown);
    });

    log::info!("wifid {} ready", env!("CARGO_PKG_VERSION"));
    sd::notify("READY=1");
    manager.run(rx).await;
    Ok(())
}
