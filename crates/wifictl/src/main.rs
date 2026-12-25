//! wifictl: command-line client for wifid.

use serde_json::{Value, json};
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;
use wifid_proto::{CallError, Client, DeviceState, Error, Security, State};

const USAGE: &str = "\
usage: wifictl [--socket PATH] COMMAND

  status                     devices and their connections (default)
  networks [DEVICE]          Wi-Fi networks in range, after a fresh scan
  connect SSID [-p PASS] [--hidden] [--device DEV]
                             connect, prompting for a passphrase if needed
  up PROFILE [DEVICE]        activate a saved profile
  down DEVICE                disconnect and stop autoconnecting
  profiles                   saved profiles
  forget PROFILE             delete a profile
  radio on|off               enable or disable Wi-Fi
  monitor                    print the state as JSON on every change
  json                       print the state as JSON";

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut socket = wifid_proto::DEFAULT_SOCKET.to_string();
    if args.first().map(String::as_str) == Some("--socket") && args.len() > 1 {
        socket = args.remove(1);
        args.remove(0);
    }
    if matches!(args.first().map(String::as_str), Some("-h" | "--help" | "help")) {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let mut client = match Client::connect(&socket) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("wifictl: cannot reach wifid at {socket}: {e}");
            return ExitCode::FAILURE;
        }
    };
    match run(&mut client, &args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wifictl: {e}");
            ExitCode::FAILURE
        }
    }
}

fn state(c: &mut Client) -> Result<State, CallError> {
    #[derive(serde::Deserialize)]
    struct R {
        state: State,
    }
    Ok(c.call::<R>("io.wifid.GetState", Value::Null)?.state)
}

fn call(c: &mut Client, method: &str, params: Value) -> Result<Value, CallError> {
    c.call::<Value>(method, params)
}

fn usage() -> CallError {
    CallError::Remote(Error::InvalidArgument { field: "arguments".into(), reason: format!("\n{USAGE}") })
}

fn run(c: &mut Client, args: &[String]) -> Result<(), CallError> {
    let arg = |i: usize| args.get(i).map(String::as_str);
    match arg(0).unwrap_or("status") {
        "status" => print_status(&state(c)?),
        "networks" | "wifi" => {
            let device = arg(1);
            if let Err(e) = call(c, "io.wifid.Scan", json!({ "device": device })) {
                eprintln!("wifictl: scan failed ({e}); showing cached results");
            }
            print_networks(&state(c)?, device);
        }
        "connect" => {
            let ssid = arg(1).ok_or_else(usage)?.to_string();
            let (mut pass, mut hidden, mut device) = (None, false, None);
            let mut i = 2;
            while let Some(a) = arg(i) {
                match a {
                    "-p" | "--passphrase" => {
                        pass = Some(arg(i + 1).ok_or_else(usage)?.to_string());
                        i += 1;
                    }
                    "--hidden" => hidden = true,
                    "--device" => {
                        device = Some(arg(i + 1).ok_or_else(usage)?.to_string());
                        i += 1;
                    }
                    _ => return Err(usage()),
                }
                i += 1;
            }
            let mut params = json!({ "ssid": ssid, "passphrase": pass, "hidden": hidden, "device": device });
            let r = match call(c, "io.wifid.Connect", params.clone()) {
                Err(CallError::Remote(Error::SecretRequired { .. })) if std::io::stdin().is_terminal() => {
                    params["passphrase"] = json!(read_secret(&format!("Passphrase for {ssid}: "))?);
                    call(c, "io.wifid.Connect", params)?
                }
                r => r?,
            };
            println!("connected to {ssid} (profile {})", r["profile"].as_str().unwrap_or("?"));
        }
        "up" => {
            let profile = arg(1).ok_or_else(usage)?;
            call(c, "io.wifid.Activate", json!({ "profile": profile, "device": arg(2) }))?;
            println!("activated {profile}");
        }
        "down" => {
            call(c, "io.wifid.Disconnect", json!({ "device": arg(1).ok_or_else(usage)? }))?;
        }
        "profiles" => {
            let s = state(c)?;
            println!("{:<24} {:<9} {:<6} {:<5} SSID", "PROFILE", "KIND", "AUTO", "PRIO");
            for p in &s.profiles {
                let kind = serde_json::to_value(p.kind).unwrap();
                println!(
                    "{:<24} {:<9} {:<6} {:<5} {}",
                    p.id,
                    kind.as_str().unwrap_or(""),
                    if p.autoconnect { "yes" } else { "no" },
                    p.priority,
                    p.ssid.as_deref().unwrap_or("")
                );
            }
        }
        "forget" => {
            call(c, "io.wifid.DeleteProfile", json!({ "id": arg(1).ok_or_else(usage)? }))?;
        }
        "radio" => {
            let enabled = match arg(1) {
                Some("on") => true,
                Some("off") => false,
                _ => return Err(usage()),
            };
            call(c, "io.wifid.SetWifiEnabled", json!({ "enabled": enabled }))?;
        }
        "monitor" => c.call_more("io.wifid.Monitor", Value::Null, |v| {
            println!("{}", v["state"]);
            std::io::stdout().flush().is_ok()
        })?,
        "json" => println!("{}", serde_json::to_string_pretty(&state(c)?).unwrap()),
        _ => return Err(usage()),
    }
    Ok(())
}

fn state_name(s: DeviceState) -> String {
    serde_json::to_value(s).unwrap().as_str().unwrap_or("").to_string()
}

fn print_status(s: &State) {
    println!("Wi-Fi: {}", if s.wifi_enabled { "enabled" } else { "disabled" });
    if s.devices.is_empty() {
        println!("no managed devices");
    }
    for d in &s.devices {
        let mut line = format!("{:<10} {:<14}", d.name, state_name(d.state));
        if let Some(p) = &d.profile {
            line += &format!(" {p}");
        }
        if let Some(sig) = d.signal {
            line += &format!(" ({sig}%)");
        }
        if let Some(ip) = &d.ipv4 {
            line += &format!("  {}", ip.addresses.join(" "));
            if let Some(g) = &ip.gateway {
                line += &format!(" via {g}");
            }
        }
        if let Some(r) = &d.reason {
            line += &format!("  [{r}]");
        }
        println!("{line}");
    }
}

fn security_name(s: Security) -> &'static str {
    match s {
        Security::Open => "open",
        Security::Wpa2Personal => "WPA2",
        Security::Wpa3Personal => "WPA3",
        Security::Wpa2Wpa3Personal => "WPA2/3",
        Security::Enterprise => "802.1X",
        Security::Wep => "WEP",
        Security::Unsupported => "other",
    }
}

fn print_networks(s: &State, device: Option<&str>) {
    println!("  {:<32} {:>4} {:<7} {:>5}  SAVED", "SSID", "SIG", "SEC", "MHz");
    for n in s.networks.iter().filter(|n| device.is_none_or(|d| d == n.device)) {
        println!(
            "{} {:<32} {:>3}% {:<7} {:>5}  {}",
            if n.connected { "*" } else { " " },
            n.ssid,
            n.signal,
            security_name(n.security),
            n.frequency,
            if n.known { "yes" } else { "" }
        );
    }
}

/// Reads a line from the terminal with echo off.
fn read_secret(prompt: &str) -> Result<String, CallError> {
    eprint!("{prompt}");
    let fd = 0;
    // SAFETY: termios calls on stdin with a valid struct.
    let saved = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut t) != 0 {
            None
        } else {
            let saved = t;
            t.c_lflag &= !libc::ECHO;
            libc::tcsetattr(fd, libc::TCSANOW, &t);
            Some(saved)
        }
    };
    let mut line = String::new();
    let r = std::io::stdin().lock().read_line(&mut line);
    if let Some(t) = saved {
        // SAFETY: restoring the attributes read above.
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &t) };
    }
    eprintln!();
    r?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}
