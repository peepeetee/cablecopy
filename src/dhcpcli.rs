// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy web --dhcp`: starts the part that needs an administrator
//! ([`cablecopy::cabledhcp`]) as a second process and says what it does.

use crate::logln;
use crate::setup::{applescript_quote, ps_quote, sh_quote};
use anyhow::{anyhow, bail, Context, Result};
use cablecopy::cabledhcp::{self, Status};
use cablecopy::dhcp::{self, HOST_IPS};
use cablecopy::util::random_bytes;
use std::io::{BufRead, BufReader, IsTerminal};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// What the user asked for with `--dhcp`.
#[derive(Default)]
pub struct Wish {
    pub address: Option<Ipv4Addr>,
    pub ports: Vec<String>,
}

#[derive(clap::Args)]
pub struct HelperArgs {
    #[arg(long)]
    parent: SocketAddr,
    #[arg(long)]
    token: String,
    #[arg(long)]
    address: Option<Ipv4Addr>,
    #[arg(long)]
    port: Vec<String>,
}

/// The elevated process.
pub fn run_helper(a: HelperArgs) -> Result<()> {
    if cfg!(windows) {
        // Of a run that was killed.
        let _ = crate::setup::run_powershell(&close_script());
    }
    let r = cabledhcp::run(a.parent, &a.token, a.address, &a.port, |port| {
        if cfg!(windows) {
            let exe = std::env::current_exe().unwrap_or_default();
            let script = open_script(&exe.display().to_string(), port, a.address);
            let _ = crate::setup::run_powershell(&script);
        }
    });
    if cfg!(windows) {
        let _ = crate::setup::run_powershell(&close_script());
    }
    Ok(r?)
}

fn close_script() -> String {
    format!(
        "Remove-NetFirewallRule -DisplayName {} -ErrorAction SilentlyContinue\n",
        ps_quote(crate::setup::RULE_DHCP)
    )
}

/// PowerShell: let the cable in while sharing. Only this program, on this
/// port; DHCP questions come from computers that have no address yet, the
/// rest only from those with one of ours.
fn open_script(exe: &str, port: &str, chose: Option<Ipv4Addr>) -> String {
    let mut remote: Vec<String> = crate::setup::REMOTE_SCOPE
        .split(',')
        .map(ps_quote)
        .collect();
    if let Some(ip) = chose {
        let net = Ipv4Addr::from(u32::from(ip) & !3);
        remote.push(ps_quote(&format!("{net}/{}", dhcp::PREFIX)));
    }
    let rule = |proto: &str, ports: &str, from: &str| {
        format!(
            "New-NetFirewallRule -DisplayName {} -Description 'cablecopy web --dhcp, while it runs' \
             -Direction Inbound -Action Allow -Protocol {proto} -LocalPort {ports} -Program {} \
             -InterfaceAlias {} -RemoteAddress {from} -Profile Any | Out-Null\n",
            ps_quote(crate::setup::RULE_DHCP),
            ps_quote(exe),
            ps_quote(port),
        )
    };
    rule("UDP", "67,68", "Any")
        + &rule("UDP", &cabledhcp::CHECK_PORT.to_string(), &remote.join(","))
        + &rule("TCP", "Any", &remote.join(","))
}

/// Start this program again with administrator rights, and return without
/// waiting for it to end. The error says when that was refused.
/// `app`: from the app, where nobody looks at the terminal.
fn launch(args: &[String], app: bool) -> Result<()> {
    let exe = std::env::current_exe()?.display().to_string();
    if cfg!(windows) {
        let list = args
            .iter()
            .map(|a| format!("\"{a}\""))
            .collect::<Vec<_>>()
            .join(" ");
        println!("asking Windows for administrator rights (UAC prompt), to set up the port...");
        crate::setup::run_powershell(&format!(
            "try {{ Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -WindowStyle Hidden -ErrorAction Stop }} \
             catch {{ Write-Output $_.Exception.Message; exit 1 }}",
            ps_quote(&exe),
            ps_quote(&list)
        ))
        .map_err(|e| {
            // The last line is what Windows said.
            let e = e.to_string();
            let why = e.lines().map(str::trim).rfind(|l| !l.is_empty());
            anyhow!(
                "the administrator prompt was declined or did not work: {}",
                why.unwrap_or_default()
            )
        })?;
        return Ok(());
    }
    let line = std::iter::once(&exe)
        .chain(args)
        .map(|a| sh_quote(a))
        .collect::<Vec<_>>()
        .join(" ");
    // In the background, so that the prompt's program ends at once and
    // neither Ctrl-C nor a closed terminal reaches the helper through it.
    let line = format!("{line} </dev/null >/dev/null 2>&1 &");
    let graphical =
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    let pkexec = graphical && crate::setup::have("pkexec");
    let terminal = crate::setup::have("sudo") && std::io::stdin().is_terminal();
    let (prog, args): (&str, Vec<String>) = if crate::setup::unsafe_geteuid() == 0 {
        ("sh", vec!["-c".into(), line])
    } else if cfg!(target_os = "macos") {
        println!("asking macOS for administrator rights (password dialog), to set up the port...");
        let script = format!(
            "do shell script {} with administrator privileges with prompt {}",
            applescript_quote(&line),
            applescript_quote(
                "cablecopy needs to set up the network port that connects the two computers."
            )
        );
        ("osascript", vec!["-e".into(), script])
    } else if terminal && !(app && pkexec) {
        println!("asking for administrator rights (sudo), to set up the port...");
        ("sudo", vec!["sh".into(), "-c".into(), line])
    } else if pkexec {
        println!("asking for administrator rights (pkexec), to set up the port...");
        ("pkexec", vec!["sh".into(), "-c".into(), line])
    } else {
        bail!("--dhcp needs administrator rights: run cablecopy as root");
    };
    let st = Command::new(prog)
        .args(&args)
        .status()
        .with_context(|| format!("run {prog}"))?;
    if !st.success() {
        bail!("the administrator prompt was declined; nothing was changed");
    }
    Ok(())
}

/// The connection from the helper we started: the one that knows the token.
fn accept(ln: &TcpListener, token: &str, wait: Duration) -> Result<BufReader<TcpStream>> {
    ln.set_nonblocking(true)?;
    let until = Instant::now() + wait;
    while Instant::now() < until {
        let Ok((s, _)) = ln.accept() else {
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        // The helper ends when this closes, not when a program we start does.
        cablecopy::connect::keep_from_children(&s);
        s.set_nonblocking(false)?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut r = BufReader::new(s);
        let mut line = String::new();
        if r.read_line(&mut line).is_ok() && line.trim_end() == token {
            r.get_ref().set_read_timeout(None)?;
            return Ok(r);
        }
    }
    bail!("the part of cablecopy that sets up the port did not start")
}

/// One sentence for each thing that happens. `first`: the instructions that
/// follow will show the address.
fn describe(s: &Status, wish: Option<Ipv4Addr>) -> String {
    match s {
        Status::NoLink => {
            "dhcp: no cable is plugged into a free network port yet; waiting".to_string()
        }
        Status::Host { ip, port } => {
            // Taken by another cable or by a network.
            let usual = wish.unwrap_or(HOST_IPS[0]);
            let why = if *ip == usual {
                String::new()
            } else {
                format!(" (the range of {usual} is in use on this computer)")
            };
            format!(
                "dhcp: this computer is {ip} on \"{port}\"{why}; the other one gets its address from here"
            )
        }
        Status::Client { ip, port } => format!(
            "dhcp: the other computer runs cablecopy web --dhcp too and gave this one {ip} on \"{port}\""
        ),
        Status::Looking { ports } => format!("dhcp: looking at \"{}\"", ports.join("\", \"")),
        Status::Leased { ip, port, name } => {
            let name = name.as_ref().map_or(String::new(), |n| format!(" ({n})"));
            format!("dhcp: the other computer is connected as {ip} on \"{port}\"{name}")
        }
        Status::Network { port, why } => format!(
            "dhcp: \"{port}\" is not a cable between two computers: {why}. No addresses are given \
             out there. If that is wrong, unplug the cable and plug it in again"
        ),
        Status::NoAddress {
            port,
            chose: Some(ip),
        } => format!("dhcp: not used on \"{port}\": {ip} clashes with a network this computer uses"),
        Status::NoAddress { port, chose: None } => {
            let [a, b, c] = HOST_IPS;
            format!(
                "dhcp: not used on \"{port}\", because {a}, {b} and {c} all clash with networks this computer uses. \
                 The 169.254 address works without it (it can take a minute to appear); or choose an \
                 address with --dhcp=ADDRESS"
            )
        }
        Status::PortFailed { port, why } => format!("dhcp: not used on \"{port}\": {why}"),
        Status::Failed { why } => format!("dhcp: stopped: {why}"),
    }
}

/// Start the helper and wait for it: a [`Status`] on each line it sends. It
/// gives out addresses until the connection is closed.
pub fn connect(wish: &Wish, app: bool) -> Result<BufReader<TcpStream>> {
    let ln = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let token: String = random_bytes::<16>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut args = vec![
        "dhcp-helper".to_string(),
        "--parent".into(),
        ln.local_addr()?.to_string(),
        "--token".into(),
        token.clone(),
    ];
    if let Some(ip) = wish.address {
        args.extend(["--address".into(), ip.to_string()]);
    }
    for p in &wish.ports {
        args.extend(["--port".into(), p.clone()]);
    }
    launch(&args, app)?;
    accept(&ln, &token, Duration::from_secs(20))
}

/// Start giving out addresses. Returns once it is clear how that went (or
/// that there is no cable yet); later changes are logged. False: it is not
/// running, and `web` goes on with 169.254 addresses. `connected` hears of
/// each computer that took an address: the port, the address, its name.
pub fn start(
    wish: Wish,
    connected: impl Fn(&str, Ipv4Addr, Option<&str>) + Send + 'static,
) -> Result<bool> {
    let mut r = connect(&wish, false)?;
    let (tx, rx) = mpsc::channel::<Status>();
    let chose = wish.address;
    std::thread::spawn(move || {
        let mut line = String::new();
        let mut failed = false;
        while r.read_line(&mut line).is_ok_and(|n| n > 0) {
            if let Ok(s) = serde_json::from_str::<Status>(&line) {
                failed = matches!(s, Status::Failed { .. });
                if let Status::Leased { ip, port, name } = &s {
                    connected(port, *ip, name.as_deref());
                }
                // While `start` waits it does the talking.
                if let Err(mpsc::SendError(s)) = tx.send(s) {
                    if !matches!(s, Status::Looking { .. }) {
                        logln(describe(&s, chose));
                    }
                }
            }
            line.clear();
        }
        if !failed {
            logln(
                "dhcp: stopped unexpectedly; start cablecopy web --dhcp again to give out addresses \
                 and to put the port in order"
                    .into(),
            );
        }
    });
    // Ports that have not said how it went, and whether it went well on any.
    let mut left: Vec<String> = Vec::new();
    let mut works = false;
    // Looking for another DHCP server takes a few seconds.
    let until = Instant::now() + Duration::from_secs(40);
    loop {
        match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(s) => {
                if let Status::NoAddress {
                    chose: Some(ip), ..
                } = &s
                {
                    bail!("{ip} clashes with a network this computer uses; choose another address");
                }
                let text = describe(&s, chose);
                if let Status::Failed { .. } = s {
                    bail!("{text}");
                }
                if let Status::Looking { ports } = s {
                    left.extend(ports);
                    continue;
                }
                logln(text);
                let port = match s {
                    Status::NoLink => return Ok(true),
                    Status::Host { port, .. } | Status::Client { port, .. } => {
                        works = true;
                        port
                    }
                    Status::NoAddress { port, .. } | Status::PortFailed { port, .. } => port,
                    // It is looked at again when the cable is plugged in anew.
                    Status::Network { port, .. } => {
                        works = true;
                        port
                    }
                    _ => continue,
                };
                left.retain(|p| *p != port);
                if left.is_empty() {
                    return Ok(works);
                }
            }
            Err(_) => return Ok(true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_is_open_only_for_the_cable() {
        let s = open_script("C:\\c'c\\cablecopy.exe", "Ethernet 3", None);
        let rules: Vec<&str> = s
            .lines()
            .filter(|l| l.starts_with("New-NetFirewallRule"))
            .collect();
        assert_eq!(rules.len(), 3);
        for r in &rules {
            assert!(r.contains("-DisplayName 'cablecopy-dhcp' "), "{r}");
            assert!(r.contains("-Program 'C:\\c''c\\cablecopy.exe' "), "{r}");
            assert!(r.contains("-InterfaceAlias 'Ethernet 3' "), "{r}");
            assert_eq!(
                r.contains("-RemoteAddress Any"),
                r.contains("-LocalPort 67,68 "),
                "{r}"
            );
        }
        // The rules of the first cable stay when a second one is added.
        assert!(!s.contains("Remove-"));
        assert!(close_script().starts_with("Remove-NetFirewallRule -DisplayName 'cablecopy-dhcp'"));
        let s = open_script("c.exe", "E", Some("192.168.5.2".parse().unwrap()));
        assert!(s.contains("'192.168.5.0/30'"));
    }

    #[test]
    fn an_unusual_address_is_explained() {
        let at = |ip: &str| Status::Host {
            ip: ip.parse().unwrap(),
            port: "Ethernet".into(),
        };
        assert!(!describe(&at("192.168.67.1"), None).contains("in use"));
        assert!(describe(&at("10.67.67.1"), None).contains("192.168.67.1 is in use"));
        let own = "192.168.5.1".parse().ok();
        assert!(!describe(&at("192.168.5.1"), own).contains("in use"));
    }

    #[test]
    fn only_the_helper_we_started_is_heard() {
        use std::io::Write;
        let ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = ln.local_addr().unwrap();
        std::thread::spawn(move || {
            for t in ["wrong\nx\n", "right\nhello\n"] {
                let mut s = TcpStream::connect(to).unwrap();
                s.write_all(t.as_bytes()).unwrap();
            }
        });
        let mut r = accept(&ln, "right", Duration::from_secs(10)).unwrap();
        let mut line = String::new();
        r.read_line(&mut line).unwrap();
        assert_eq!(line, "hello\n");
    }
}
