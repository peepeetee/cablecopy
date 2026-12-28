// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy setup`: configures the OS for cablecopy with a single admin approval.
//!
//! Windows: shows a UAC prompt, then adds inbound firewall rules for TCP
//! (transfers), UDP (discovery) and TCP for `cablecopy web` limited to link-local peers
//! (169.254.0.0/16, fe80::/10) and the addresses of `web --dhcp`, and marks the USB4/Thunderbolt network as
//! Private. macOS: checks the application firewall and the Thunderbolt Bridge
//! service, and fixes them through the standard admin password dialog only if
//! needed.

use anyhow::{bail, Result};
use std::process::Command;

/// What the firewall rules are limited to: the link-local ranges and the
/// few addresses that `web --dhcp` gives out ([`cablecopy::dhcp::host_ips`]).
pub const REMOTE_SCOPE: &str =
    "169.254.0.0/16,fe80::/10,192.168.67.0/27,172.16.67.0/27,10.67.67.0/27";
/// Made by `web --dhcp` while it runs; removed by it, or here if it was
/// killed.
pub const RULE_DHCP: &str = "cablecopy-dhcp";
pub const RULE_TCP: &str = "cablecopy";
pub const RULE_UDP: &str = "cablecopy-discovery";
pub const RULE_WEB: &str = "cablecopy-web";
/// Port 80 for the share page, for this program only: other web servers on
/// the machine stay as closed as they were.
pub const RULE_WEB80: &str = "cablecopy-web-80";
/// Any port for this program: one chosen for the share page is not known
/// here.
pub const RULE_WEB_ANY: &str = "cablecopy-web-any-port";
/// Rules made by `setup` under the former names, usb4xfer and tbxfer: replaced by the
/// rules above when `setup` runs, removed by `setup --undo`.
pub const OLD_RULES: [&str; 6] = [
    "usb4xfer",
    "usb4xfer-discovery",
    "usb4xfer-web",
    "tbxfer",
    "tbxfer-discovery",
    "tbxfer-web",
];

pub struct Opts {
    pub undo: bool,
    pub dry_run: bool,
    pub port: u16,
    /// Thunderbolt Bridge MTU to set on macOS (None: leave it).
    pub mtu: Option<u32>,
    /// Set when we relaunched ourselves elevated (Windows); the result is
    /// written to this log file for the non-elevated parent to print.
    pub elevated_log: Option<String>,
    /// Windows: do not lower the USB4 adapter's interface metric.
    pub keep_metric: bool,
}

/// Quote a string for a PowerShell single-quoted literal.
pub fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Quote a string for an AppleScript string literal.
pub fn applescript_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Quote a string for /bin/sh.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Whether an address without a port works: Windows needs the rule that
/// `setup` adds for port 80 (and this program's path). Elsewhere binding
/// the port is the only question.
pub fn short_port_allowed() -> bool {
    if !cfg!(windows) {
        return true;
    }
    std::env::current_exe().is_ok_and(|exe| rule_has(RULE_WEB80, &exe.display().to_string()))
}

/// Whether the firewall rule `name` exists and shows `value`.
fn rule_has(name: &str, value: &str) -> bool {
    let name = format!("name={name}");
    Command::new("netsh")
        .args(["advfirewall", "firewall", "show", "rule", &name, "verbose"])
        .output()
        .is_ok_and(|o| {
            // Labels are translated, values are not.
            String::from_utf8_lossy(&o.stdout)
                .to_lowercase()
                .contains(&value.to_lowercase())
        })
}

/// `46704-46713`, as firewall rules have it.
pub fn web_ports() -> String {
    let p = cablecopy::web::WEB_PORTS;
    format!("{}-{}", p.start(), p.end())
}

/// The command to run when the Windows firewall may block a share page on
/// `port`: `setup` was not run since it allows more than 46704, or by
/// another copy of the program.
pub fn port_needs_setup(port: u16) -> Option<String> {
    if !cfg!(windows) || port == cablecopy::web::WEB_PORT {
        return None;
    }
    let exe = std::env::current_exe().ok()?.display().to_string();
    let ok = (cablecopy::web::WEB_PORTS.contains(&port) && rule_has(RULE_WEB, &web_ports()))
        || rule_has(RULE_WEB_ANY, &exe);
    (!ok).then(|| format!("& {} setup", ps_quote(&exe)))
}

/// The PowerShell script that does the Windows work (run elevated).
/// `metric_ifs`: USB4 interfaces whose IPv4 interface metric is set to 1
/// because another interface (Tailscale, a VPN) claims 169.254.0.0/16 with
/// a better metric, which keeps browsers and other programs that cannot pin
/// their sockets from reaching the peer.
pub fn windows_script(port: u16, exe: &str, undo: bool, metric_ifs: &[u32]) -> String {
    let udp = crate::discovery_port(port);
    let mut s = String::from("$ErrorActionPreference = 'Continue'\n");
    for r in [
        RULE_TCP,
        RULE_UDP,
        RULE_WEB,
        RULE_WEB80,
        RULE_WEB_ANY,
        RULE_DHCP,
    ]
    .iter()
    .chain(&OLD_RULES)
    {
        s += &format!(
            "Remove-NetFirewallRule -DisplayName {} -ErrorAction SilentlyContinue\n",
            ps_quote(r)
        );
    }
    if undo {
        s += "Write-Output 'removed firewall rules cablecopy, cablecopy-discovery, cablecopy-web, cablecopy-web-80, cablecopy-web-any-port (and those of the former names usb4xfer and tbxfer)'\n";
        s += "foreach ($x in (Get-NetAdapter)) {\n\
                $i = Get-NetIPInterface -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue\n\
                if ($x.InterfaceDescription -notmatch 'USB4|Thunderbolt' -and -not ($i.InterfaceMetric -eq 1 -and $x.MediaType -eq '802.3')) { continue }\n\
                if ($i -and $i.AutomaticMetric -ne 'Enabled') {\n\
                  Set-NetIPInterface -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled\n\
                  Write-Output (\"restored the automatic IPv4 interface metric of '\" + $x.Name + \"'\")\n\
                }\n\
                $r = @(Get-NetRoute -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue | Where-Object { $_.RouteMetric -eq 0 })\n\
                if ($r.Count -gt 0) { $r | Set-NetRoute -RouteMetric 256 -ErrorAction SilentlyContinue; Write-Output 'restored the 169.254.0.0/16 route metric (256)' }\n\
              }\n";
        s += "Write-Output 'note: the USB4 network profile was left as is (Set-NetConnectionProfile -NetworkCategory Public to revert)'\n";
        return s;
    }
    // Windows makes these when its question about a program is closed or not
    // seen, and they win over every rule that allows.
    s += &format!(
        "Get-NetFirewallRule -Direction Inbound -Action Block -ErrorAction SilentlyContinue | Where-Object {{\n\
           [Environment]::ExpandEnvironmentVariables(($_ | Get-NetFirewallApplicationFilter).Program) -eq {}\n\
         }} | ForEach-Object {{\n\
           $_ | Remove-NetFirewallRule\n\
           Write-Output (\"removed firewall rule '\" + $_.DisplayName + \"', which blocked this program\")\n\
         }}\n",
        ps_quote(exe)
    );
    let remote = REMOTE_SCOPE
        .split(',')
        .map(ps_quote)
        .collect::<Vec<_>>()
        .join(",");
    s += &format!(
        "New-NetFirewallRule -DisplayName {tcp} -Description 'cablecopy file transfer over Thunderbolt/USB4' \
         -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port} -RemoteAddress {remote} -Profile Any | Out-Null\n\
         Write-Output 'added firewall rule {tcpn}: inbound TCP {port} from the other end of a cable'\n\
         New-NetFirewallRule -DisplayName {udpr} -Description 'cablecopy peer discovery' \
         -Direction Inbound -Action Allow -Protocol UDP -LocalPort {udp} -RemoteAddress {remote} -Profile Any | Out-Null\n\
         Write-Output 'added firewall rule {udpn}: inbound UDP {udp} from the other end of a cable'\n\
         New-NetFirewallRule -DisplayName {webr} -Description 'cablecopy web: browser downloads over Thunderbolt/USB4' \
         -Direction Inbound -Action Allow -Protocol TCP -LocalPort {web} -RemoteAddress {remote} -Profile Any | Out-Null\n\
         Write-Output 'added firewall rule {webn}: inbound TCP {web} (cablecopy web) from the other end of a cable'\n\
         New-NetFirewallRule -DisplayName {web80r} -Description 'cablecopy web: address without a port' \
         -Direction Inbound -Action Allow -Protocol TCP -LocalPort {web80} -Program {exe} -RemoteAddress {remote} -Profile Any | Out-Null\n\
         Write-Output 'added firewall rule {web80n}: inbound TCP {web80} (cablecopy web, this program only) from the other end of a cable'\n\
         New-NetFirewallRule -DisplayName {anyr} -Description 'cablecopy web: a port you choose' \
         -Direction Inbound -Action Allow -Protocol TCP -LocalPort Any -Program {exe} -RemoteAddress {remote} -Profile Any | Out-Null\n\
         Write-Output 'added firewall rule {anyn}: inbound TCP on any port (this program only) from the other end of a cable'\n",
        anyr = ps_quote(RULE_WEB_ANY),
        anyn = RULE_WEB_ANY,
        web80 = cablecopy::web::SHORT_PORT,
        web80r = ps_quote(RULE_WEB80),
        web80n = RULE_WEB80,
        exe = ps_quote(exe),
        web = web_ports(),
        webr = ps_quote(RULE_WEB),
        webn = RULE_WEB,
        tcp = ps_quote(RULE_TCP),
        tcpn = RULE_TCP,
        udpr = ps_quote(RULE_UDP),
        udpn = RULE_UDP,
    );
    s += "$a = Get-NetAdapter | Where-Object { $_.InterfaceDescription -match 'USB4|Thunderbolt' }\n\
          if (-not $a) { Write-Output 'no USB4/Thunderbolt network adapter found (plug the cable in and run setup again to set it to Private)' }\n\
          foreach ($x in $a) {\n\
            try {\n\
              Set-NetConnectionProfile -InterfaceIndex $x.ifIndex -NetworkCategory Private -ErrorAction Stop\n\
              Write-Output (\"set network profile of '\" + $x.Name + \"' (\" + $x.InterfaceDescription + \") to Private\")\n\
            } catch { Write-Output (\"could not set profile of '\" + $x.Name + \"': \" + $_.Exception.Message) }\n\
          }\n";
    let ours = metric_ifs
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    for i in metric_ifs {
        s += &format!(
            "try {{\n\
               Set-NetIPInterface -InterfaceIndex {i} -AddressFamily IPv4 -InterfaceMetric 1 -ErrorAction Stop\n\
               Write-Output 'set the IPv4 interface metric of the cable link (ifIndex {i}) to 1, so 169.254.x.x goes over the cable (setup --undo restores automatic)'\n\
             }} catch {{ Write-Output ('could not set the interface metric of ifIndex {i}: ' + $_.Exception.Message) }}\n\
             $r = @(Get-NetRoute -InterfaceIndex {i} -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue)\n\
             $o = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue | Where-Object {{ $_.ifIndex -notin @({ours}) }} | \
               ForEach-Object {{ $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric }})\n\
             if ($r.Count -gt 0 -and $o.Count -gt 0 -and ($r[0].RouteMetric + 1) -ge ($o | Measure-Object -Minimum).Minimum) {{\n\
               try {{\n\
                 $r | Set-NetRoute -RouteMetric 0 -ErrorAction Stop\n\
                 Write-Output 'also set the metric of its 169.254.0.0/16 route to 0 (the other route still won; setup --undo restores 256)'\n\
               }} catch {{ Write-Output ('could not set the route metric: ' + $_.Exception.Message) }}\n\
             }}\n"
        );
    }
    s
}

fn is_windows_admin() -> bool {
    Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "if (([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 0 } else { exit 1 }",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub(crate) fn run_powershell(script: &str) -> Result<String> {
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .output()?;
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    if !out.status.success() {
        bail!("PowerShell failed:\n{s}");
    }
    Ok(s)
}

fn setup_windows(o: &Opts) -> Result<()> {
    let metric_ifs = if o.undo || o.keep_metric {
        Vec::new()
    } else {
        crate::doctor::win_metric_targets()
    };
    if o.elevated_log.is_none() && !metric_ifs.is_empty() {
        println!(
            "another interface (Tailscale or a VPN?) claims 169.254.0.0/16 ahead of the cable; \
             setup will also set the cable's IPv4 interface metric to 1 so browsers and other \
             programs reach the peer over the cable (--keep-metric to leave it)"
        );
    }
    let exe = std::env::current_exe()?.display().to_string();
    let script = windows_script(o.port, &exe, o.undo, &metric_ifs);
    if o.dry_run {
        println!("would run elevated (one UAC prompt):\n{script}");
        return Ok(());
    }
    if let Some(log) = &o.elevated_log {
        // We are the elevated child: do the work, write the result for the parent.
        let r = run_powershell(&script);
        let text = match &r {
            Ok(s) => s.clone(),
            Err(e) => format!("ERROR: {e:#}"),
        };
        std::fs::write(log, text)?;
        return r.map(|_| ());
    }
    if is_windows_admin() {
        print!("{}", run_powershell(&script)?);
        return Ok(());
    }
    // Relaunch ourselves elevated: Windows shows the UAC prompt.
    let exe = std::env::current_exe()?;
    let log = std::env::temp_dir().join(format!("cablecopy-setup-{}.log", std::process::id()));
    let _ = std::fs::remove_file(&log);
    let mut args = vec![
        "setup".to_string(),
        "--port".into(),
        o.port.to_string(),
        "--elevated-log".into(),
        log.display().to_string(),
    ];
    if o.undo {
        args.push("--undo".into());
    }
    if o.keep_metric {
        args.push("--keep-metric".into());
    }
    let arglist = args
        .iter()
        .map(|a| format!("\"{a}\""))
        .collect::<Vec<_>>()
        .join(" ");
    let launcher = format!(
        "try {{ $p = Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode }} \
         catch {{ Write-Output $_.Exception.Message; exit 1223 }}",
        ps_quote(&exe.display().to_string()),
        ps_quote(&arglist)
    );
    println!("asking Windows for administrator rights (UAC prompt)...");
    let out = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &launcher,
        ])
        .output()?;
    let result = std::fs::read_to_string(&log).unwrap_or_default();
    let _ = std::fs::remove_file(&log);
    print!("{result}");
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stdout);
        if out.status.code() == Some(1223) || msg.contains("canceled") || msg.contains("cancelled")
        {
            bail!("the administrator prompt was declined; nothing was changed");
        }
        bail!(
            "elevated setup failed: {}{}",
            msg.trim(),
            if result.is_empty() {
                ""
            } else {
                " (see output above)"
            }
        );
    }
    Ok(())
}

/// macOS default MTU, restored by `setup --undo`.
pub const MAC_DEFAULT_MTU: u32 = 1500;
/// What `networksetup -listValidMTURange` reports for the Thunderbolt Bridge.
pub const MAC_MTU_RANGE: (u32, u32) = (1280, 65518);
/// Largest MTU tested against a Windows USB4 peer.
pub const TESTED_MTU: u32 = 9000;

/// Parse `networksetup -getMTU`: "Active MTU: 9000 (Current Setting: 9000)"
/// into (active, configured).
pub fn parse_get_mtu(s: &str) -> Option<(u32, u32)> {
    let num_after = |key: &str| -> Option<u32> {
        let i = s.find(key)? + key.len();
        let digits: String = s[i..]
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    };
    let active = num_after("Active MTU:")?;
    Some((active, num_after("Current Setting:").unwrap_or(active)))
}

/// Parse "Valid MTU Range: 1280-65518".
pub fn parse_mtu_range(s: &str) -> Option<(u32, u32)> {
    let r = s.split_once("Range:")?.1.trim();
    let (a, b) = r.split_once('-')?;
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

/// The Thunderbolt Bridge MTU part of the macOS plan: `now` is the
/// (active, configured) MTU of `dev`, `want` the requested one.
pub fn mtu_plan(
    dev: &str,
    now: Option<(u32, u32)>,
    range: (u32, u32),
    want: Option<u32>,
    undo: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let (mut notes, mut cmds) = (Vec::new(), Vec::new());
    let set = |m: u32| format!("networksetup -setMTU {} {m}", sh_quote(dev));
    if undo {
        match now {
            Some((a, c)) if a == MAC_DEFAULT_MTU && c == MAC_DEFAULT_MTU => notes.push(format!(
                "{dev} MTU is already {MAC_DEFAULT_MTU}; nothing to undo"
            )),
            _ => {
                notes.push(format!("restoring {dev} MTU to {MAC_DEFAULT_MTU}"));
                cmds.push(set(MAC_DEFAULT_MTU));
            }
        }
        return Ok((notes, cmds));
    }
    let Some(want) = want else {
        return Ok((notes, cmds));
    };
    if want < range.0 || want > range.1 {
        bail!(
            "--mtu {want} is outside what macOS accepts for {dev} ({}-{})",
            range.0,
            range.1
        );
    }
    if want > TESTED_MTU {
        notes.push(format!(
            "warning: MTU {want} is above {TESTED_MTU}, the largest value tested with a Windows peer; \
             the Windows USB4 adapter may drop larger frames. `cablecopy setup --undo` restores {MAC_DEFAULT_MTU}"
        ));
    }
    match now {
        Some((a, c)) if a == want && c == want => {
            notes.push(format!("{dev} MTU is already {want}"));
        }
        Some((a, _)) => {
            notes.push(format!(
                "raising {dev} MTU from {a} to {want} (jumbo frames: PC->Mac went from ~5 to ~16 Gb/s at 9000)"
            ));
            cmds.push(set(want));
        }
        None => {
            notes.push(format!("setting {dev} MTU to {want}"));
            cmds.push(set(want));
        }
    }
    Ok((notes, cmds))
}

/// What macOS needs fixing, as shell commands to run with admin rights.
pub fn macos_plan(
    fw_state: &str,
    fw_apps: &str,
    services: &str,
    exe: &str,
    undo: bool,
) -> (Vec<String>, Vec<String>) {
    let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let mut notes = Vec::new();
    let mut cmds = Vec::new();
    let fw_on = fw_state.to_lowercase().contains("enabled");
    let listed = fw_apps.contains(exe);
    if undo {
        if listed {
            cmds.push(format!("{fw} --remove {}", sh_quote(exe)));
        } else {
            notes.push("cablecopy is not in the application firewall list; nothing to undo".into());
        }
        notes.push("the Thunderbolt Bridge service is left in place".into());
        return (notes, cmds);
    }
    if fw_on {
        if listed && !fw_apps.contains("Block incoming connections") {
            notes.push("application firewall is on and already allows cablecopy".into());
        } else {
            notes.push(
                "application firewall is on: allowing incoming connections for cablecopy".into(),
            );
            cmds.push(format!("{fw} --add {}", sh_quote(exe)));
            cmds.push(format!("{fw} --unblockapp {}", sh_quote(exe)));
        }
    } else {
        notes.push("application firewall is off: nothing to allow".into());
    }
    let svc: Vec<&str> = services.lines().map(str::trim).collect();
    if svc.contains(&"Thunderbolt Bridge") {
        notes.push("Thunderbolt Bridge service exists and is enabled".into());
    } else if svc.contains(&"*Thunderbolt Bridge") {
        notes.push("Thunderbolt Bridge service is disabled: enabling it".into());
        cmds.push("networksetup -setnetworkserviceenabled 'Thunderbolt Bridge' on".into());
    } else {
        notes.push(
            "Thunderbolt Bridge service is missing: creating it (DHCP / self-assigned)".into(),
        );
        cmds.push("networksetup -createnetworkservice 'Thunderbolt Bridge' bridge0".into());
        cmds.push("networksetup -setdhcp 'Thunderbolt Bridge'".into());
    }
    (notes, cmds)
}

fn out(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn setup_macos(o: &Opts) -> Result<()> {
    let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let exe = std::env::current_exe()?
        .canonicalize()?
        .display()
        .to_string();
    let (mut notes, mut cmds) = macos_plan(
        &out(fw, &["--getglobalstate"]),
        &out(fw, &["--listapps"]),
        &out("networksetup", &["-listallnetworkservices"]),
        &exe,
        o.undo,
    );
    let dev = cablecopy::netif::list()
        .unwrap_or_default()
        .into_iter()
        .find(|i| i.description == "Thunderbolt Bridge")
        .map_or_else(|| "bridge0".to_string(), |i| i.name);
    let range = parse_mtu_range(&out("networksetup", &["-listValidMTURange", &dev]))
        .unwrap_or(MAC_MTU_RANGE);
    let (n, c) = mtu_plan(
        &dev,
        parse_get_mtu(&out("networksetup", &["-getMTU", &dev])),
        range,
        o.mtu,
        o.undo,
    )?;
    notes.extend(n);
    cmds.extend(c);
    for n in &notes {
        println!("  {n}");
    }
    if cmds.is_empty() {
        println!("nothing to change");
        return Ok(());
    }
    let joined = cmds.join(" && ");
    if o.dry_run {
        println!("would run with administrator rights (one password dialog):\n  {joined}");
        return Ok(());
    }
    println!("asking macOS for administrator rights (password dialog)...");
    let script = format!(
        "do shell script {} with administrator privileges with prompt {}",
        applescript_quote(&joined),
        applescript_quote(
            "cablecopy needs to change network settings for Thunderbolt file transfer."
        )
    );
    let r = Command::new("osascript").args(["-e", &script]).output()?;
    if !r.status.success() {
        let e = String::from_utf8_lossy(&r.stderr);
        if e.contains("-128") {
            bail!("the administrator prompt was cancelled; nothing was changed");
        }
        bail!("setup failed: {}", e.trim());
    }
    if cmds.iter().any(|c| c.contains("-setMTU")) {
        // The bridge passes its MTU on to its member ports; report them.
        std::thread::sleep(std::time::Duration::from_millis(500));
        for it in cablecopy::netif::list().unwrap_or_default() {
            if it.description == "Thunderbolt Bridge" || it.reason.starts_with("member of") {
                println!("  {} mtu {}", it.name, it.mtu);
            }
        }
    }
    println!("done");
    Ok(())
}

/// A Thunderbolt network interface as Linux setup sees it.
#[derive(Debug, Clone, Default)]
pub struct LinuxIf {
    pub name: String,
    pub mtu: u32,
    pub up: bool,
    /// Has an IPv4 link-local (169.254/16) address.
    pub ll4: bool,
}

/// Which firewall front ends are installed.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxFw {
    pub ufw: bool,
    pub firewalld: bool,
}

/// Default MTU of a Linux network interface.
pub const LINUX_DEFAULT_MTU: u32 = 1500;

/// What Linux needs: notes (including firewall hints, never run) and
/// commands to run as root (module, link up, MTU).
pub fn linux_plan(
    module_loaded: bool,
    ifs: &[LinuxIf],
    mtu: Option<u32>,
    undo: bool,
    port: u16,
    fw: LinuxFw,
) -> (Vec<String>, Vec<String>) {
    let (mut notes, mut cmds) = (Vec::new(), Vec::new());
    if undo {
        for i in ifs.iter().filter(|i| i.mtu != LINUX_DEFAULT_MTU) {
            notes.push(format!("restoring {} MTU to {LINUX_DEFAULT_MTU}", i.name));
            cmds.push(format!(
                "ip link set dev {} mtu {LINUX_DEFAULT_MTU}",
                sh_quote(&i.name)
            ));
        }
        if cmds.is_empty() {
            notes.push("nothing to undo".into());
        }
        notes.push("firewall rules you added by hand stay; remove them the same way".into());
        return (notes, cmds);
    }
    if !module_loaded {
        notes.push("the thunderbolt-net driver is not loaded: loading it".into());
        cmds.push("modprobe thunderbolt-net".into());
    }
    if ifs.is_empty() {
        notes.push(
            "no Thunderbolt network interface yet (thunderbolt0 appears once the cable is in \
             and the other machine has Thunderbolt networking on); run setup again then to set its MTU"
                .into(),
        );
    }
    for i in ifs {
        let q = sh_quote(&i.name);
        if !i.up {
            notes.push(format!("{} is down: bringing it up", i.name));
            cmds.push(format!("ip link set dev {q} up"));
        }
        if let Some(want) = mtu {
            if i.mtu == want {
                notes.push(format!("{} MTU is already {want}", i.name));
            } else {
                notes.push(format!(
                    "raising {} MTU from {} to {want} (jumbo frames, as on the Mac and PC)",
                    i.name, i.mtu
                ));
                cmds.push(format!("ip link set dev {q} mtu {want}"));
            }
        }
        if !i.ll4 {
            notes.push(format!(
                "{0} has no 169.254 address. IPv6 link-local works without one; for IPv4 (and \
                 browsers on the other machine), with NetworkManager:\n      \
                 nmcli connection add type ethernet ifname {0} con-name {0} ipv4.method link-local \
                 ipv6.method link-local ethernet.mtu {1}",
                i.name,
                mtu.unwrap_or(TESTED_MTU)
            ));
        }
    }
    // ufw writes a range with a colon.
    let web = web_ports();
    let udp = crate::discovery_port(port);
    if fw.ufw {
        let mut lines = Vec::new();
        for net in ["169.254.0.0/16", "fe80::/10"] {
            for (proto, p) in [
                ("tcp", port.to_string()),
                ("udp", udp.to_string()),
                ("tcp", web.replace('-', ":")),
            ] {
                lines.push(format!(
                    "sudo ufw allow from {net} to any port {p} proto {proto}"
                ));
            }
        }
        notes.push(format!(
            "ufw is installed; if it is active, allow cablecopy from link-local peers:\n      {}",
            lines.join("\n      ")
        ));
    }
    if fw.firewalld {
        let names: Vec<&str> = ifs.iter().map(|i| i.name.as_str()).collect();
        let ifname = names.first().copied().unwrap_or("thunderbolt0");
        notes.push(format!(
            "firewalld is installed; if it is running, trust the Thunderbolt link:\n      \
             sudo firewall-cmd --permanent --zone=trusted --add-interface={ifname} && sudo firewall-cmd --reload"
        ));
    }
    if !fw.ufw && !fw.firewalld {
        notes.push(format!(
            "no ufw or firewalld found; if you use nftables/iptables directly, allow TCP {port} and {web} \
             and UDP {udp} from 169.254.0.0/16 and fe80::/10"
        ));
    }
    (notes, cmds)
}

pub(crate) fn have(cmd: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
}

fn setup_linux(o: &Opts) -> Result<()> {
    let ifs: Vec<LinuxIf> = cablecopy::netif::list()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.kind == cablecopy::netif::Kind::Thunderbolt)
        .map(|i| LinuxIf {
            ll4: i
                .addrs
                .iter()
                .any(|a| cablecopy::netif::is_link_local4(&a.ip)),
            name: i.name,
            mtu: i.mtu,
            up: i.up,
        })
        .collect();
    let module = std::path::Path::new("/sys/module/thunderbolt_net").exists();
    let fw = LinuxFw {
        ufw: have("ufw"),
        firewalld: have("firewall-cmd"),
    };
    let (notes, cmds) = linux_plan(module, &ifs, o.mtu, o.undo, o.port, fw);
    for n in &notes {
        println!("  {n}");
    }
    if cmds.is_empty() {
        println!("nothing to change");
        return Ok(());
    }
    let joined = cmds.join(" && ");
    if o.dry_run {
        println!("would run as root:\n  {joined}");
        return Ok(());
    }
    let is_root = unsafe_geteuid() == 0;
    let graphical =
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some();
    let (prog, args): (&str, Vec<&str>) = if is_root {
        ("sh", vec!["-c", &joined])
    } else if graphical && have("pkexec") {
        println!("asking for administrator rights (pkexec)...");
        ("pkexec", vec!["sh", "-c", &joined])
    } else if have("sudo") {
        println!("asking for administrator rights (sudo)...");
        ("sudo", vec!["sh", "-c", &joined])
    } else {
        bail!("run as root, or run these yourself:\n  {joined}");
    };
    let st = Command::new(prog).args(&args).status()?;
    if !st.success() {
        bail!("setup failed ({st}); nothing else was changed. The commands were:\n  {joined}");
    }
    for i in cablecopy::netif::list().unwrap_or_default() {
        if i.kind == cablecopy::netif::Kind::Thunderbolt {
            println!("  {} mtu {}", i.name, i.mtu);
        }
    }
    println!("done");
    Ok(())
}

#[cfg(unix)]
pub(crate) fn unsafe_geteuid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
pub(crate) fn unsafe_geteuid() -> u32 {
    1
}

pub fn run(o: Opts) -> Result<()> {
    if cfg!(windows) {
        setup_windows(&o)
    } else if cfg!(target_os = "macos") {
        setup_macos(&o)
    } else {
        setup_linux(&o)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_plan_module_mtu_and_firewall_hints() {
        let tb = |mtu, up, ll4| LinuxIf {
            name: "thunderbolt0".into(),
            mtu,
            up,
            ll4,
        };
        let fw = LinuxFw {
            ufw: true,
            firewalld: false,
        };
        let (notes, cmds) = linux_plan(
            false,
            &[tb(1500, false, true)],
            Some(9000),
            false,
            46702,
            fw,
        );
        assert_eq!(
            cmds,
            [
                "modprobe thunderbolt-net",
                "ip link set dev 'thunderbolt0' up",
                "ip link set dev 'thunderbolt0' mtu 9000"
            ]
        );
        let all = notes.join("\n");
        assert!(all.contains("sudo ufw allow from 169.254.0.0/16 to any port 46702 proto tcp"));
        assert!(all.contains("sudo ufw allow from fe80::/10 to any port 46703 proto udp"));
        assert!(all.contains("to any port 46704:46713 proto tcp"));
        assert!(!all.contains("firewall-cmd") && !all.contains("nmcli"));
        // Already fine: nothing to run; firewalld hint names the interface;
        // a missing 169.254 address gets the NetworkManager hint.
        let fw = LinuxFw {
            ufw: false,
            firewalld: true,
        };
        let (notes, cmds) =
            linux_plan(true, &[tb(9000, true, false)], Some(9000), false, 46702, fw);
        assert!(cmds.is_empty());
        let all = notes.join("\n");
        assert!(all.contains("--zone=trusted --add-interface=thunderbolt0"));
        assert!(all.contains("ipv4.method link-local"));
        // --keep-mtu, no interface yet, no firewall tool.
        let (notes, cmds) = linux_plan(true, &[], None, false, 46702, LinuxFw::default());
        assert!(cmds.is_empty());
        assert!(notes
            .join("\n")
            .contains("no Thunderbolt network interface yet"));
        // --undo restores 1500.
        let (_, cmds) = linux_plan(true, &[tb(9000, true, true)], Some(9000), true, 46702, fw);
        assert_eq!(cmds, ["ip link set dev 'thunderbolt0' mtu 1500"]);
    }

    const EXE: &str = "C:\\Tools\\cablecopy.exe";

    #[test]
    fn quoting() {
        assert_eq!(
            ps_quote("C:\\Users\\O'Neil\\cablecopy.exe"),
            "'C:\\Users\\O''Neil\\cablecopy.exe'"
        );
        assert_eq!(sh_quote("/a b/it's"), "'/a b/it'\\''s'");
        assert_eq!(
            applescript_quote("say \"hi\" \\"),
            "\"say \\\"hi\\\" \\\\\""
        );
    }

    #[test]
    fn rules_cover_the_dhcp_addresses() {
        for ip in cablecopy::dhcp::host_ips() {
            let net = std::net::Ipv4Addr::from(u32::from(ip) & !31);
            let scope = format!("{net}/27");
            assert!(REMOTE_SCOPE.split(',').any(|s| s == scope), "{scope}");
        }
    }

    #[test]
    fn windows_script_port_80_is_for_this_program() {
        let s = windows_script(46702, EXE, false, &[]);
        assert!(s.contains(
            "-LocalPort 80 -Program 'C:\\Tools\\cablecopy.exe' -RemoteAddress '169.254.0.0/16','fe80::/10','192.168.67.0/27'"
        ));
    }

    #[test]
    fn windows_script_scopes_rules_to_link_local() {
        let s = windows_script(46702, EXE, false, &[]);
        assert!(s.contains(
            "-Protocol TCP -LocalPort 46702 -RemoteAddress '169.254.0.0/16','fe80::/10','192.168.67.0/27'"
        ));
        assert!(s.contains(
            "-Protocol UDP -LocalPort 46703 -RemoteAddress '169.254.0.0/16','fe80::/10','192.168.67.0/27'"
        ));
        assert!(s.contains(
            "-Protocol TCP -LocalPort 46704-46713 -RemoteAddress '169.254.0.0/16','fe80::/10','192.168.67.0/27'"
        ));
        assert!(s.contains(
            "-LocalPort Any -Program 'C:\\Tools\\cablecopy.exe' -RemoteAddress '169.254.0.0/16','fe80::/10','192.168.67.0/27'"
        ));
        assert!(s.contains("-Action Block") && !s.contains("-Action Block -Protocol"));
        assert!(s.contains("-NetworkCategory Private"));
        assert!(!s.contains("InterfaceMetric"));
        let u = windows_script(46702, EXE, true, &[]);
        assert!(u.contains("Remove-NetFirewallRule") && !u.contains("New-NetFirewallRule"));
        assert!(u.contains("-AutomaticMetric Enabled"));
        assert!(u.contains("-DisplayName 'cablecopy-web'"));
        // Rules of the former name are removed too, and replaced by setup.
        for s in [&s, &u] {
            for r in OLD_RULES {
                assert!(s.contains(&format!("Remove-NetFirewallRule -DisplayName '{r}' ")));
            }
        }
        assert!(s.contains("New-NetFirewallRule -DisplayName 'cablecopy' "));
        assert!(!s.contains("New-NetFirewallRule -DisplayName 'tbxfer"));
    }

    #[test]
    fn windows_script_lowers_metric_when_asked() {
        let s = windows_script(46702, EXE, false, &[17, 23]);
        assert!(s.contains(
            "Set-NetIPInterface -InterfaceIndex 17 -AddressFamily IPv4 -InterfaceMetric 1"
        ));
        assert!(s.contains(
            "Set-NetIPInterface -InterfaceIndex 23 -AddressFamily IPv4 -InterfaceMetric 1"
        ));
    }

    #[test]
    fn mtu_parsing() {
        assert_eq!(
            parse_get_mtu("Active MTU: 9000 (Current Setting: 9000)\n"),
            Some((9000, 9000))
        );
        assert_eq!(
            parse_get_mtu("Active MTU: 1500 (Current Setting: 9000)"),
            Some((1500, 9000))
        );
        assert_eq!(parse_get_mtu("Could not find hardware port"), None);
        assert_eq!(
            parse_mtu_range("Valid MTU Range: 1280-65518\n"),
            Some((1280, 65518))
        );
    }

    #[test]
    fn mtu_plan_cases() {
        let r = MAC_MTU_RANGE;
        let (_, c) = mtu_plan("bridge0", Some((1500, 1500)), r, Some(9000), false).unwrap();
        assert_eq!(c, ["networksetup -setMTU 'bridge0' 9000"]);
        let (_, c) = mtu_plan("bridge0", Some((9000, 9000)), r, Some(9000), false).unwrap();
        assert!(c.is_empty());
        // Configured but not active (e.g. link down when set): set again.
        let (_, c) = mtu_plan("bridge0", Some((1500, 9000)), r, Some(9000), false).unwrap();
        assert_eq!(c.len(), 1);
        let (_, c) = mtu_plan("bridge0", Some((9000, 9000)), r, None, false).unwrap();
        assert!(c.is_empty());
        let (_, c) = mtu_plan("bridge0", Some((9000, 9000)), r, Some(9000), true).unwrap();
        assert_eq!(c, ["networksetup -setMTU 'bridge0' 1500"]);
        let (_, c) = mtu_plan("bridge0", Some((1500, 1500)), r, None, true).unwrap();
        assert!(c.is_empty());
        // Above the tested value: allowed, with a warning.
        let (n, c) = mtu_plan("bridge0", Some((9000, 9000)), r, Some(65518), false).unwrap();
        assert_eq!(c, ["networksetup -setMTU 'bridge0' 65518"]);
        assert!(n.iter().any(|n| n.starts_with("warning")));
        assert!(mtu_plan("bridge0", None, r, Some(65519), false).is_err());
        assert!(mtu_plan("bridge0", None, r, Some(1000), false).is_err());
    }

    #[test]
    fn macos_plan_cases() {
        let exe = "/Users/x/cablecopy";
        let svcs_ok = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nThunderbolt Bridge\n";
        let (_, c) = macos_plan("Firewall is disabled. (State = 0)", "", svcs_ok, exe, false);
        assert!(
            c.is_empty(),
            "nothing to do when firewall off and bridge present: {c:?}"
        );

        let (_, c) = macos_plan("Firewall is enabled. (State = 1)", "", svcs_ok, exe, false);
        assert_eq!(c.len(), 2);
        assert!(c[0].contains("--add '/Users/x/cablecopy'"));

        let listed = "ALF: total number of apps = 1\n1 :  /Users/x/cablecopy\n \t ( Allow incoming connections )";
        let (_, c) = macos_plan(
            "Firewall is enabled. (State = 1)",
            listed,
            svcs_ok,
            exe,
            false,
        );
        assert!(c.is_empty());

        let (_, c) = macos_plan(
            "Firewall is disabled.",
            "",
            "Wi-Fi\n*Thunderbolt Bridge\n",
            exe,
            false,
        );
        assert_eq!(
            c,
            ["networksetup -setnetworkserviceenabled 'Thunderbolt Bridge' on"]
        );

        let (_, c) = macos_plan("Firewall is disabled.", "", "Wi-Fi\n", exe, false);
        assert!(c[0].contains("-createnetworkservice 'Thunderbolt Bridge' bridge0"));

        let (_, c) = macos_plan("Firewall is enabled.", listed, svcs_ok, exe, true);
        assert_eq!(
            c,
            ["/usr/libexec/ApplicationFirewall/socketfilterfw --remove '/Users/x/cablecopy'"]
        );
    }
}
