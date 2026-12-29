// SPDX-License-Identifier: GPL-3.0-or-later
//! `cablecopy setup`: configures the OS for cablecopy with a single admin approval.
//!
//! Windows: shows a UAC prompt, then adds inbound firewall rules for TCP
//! (transfers), UDP (discovery) and TCP for `cablecopy web` limited to link-local peers
//! (169.254.0.0/16, fe80::/10) and the addresses of `web --dhcp`, and marks the USB4/Thunderbolt network as
//! Private. macOS: checks the application firewall and the Thunderbolt Bridge
//! service, and fixes them through the standard admin password dialog only if
//! needed. The settings it replaces are stored first, and `--undo` puts them
//! back.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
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

/// Where `setup` keeps the Windows settings it replaced, for `--undo`. Only
/// administrators can write there. Values: `Older` (1 if a version that kept
/// nothing had been run before) and `DisabledRules`; and one key for each
/// adapter, by its GUID, with `Name`, `Category`, `Metric` and `Route`.
const WIN_SAVED: &str = r"HKLM:\SOFTWARE\cablecopy\setup";
/// Descriptions of the adapters that are a USB4 or Thunderbolt cable.
const WIN_ADAPTERS: &str = "USB4|Thunderbolt";

/// The PowerShell script that does the Windows work (run elevated).
/// `metric_ifs`: USB4 interfaces whose IPv4 interface metric is set to 1
/// because another interface (Tailscale, a VPN) claims 169.254.0.0/16 with
/// a better metric, which keeps browsers and other programs that cannot pin
/// their sockets from reaching the peer.
pub fn windows_script(port: u16, exe: &str, undo: bool, metric_ifs: &[u32]) -> String {
    windows_script_for(WIN_ADAPTERS, port, exe, undo, metric_ifs)
}

fn windows_script_for(
    adapters: &str,
    port: u16,
    exe: &str,
    undo: bool,
    metric_ifs: &[u32],
) -> String {
    let udp = crate::discovery_port(port);
    let names = |r: &[&str]| r.iter().map(|r| ps_quote(r)).collect::<Vec<_>>().join(",");
    let ours = [RULE_TCP, RULE_UDP, RULE_WEB, RULE_WEB80, RULE_WEB_ANY];
    let made = [&ours[..], &OLD_RULES[..]].concat();
    let mut s = format!(
        "$ErrorActionPreference = 'Continue'\n\
         $key = {}\n\
         $made = @({})\n",
        ps_quote(WIN_SAVED),
        names(&made)
    );
    s += r#"function Saved($k, $n) { (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).$n }
function Save($k, $n, $v, $t) {
  if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force -ErrorAction Stop | Out-Null }
  New-ItemProperty -LiteralPath $k -Name $n -Value $v -PropertyType $t -Force -ErrorAction Stop | Out-Null
}
$new = -not (Test-Path -LiteralPath $key)
$older = if ($new) { @(Get-NetFirewallRule -DisplayName $made -ErrorAction SilentlyContinue).Count -gt 0 } else { (Saved $key 'Older') -eq 1 }
"#;
    let remove = format!(
        "Remove-NetFirewallRule -DisplayName $made -ErrorAction SilentlyContinue\n\
         Remove-NetFirewallRule -DisplayName {} -ErrorAction SilentlyContinue\n",
        ps_quote(RULE_DHCP)
    );
    let find = format!(
        "$cables = @(Get-NetAdapter | Where-Object {{ $_.InterfaceDescription -match {} }})\n",
        ps_quote(adapters)
    );
    if undo {
        s += "$rules = Get-NetFirewallRule -DisplayName $made -ErrorAction SilentlyContinue\n";
        s += &remove;
        s += "if ($rules) { Write-Output 'removed firewall rules cablecopy, cablecopy-discovery, cablecopy-web, cablecopy-web-80, cablecopy-web-any-port (and those of the former names usb4xfer and tbxfer)' }\n";
        s += &find;
        s += WIN_UNDO;
        return s;
    }
    // Before anything is changed: without this, --undo could not tell its own
    // values from yours.
    s += "try { if ($new) { Save $key 'Older' ([int]$older) 'DWord' } }\n\
          catch { Write-Output ('could not store the current settings for --undo, so nothing was changed: ' + $_.Exception.Message); exit 1 }\n";
    s += &remove;
    // Windows makes these when its question about a program is closed or not
    // seen, and they win over every rule that allows.
    s += &format!(
        "$block = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue | Where-Object {{\n\
           [Environment]::ExpandEnvironmentVariables(($_ | Get-NetFirewallApplicationFilter).Program) -eq {}\n\
         }})\n",
        ps_quote(exe)
    );
    s += r#"if ($block.Count -gt 0) {
  try {
    Save $key 'DisabledRules' ([string[]]@(@(Saved $key 'DisabledRules') + @($block | ForEach-Object { $_.Name }) | Where-Object { $_ } | Select-Object -Unique)) 'MultiString'
    foreach ($b in $block) {
      $b | Set-NetFirewallRule -Enabled False -ErrorAction Stop
      Write-Output ("turned off firewall rule '" + $b.DisplayName + "', which blocked this program (setup --undo turns it on again)")
    }
  } catch { Write-Output ('could not turn off a firewall rule that blocks this program: ' + $_.Exception.Message) }
}
"#;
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
    s += &find;
    s += r#"if ($cables.Count -eq 0) { Write-Output 'no USB4/Thunderbolt network adapter found (plug the cable in and run setup again to set it to Private)' }
foreach ($x in $cables) {
  try {
    $p = Get-NetConnectionProfile -InterfaceIndex $x.ifIndex -ErrorAction Stop | Select-Object -First 1
    if ("$($p.NetworkCategory)" -ne 'Private') {
      Save "$key\$($x.InterfaceGuid)" 'Name' $x.Name 'String'
      Save "$key\$($x.InterfaceGuid)" 'Category' "$($p.NetworkCategory)" 'String'
      Set-NetConnectionProfile -InterfaceIndex $x.ifIndex -NetworkCategory Private -ErrorAction Stop
    }
    Write-Output ("set network profile of '" + $x.Name + "' (" + $x.InterfaceDescription + ") to Private")
  } catch { Write-Output ("could not set profile of '" + $x.Name + "': " + $_.Exception.Message) }
}
"#;
    let ifs = metric_ifs
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    for i in metric_ifs {
        s += &WIN_METRIC
            .replace("IFINDEX", &i.to_string())
            .replace("OURS", &ifs);
    }
    s
}

/// `setup` for one cable (IFINDEX) that another interface gets ahead of.
/// OURS: all such cables.
const WIN_METRIC: &str = r#"try {
  $x = Get-NetAdapter -InterfaceIndex IFINDEX -ErrorAction Stop
  $k = "$key\$($x.InterfaceGuid)"
  $n = Get-NetIPInterface -InterfaceIndex IFINDEX -AddressFamily IPv4 -ErrorAction Stop
  $auto = "$($n.AutomaticMetric)" -eq 'Enabled'
  if ($auto -or $n.InterfaceMetric -ne 1) {
    Save $k 'Name' $x.Name 'String'
    Save $k 'Metric' $(if ($auto) { 'auto' } else { "$($n.InterfaceMetric)" }) 'String'
    Set-NetIPInterface -InterfaceIndex IFINDEX -AddressFamily IPv4 -InterfaceMetric 1 -ErrorAction Stop
  }
  Write-Output 'set the IPv4 interface metric of the cable link (ifIndex IFINDEX) to 1, so 169.254.x.x goes over the cable (setup --undo restores it)'
  $r = @(Get-NetRoute -InterfaceIndex IFINDEX -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue)
  $o = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue | Where-Object { $_.ifIndex -notin @(OURS) } | ForEach-Object { $_.RouteMetric + (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric })
  if ($r.Count -gt 0 -and $r[0].RouteMetric -ne 0 -and $o.Count -gt 0 -and ($r[0].RouteMetric + 1) -ge ($o | Measure-Object -Minimum).Minimum) {
    Save $k 'Name' $x.Name 'String'
    Save $k 'Route' ([int]$r[0].RouteMetric) 'DWord'
    $r | Set-NetRoute -RouteMetric 0 -ErrorAction Stop
    Write-Output 'also set the metric of its 169.254.0.0/16 route to 0 (the other route still won; setup --undo restores it)'
  }
} catch { Write-Output ('could not set the metric of ifIndex IFINDEX: ' + $_.Exception.Message) }
"#;

/// `setup --undo`: put back what [`WIN_SAVED`] holds, but only where the value
/// is still the one `setup` set. What cannot be put back now stays stored.
/// If a version that stored nothing was run before, what is not stored gets
/// the Windows default, as that version did.
const WIN_UNDO: &str = r#"$left = @()
foreach ($n in @(Saved $key 'DisabledRules')) {
  if (-not $n) { continue }
  $r = Get-NetFirewallRule -Direction Inbound -Action Block -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $n }
  if (-not $r) { Write-Output "firewall rule '$n' is gone, so it was not turned on again"; continue }
  try {
    $r | Set-NetFirewallRule -Enabled True -ErrorAction Stop
    Write-Output ("turned firewall rule '" + $r.DisplayName + "' on again, which blocks this program")
  } catch { $left += $n; Write-Output ("could not turn on firewall rule '" + $r.DisplayName + "': " + $_.Exception.Message) }
}
if (Test-Path -LiteralPath $key) {
  if ($left.Count -gt 0) { Save $key 'DisabledRules' ([string[]]$left) 'MultiString' }
  else { Remove-ItemProperty -LiteralPath $key -Name DisabledRules -ErrorAction SilentlyContinue }
}
$kept = @()
foreach ($e in @(Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue)) {
  $guid = $e.PSChildName
  $k = "$key\$guid"
  $name = Saved $k 'Name'
  $x = Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $guid } | Select-Object -First 1
  if (-not $x) { Write-Output "'$name' is not there now, so its settings were not restored: plug the cable in and run setup --undo again"; continue }
  $name = $x.Name
  $c = Saved $k 'Category'
  if ($c) {
    try {
      $p = Get-NetConnectionProfile -InterfaceIndex $x.ifIndex -ErrorAction Stop | Select-Object -First 1
      if ("$($p.NetworkCategory)" -eq 'Private') {
        Set-NetConnectionProfile -InterfaceIndex $x.ifIndex -NetworkCategory $c -ErrorAction Stop
        Write-Output "restored the network profile of '$name' to $c"
      } else { Write-Output "the network profile of '$name' is no longer Private; left as it is" }
      Remove-ItemProperty -LiteralPath $k -Name Category
    } catch { Write-Output ("could not restore the network profile of '$name' to ${c}: " + $_.Exception.Message + ' (plug the cable in and run setup --undo again)') }
  }
  $m = Saved $k 'Metric'
  if ($m) {
    try {
      $i = Get-NetIPInterface -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -ErrorAction Stop
      if ("$($i.AutomaticMetric)" -ne 'Enabled' -and $i.InterfaceMetric -eq 1) {
        if ($m -eq 'auto') { Set-NetIPInterface -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled -ErrorAction Stop }
        else { Set-NetIPInterface -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -InterfaceMetric ([int]$m) -ErrorAction Stop }
        Write-Output "restored the IPv4 interface metric of '$name' ($m)"
      } else { Write-Output "the IPv4 interface metric of '$name' was changed after setup; left as it is" }
      Remove-ItemProperty -LiteralPath $k -Name Metric
    } catch { Write-Output ("could not restore the interface metric of '$name': " + $_.Exception.Message) }
  }
  $v = Saved $k 'Route'
  if ($null -ne $v) {
    try {
      $r = @(Get-NetRoute -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue | Where-Object { $_.RouteMetric -eq 0 })
      if ($r.Count -gt 0) { $r | Set-NetRoute -RouteMetric $v -ErrorAction Stop; Write-Output "restored the 169.254.0.0/16 route metric of '$name' ($v)" }
      Remove-ItemProperty -LiteralPath $k -Name Route
    } catch { Write-Output ("could not restore the route metric of '$name': " + $_.Exception.Message) }
  }
  if ($null -eq (Saved $k 'Category') -and $null -eq (Saved $k 'Metric') -and $null -eq (Saved $k 'Route')) { Remove-Item -LiteralPath $k -Recurse } else { $kept += $guid }
}
if ($older) {
  Write-Output 'an older cablecopy ran setup here and did not store the earlier settings: using the Windows defaults for those'
  $ids = @($cables | ForEach-Object { $_.ifIndex })
  foreach ($x in (Get-NetAdapter)) {
    if ($x.InterfaceGuid -in $kept) { continue }
    $i = Get-NetIPInterface -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($x.ifIndex -notin $ids -and -not ($i.InterfaceMetric -eq 1 -and $x.MediaType -eq '802.3')) { continue }
    if ($i -and $i.InterfaceMetric -eq 1 -and "$($i.AutomaticMetric)" -ne 'Enabled') {
      Set-NetIPInterface -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -AutomaticMetric Enabled
      Write-Output ("restored the automatic IPv4 interface metric of '" + $x.Name + "'")
    }
    $r = @(Get-NetRoute -InterfaceIndex $x.ifIndex -AddressFamily IPv4 -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue | Where-Object { $_.RouteMetric -eq 0 })
    if ($r.Count -gt 0) { $r | Set-NetRoute -RouteMetric 256 -ErrorAction SilentlyContinue; Write-Output 'restored the 169.254.0.0/16 route metric (256)' }
    if ($x.ifIndex -in $ids -and "$((Get-NetConnectionProfile -InterfaceIndex $x.ifIndex -ErrorAction SilentlyContinue).NetworkCategory)" -eq 'Private') {
      Write-Output ("the network profile of '" + $x.Name + "' was left Private, as it is not known what it was. To make it Public: Set-NetConnectionProfile -InterfaceAlias '" + $x.Name.Replace("'", "''") + "' -NetworkCategory Public")
    }
  }
  if ($cables.Count -eq 0) {
    try { Save $key 'Older' 1 'DWord' } catch {}
    Write-Output 'no USB4/Thunderbolt network adapter found: plug the cable in and run setup --undo again to restore its settings'
  } else { Remove-ItemProperty -LiteralPath $key -Name Older -ErrorAction SilentlyContinue }
} else { Remove-ItemProperty -LiteralPath $key -Name Older -ErrorAction SilentlyContinue }
$k = Get-Item -LiteralPath $key -ErrorAction SilentlyContinue
if ($k -and $k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) {
  Remove-Item -LiteralPath $key
  $k = Get-Item -LiteralPath (Split-Path $key)
  if ($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) { Remove-Item -LiteralPath (Split-Path $key) }
}
Write-Output 'done'
"#;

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

/// The settings that `setup` replaced on macOS and Linux, for `--undo`. Kept
/// in a file that only root can write ([`SAVED_FILE`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    pub mtu: BTreeMap<String, SavedMtu>,
    /// macOS: programs in the application firewall's list, by path.
    pub firewall: BTreeMap<String, WasListed>,
    /// macOS: the Thunderbolt Bridge service.
    pub service: Option<WasService>,
    /// Linux: links that `setup` brought up.
    pub links_down: BTreeSet<String>,
    /// Linux: `setup` loaded thunderbolt-net.
    pub module_loaded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedMtu {
    /// None: an older version had set it and did not store what it was.
    pub was: Option<u32>,
    pub set: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasListed {
    No,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasService {
    Missing,
    Disabled,
}

/// What a plan says, runs as root, and stores for `--undo`.
#[derive(Debug, Default)]
pub struct Plan {
    pub notes: Vec<String>,
    pub cmds: Vec<String>,
    pub saved: Saved,
}

/// On Linux all that `setup` does is gone after a restart, and so is /run.
pub const SAVED_FILE: &str = if cfg!(target_os = "macos") {
    "/Library/Application Support/cablecopy/setup.json"
} else {
    "/run/cablecopy/setup.json"
};

/// None: `setup` changed nothing here, or an older version did, which
/// stored nothing. (After an undo there is a file with nothing in it.)
fn read_saved() -> Result<Option<Saved>> {
    let text = match std::fs::read_to_string(SAVED_FILE) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => bail!("cannot read {SAVED_FILE}: {e}"),
    };
    match serde_json::from_str(&text) {
        Ok(s) => Ok(Some(s)),
        Err(e) => bail!("{SAVED_FILE}, where setup keeps the earlier settings, is damaged ({e}); nothing was changed"),
    }
}

/// The commands of a plan in one line of sh. The earlier settings are stored
/// before the first change, and forgotten after the last one is undone.
pub fn plan_line(p: &Plan, undo: bool, file: &str) -> Result<String> {
    let dir = file.rsplit_once('/').map_or(".", |(d, _)| d);
    let store = format!(
        "mkdir -p {} && printf '%s\\n' {} > {f} && chmod 644 {f}",
        sh_quote(dir),
        sh_quote(&serde_json::to_string(&p.saved)?),
        f = sh_quote(file)
    );
    let mut all = p.cmds.clone();
    all.insert(if undo { all.len() } else { 0 }, store);
    Ok(all.join(" && "))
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

/// Store the MTU that `setup` is about to replace. `had`: the settings
/// stored before, if any.
fn save_mtu(saved: &mut Saved, had: Option<&Saved>, dev: &str, now: Option<u32>, want: u32) {
    if let Some(m) = saved.mtu.get_mut(dev) {
        if now == Some(m.set) {
            m.set = want; // still ours: keep what was there before it
            return;
        }
    }
    if now == Some(want) {
        // Nothing to change. The first time, that is most likely the work of
        // an older version; otherwise it is yours, and stays.
        saved.mtu.remove(dev);
        if had.is_none() && want == TESTED_MTU {
            let m = SavedMtu {
                was: None,
                set: want,
            };
            saved.mtu.insert(dev.into(), m);
        }
        return;
    }
    let m = SavedMtu {
        was: now,
        set: want,
    };
    saved.mtu.insert(dev.into(), m);
}

/// The MTU to put back on `dev`, which has `now`. None: leave it, and a note
/// says why.
fn undo_mtu(p: &mut Plan, had: bool, dev: &str, now: Option<u32>, default: u32) -> Option<u32> {
    let m = p.saved.mtu.remove(dev);
    let unknown = "an older cablecopy did not store what it was";
    let (to, why) = match (&m, now) {
        (Some(m), Some(n)) if n != m.set => {
            p.notes.push(format!(
                "{dev} MTU was changed to {n} after setup; left as it is"
            ));
            return None;
        }
        (Some(SavedMtu { was: Some(w), .. }), _) => (*w, "as before setup"),
        (Some(_), _) => (default, unknown),
        (None, Some(n)) if !had && n == TESTED_MTU => (default, unknown),
        (None, Some(n)) if !had && n != default => {
            p.notes.push(format!(
                "{dev} MTU is {n}, and there is no record that setup set it; left as it is"
            ));
            return None;
        }
        _ => return None,
    };
    if now == Some(to) {
        return None;
    }
    p.notes.push(format!("restoring {dev} MTU to {to} ({why})"));
    Some(to)
}

/// The Thunderbolt Bridge MTU part of the macOS plan: `now` is the
/// (active, configured) MTU of `dev`, `want` the requested one.
pub fn mtu_plan(
    p: &mut Plan,
    had: Option<&Saved>,
    dev: &str,
    now: Option<(u32, u32)>,
    range: (u32, u32),
    want: Option<u32>,
    undo: bool,
) -> Result<()> {
    let set = |m: u32| format!("networksetup -setMTU {} {m}", sh_quote(dev));
    let configured = now.map(|n| n.1);
    if undo {
        if let Some(m) = undo_mtu(p, had.is_some(), dev, configured, MAC_DEFAULT_MTU) {
            p.cmds.push(set(m));
        }
        return Ok(());
    }
    let Some(want) = want else {
        return Ok(());
    };
    if want < range.0 || want > range.1 {
        bail!(
            "--mtu {want} is outside what macOS accepts for {dev} ({}-{})",
            range.0,
            range.1
        );
    }
    if want > TESTED_MTU {
        p.notes.push(format!(
            "warning: MTU {want} is above {TESTED_MTU}, the largest value tested with a Windows peer; \
             the Windows USB4 adapter may drop larger frames. `cablecopy setup --undo` restores the earlier value"
        ));
    }
    save_mtu(&mut p.saved, had, dev, configured, want);
    match now {
        Some((a, c)) if a == want && c == want => {
            p.notes.push(format!("{dev} MTU is already {want}"));
        }
        Some((a, _)) => {
            p.notes.push(format!(
                "raising {dev} MTU from {a} to {want} (jumbo frames: PC->Mac went from ~5 to ~16 Gb/s at 9000)"
            ));
            p.cmds.push(set(want));
        }
        None => {
            p.notes.push(format!("setting {dev} MTU to {want}"));
            p.cmds.push(set(want));
        }
    }
    Ok(())
}

/// How `socketfilterfw --listapps` has `exe`: None if it is not there, else
/// whether it is blocked. The line after the path says so.
pub fn mac_fw_blocked(apps: &str, exe: &str) -> Option<bool> {
    let mut lines = apps.lines();
    lines.find(|l| {
        let l = l.trim();
        l == exe || l.split_once(':').is_some_and(|(_, p)| p.trim() == exe)
    })?;
    Some(
        lines
            .next()
            .is_some_and(|l| l.to_lowercase().contains("block")),
    )
}

const TB_SERVICE: &str = "Thunderbolt Bridge";

/// The application firewall and Thunderbolt Bridge service part of the macOS
/// plan.
pub fn macos_plan(
    p: &mut Plan,
    had: Option<&Saved>,
    fw_state: &str,
    fw_apps: &str,
    services: &str,
    exe: &str,
    undo: bool,
) {
    let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let fw_on = fw_state.to_lowercase().contains("enabled");
    let blocked = mac_fw_blocked(fw_apps, exe);
    let svc: Vec<&str> = services.lines().map(str::trim).collect();
    let svc_on = svc.contains(&TB_SERVICE);
    let svc_off = svc.contains(&"*Thunderbolt Bridge");
    if undo {
        // Every path in the list: another copy of the program may have run setup.
        let mut was = std::mem::take(&mut p.saved.firewall);
        if had.is_none() && blocked == Some(false) {
            was.insert(exe.into(), WasListed::No);
        }
        for (path, was) in was {
            if mac_fw_blocked(fw_apps, &path) != Some(false) {
                p.notes.push(format!(
                    "the application firewall does not allow {path} any more; left as it is"
                ));
            } else if was == WasListed::No {
                p.notes.push(format!(
                    "removing {path} from the application firewall's list"
                ));
                p.cmds.push(format!("{fw} --remove {}", sh_quote(&path)));
            } else {
                p.notes.push(format!(
                    "blocking {path} in the application firewall, as before setup"
                ));
                p.cmds.push(format!("{fw} --blockapp {}", sh_quote(&path)));
            }
        }
        match p.saved.service.take() {
            Some(WasService::Missing) if svc_on || svc_off => {
                p.notes
                    .push("removing the Thunderbolt Bridge service, which setup made".into());
                p.cmds
                    .push(format!("networksetup -removenetworkservice '{TB_SERVICE}'"));
            }
            Some(WasService::Disabled) if svc_on => {
                p.notes
                    .push("turning the Thunderbolt Bridge service off, as before setup".into());
                p.cmds.push(format!(
                    "networksetup -setnetworkserviceenabled '{TB_SERVICE}' off"
                ));
            }
            _ => {}
        }
        return;
    }
    if !fw_on {
        p.notes
            .push("application firewall is off: nothing to allow".into());
    } else if blocked == Some(false) {
        p.notes
            .push("application firewall is on and already allows cablecopy".into());
    } else {
        p.notes
            .push("application firewall is on: allowing incoming connections for cablecopy".into());
        let was = blocked.map_or(WasListed::No, |_| WasListed::Blocked);
        p.saved.firewall.insert(exe.into(), was);
        p.cmds.push(format!("{fw} --add {}", sh_quote(exe)));
        p.cmds.push(format!("{fw} --unblockapp {}", sh_quote(exe)));
    }
    if svc_on {
        p.notes
            .push("Thunderbolt Bridge service exists and is enabled".into());
    } else if svc_off {
        p.notes
            .push("Thunderbolt Bridge service is disabled: enabling it".into());
        // If setup made it and you turned it off since, off is what it was.
        p.saved.service = Some(WasService::Disabled);
        p.cmds.push(format!(
            "networksetup -setnetworkserviceenabled '{TB_SERVICE}' on"
        ));
    } else {
        p.notes.push(
            "Thunderbolt Bridge service is missing: creating it (DHCP / self-assigned)".into(),
        );
        p.saved.service = Some(WasService::Missing);
        p.cmds.push(format!(
            "networksetup -createnetworkservice '{TB_SERVICE}' bridge0"
        ));
        p.cmds.push(format!("networksetup -setdhcp '{TB_SERVICE}'"));
    }
}

fn out(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Run a line of sh as root, after macOS has asked for a password.
fn ask_macos(line: &str) -> Result<std::process::Output> {
    println!("asking macOS for administrator rights (password dialog)...");
    let script = format!(
        "do shell script {} with administrator privileges with prompt {}",
        applescript_quote(line),
        applescript_quote(
            "cablecopy needs to change network settings for Thunderbolt file transfer."
        )
    );
    Ok(Command::new("osascript").args(["-e", &script]).output()?)
}

fn setup_macos(o: &Opts) -> Result<()> {
    let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let exe = std::env::current_exe()?
        .canonicalize()?
        .display()
        .to_string();
    let had = read_saved()?;
    let mut p = Plan {
        saved: had.clone().unwrap_or_default(),
        ..Plan::default()
    };
    let (fw_state, fw_apps, services) = (
        out(fw, &["--getglobalstate"]),
        out(fw, &["--listapps"]),
        out("networksetup", &["-listallnetworkservices"]),
    );
    let dev = cablecopy::netif::list()
        .unwrap_or_default()
        .into_iter()
        .find(|i| i.description == "Thunderbolt Bridge")
        .map_or_else(|| "bridge0".to_string(), |i| i.name);
    let range = parse_mtu_range(&out("networksetup", &["-listValidMTURange", &dev]))
        .unwrap_or(MAC_MTU_RANGE);
    // The MTU goes first when undoing: it needs the service.
    let mtu = |p: &mut Plan| {
        let now = parse_get_mtu(&out("networksetup", &["-getMTU", &dev]));
        mtu_plan(p, had.as_ref(), &dev, now, range, o.mtu, o.undo)
    };
    if o.undo {
        mtu(&mut p)?;
    }
    macos_plan(
        &mut p,
        had.as_ref(),
        &fw_state,
        &fw_apps,
        &services,
        &exe,
        o.undo,
    );
    if !o.undo {
        mtu(&mut p)?;
    }
    for n in &p.notes {
        println!("  {n}");
    }
    if p.cmds.is_empty() {
        println!("nothing to change");
        return Ok(());
    }
    let joined = plan_line(&p, o.undo, SAVED_FILE)?;
    if o.dry_run {
        println!("would run with administrator rights (one password dialog):\n  {joined}");
        return Ok(());
    }
    let r = if unsafe_geteuid() == 0 {
        Command::new("sh").args(["-c", &joined]).output()?
    } else {
        ask_macos(&joined)?
    };
    if !r.status.success() {
        let e = String::from_utf8_lossy(&r.stderr);
        if e.contains("-128") {
            bail!("the administrator prompt was cancelled; nothing was changed");
        }
        // networksetup says what is wrong on stdout.
        let o = String::from_utf8_lossy(&r.stdout);
        bail!(
            "setup failed: {}",
            format!("{}\n{}", e.trim(), o.trim()).trim()
        );
    }
    if p.cmds.iter().any(|c| c.contains("-setMTU")) {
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
    had: Option<&Saved>,
    module_loaded: bool,
    ifs: &[LinuxIf],
    mtu: Option<u32>,
    undo: bool,
    port: u16,
    fw: LinuxFw,
) -> Plan {
    let mut p = Plan {
        saved: had.cloned().unwrap_or_default(),
        ..Plan::default()
    };
    if undo {
        for i in ifs {
            let q = sh_quote(&i.name);
            if let Some(m) = undo_mtu(
                &mut p,
                had.is_some(),
                &i.name,
                Some(i.mtu),
                LINUX_DEFAULT_MTU,
            ) {
                p.cmds.push(format!("ip link set dev {q} mtu {m}"));
            }
            if p.saved.links_down.contains(&i.name) && i.up {
                p.notes
                    .push(format!("bringing {} down, as before setup", i.name));
                p.cmds.push(format!("ip link set dev {q} down"));
            }
        }
        if p.saved.module_loaded && module_loaded {
            p.notes
                .push("unloading the thunderbolt-net driver, which setup loaded".into());
            p.cmds.push("modprobe -r thunderbolt-net".into());
        }
        // A link that is gone took its settings with it.
        p.saved = Saved::default();
        if p.cmds.is_empty() {
            p.notes.push("nothing to undo".into());
        }
        p.notes
            .push("firewall rules you added by hand stay; remove them the same way".into());
        return p;
    }
    let Plan { notes, cmds, saved } = &mut p;
    if !module_loaded {
        notes.push("the thunderbolt-net driver is not loaded: loading it".into());
        cmds.push("modprobe thunderbolt-net".into());
        saved.module_loaded = true;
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
            saved.links_down.insert(i.name.clone());
        }
        if let Some(want) = mtu {
            save_mtu(saved, had, &i.name, Some(i.mtu), want);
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
    p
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
    let had = read_saved()?;
    let p = linux_plan(had.as_ref(), module, &ifs, o.mtu, o.undo, o.port, fw);
    for n in &p.notes {
        println!("  {n}");
    }
    if p.cmds.is_empty() {
        println!("nothing to change");
        return Ok(());
    }
    let joined = plan_line(&p, o.undo, SAVED_FILE)?;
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
        let first = linux_plan(
            None,
            false,
            &[tb(1500, false, true)],
            Some(9000),
            false,
            46702,
            fw,
        );
        let (notes, cmds) = (first.notes, first.cmds);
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
        let Plan { notes, cmds, .. } = linux_plan(
            None,
            true,
            &[tb(9000, true, false)],
            Some(9000),
            false,
            46702,
            fw,
        );
        assert!(cmds.is_empty());
        let all = notes.join("\n");
        assert!(all.contains("--zone=trusted --add-interface=thunderbolt0"));
        assert!(all.contains("ipv4.method link-local"));
        // --keep-mtu, no interface yet, no firewall tool.
        let Plan { notes, cmds, .. } =
            linux_plan(None, true, &[], None, false, 46702, LinuxFw::default());
        assert!(cmds.is_empty());
        assert!(notes
            .join("\n")
            .contains("no Thunderbolt network interface yet"));
        // --undo puts all three back, the driver last.
        let undo =
            |had: Option<&Saved>, i| linux_plan(had, true, &[i], Some(9000), true, 46702, fw);
        let p = undo(Some(&first.saved), tb(9000, true, true));
        assert_eq!(
            p.cmds,
            [
                "ip link set dev 'thunderbolt0' mtu 1500",
                "ip link set dev 'thunderbolt0' down",
                "modprobe -r thunderbolt-net"
            ]
        );
        assert_eq!(p.saved, Saved::default());
        // An older version stored nothing: 1500. After an undo, 9000 is yours.
        let p = undo(None, tb(9000, true, true));
        assert_eq!(p.cmds, ["ip link set dev 'thunderbolt0' mtu 1500"]);
        assert!(undo(Some(&Saved::default()), tb(9000, true, true))
            .cmds
            .is_empty());
        assert!(undo(None, tb(4000, true, true)).cmds.is_empty());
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
        // A rule that blocks is turned off, not removed, so that it can come back.
        assert!(s.contains("Set-NetFirewallRule -Enabled False") && !s.contains("| Remove-Net"));
        assert!(s.contains("-NetworkCategory Private"));
        assert!(!s.contains("Set-NetIPInterface"));
        let u = windows_script(46702, EXE, true, &[]);
        assert!(u.contains("Remove-NetFirewallRule") && !u.contains("New-NetFirewallRule"));
        assert!(u.contains("-AutomaticMetric Enabled"));
        assert!(u.contains("'cablecopy-web'"));
        // Rules of the former name are removed too, and replaced by setup.
        for s in [&s, &u] {
            let made = s.lines().find(|l| l.starts_with("$made = ")).unwrap();
            assert!(OLD_RULES.iter().all(|r| made.contains(&ps_quote(r))));
            assert!(s.contains("Remove-NetFirewallRule -DisplayName $made "));
        }
        // Stored before the first change.
        assert!(s.find("'Older' ([int]$older)") < s.find("Remove-NetFirewallRule"));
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

    /// `now` is the active and configured MTU.
    fn mtu(had: Option<&Saved>, now: Option<u32>, want: Option<u32>, undo: bool) -> Result<Plan> {
        let mut p = Plan {
            saved: had.cloned().unwrap_or_default(),
            ..Plan::default()
        };
        let now = now.map(|n| (n, n));
        mtu_plan(&mut p, had, "bridge0", now, MAC_MTU_RANGE, want, undo)?;
        Ok(p)
    }

    #[test]
    fn mtu_plan_cases() {
        let set = |m: u32| vec![format!("networksetup -setMTU 'bridge0' {m}")];
        let none = Vec::<String>::new();
        let go = |now, want| mtu(None, Some(now), Some(want), false).unwrap();
        assert_eq!(go(1500, 9000).cmds, set(9000));
        assert_eq!(go(9000, 9000).cmds, none);
        assert_eq!(mtu(None, Some(9000), None, false).unwrap().cmds, none);
        // Configured but not active (e.g. link down when set): set again.
        let mut p = Plan::default();
        let now = Some((1500, 9000));
        mtu_plan(
            &mut p,
            None,
            "bridge0",
            now,
            MAC_MTU_RANGE,
            Some(9000),
            false,
        )
        .unwrap();
        assert_eq!(p.cmds, set(9000));
        // Above the tested value: allowed, with a warning.
        let p = go(9000, 65518);
        assert_eq!(p.cmds, set(65518));
        assert!(p.notes.iter().any(|n| n.starts_with("warning")));
        assert!(mtu(None, None, Some(65519), false).is_err());
        assert!(mtu(None, None, Some(1000), false).is_err());
    }

    #[test]
    fn mtu_undo_restores_what_was_there() {
        let set = |m: u32| vec![format!("networksetup -setMTU 'bridge0' {m}")];
        let none = Vec::<String>::new();
        let undo = |had: Option<&Saved>, now| mtu(had, Some(now), None, true).unwrap();
        let first = mtu(None, Some(4000), Some(9000), false).unwrap().saved;
        assert_eq!(undo(Some(&first), 9000).cmds, set(4000));
        // Run twice, also with another value: still the first one.
        let again = mtu(Some(&first), Some(9000), Some(9000), false)
            .unwrap()
            .saved;
        assert_eq!(again, first);
        let other = mtu(Some(&first), Some(9000), Some(8000), false)
            .unwrap()
            .saved;
        assert_eq!(undo(Some(&other), 8000).cmds, set(4000));
        // Changed by hand after setup: yours, and what the next setup stores.
        assert_eq!(undo(Some(&first), 2000).cmds, none);
        let later = mtu(Some(&first), Some(2000), Some(9000), false)
            .unwrap()
            .saved;
        assert_eq!(undo(Some(&later), 9000).cmds, set(2000));
        // Undone: nothing left to undo.
        let done = undo(Some(&first), 9000).saved;
        assert_eq!(done, Saved::default());
        assert_eq!(undo(Some(&done), 4000).cmds, none);
        assert_eq!(undo(Some(&done), 9000).cmds, none);
        // An older version stored nothing. 9000 is what it set by default.
        assert_eq!(undo(None, 9000).cmds, set(1500));
        assert_eq!(undo(None, 1500).cmds, none);
        assert_eq!(undo(None, 4000).cmds, none);
        let kept = mtu(None, Some(9000), Some(9000), false).unwrap().saved;
        assert_eq!(undo(Some(&kept), 9000).cmds, set(1500));
    }

    const FW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    const MAC_EXE: &str = "/Users/x/cablecopy";

    fn mac(had: Option<&Saved>, on: bool, apps: &str, services: &str, undo: bool) -> Plan {
        let mut p = Plan {
            saved: had.cloned().unwrap_or_default(),
            ..Plan::default()
        };
        let state = if on {
            "Firewall is enabled. (State = 1)"
        } else {
            "Firewall is disabled. (State = 0)"
        };
        macos_plan(&mut p, had, state, apps, services, MAC_EXE, undo);
        p
    }

    #[test]
    fn macos_plan_cases() {
        let svc = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\nThunderbolt Bridge\n";
        let off = "Wi-Fi\n*Thunderbolt Bridge\n";
        let allowed = "Total number of apps = 2 \n1 :  /Users/x/cablecopy-old \n \t ( Block incoming connections )\n2 :  /Users/x/cablecopy \n \t ( Allow incoming connections )";
        let blocked = "1 :  /Users/x/cablecopy \n \t ( Block incoming connections )";
        let other = "1 :  /Users/x/cablecopy-old \n \t ( Allow incoming connections )";
        assert_eq!(mac_fw_blocked(allowed, MAC_EXE), Some(false));
        assert_eq!(mac_fw_blocked(blocked, MAC_EXE), Some(true));
        assert_eq!(mac_fw_blocked(other, MAC_EXE), None);

        // Nothing to do.
        assert!(mac(None, false, "", svc, false).cmds.is_empty());
        assert!(mac(None, true, allowed, svc, false).cmds.is_empty());

        // Each change, and back.
        let p = mac(None, true, other, svc, false);
        assert_eq!(p.cmds.len(), 2);
        assert!(p.cmds[0].contains("--add '/Users/x/cablecopy'"));
        let u = mac(Some(&p.saved), true, allowed, svc, true);
        assert_eq!(u.cmds, [format!("{FW} --remove '{MAC_EXE}'")]);
        assert_eq!(u.saved, Saved::default());

        let p = mac(None, true, blocked, svc, false);
        assert_eq!(p.cmds.len(), 2);
        let u = mac(Some(&p.saved), true, allowed, svc, true);
        assert_eq!(u.cmds, [format!("{FW} --blockapp '{MAC_EXE}'")]);
        assert!(mac(Some(&p.saved), true, "", svc, true).cmds.is_empty());

        let p = mac(None, false, "", off, false);
        assert_eq!(
            p.cmds,
            ["networksetup -setnetworkserviceenabled 'Thunderbolt Bridge' on"]
        );
        let u = mac(Some(&p.saved), false, "", svc, true);
        assert_eq!(
            u.cmds,
            ["networksetup -setnetworkserviceenabled 'Thunderbolt Bridge' off"]
        );
        assert!(mac(Some(&p.saved), false, "", off, true).cmds.is_empty());

        let p = mac(None, false, "", "Wi-Fi\n", false);
        assert!(p.cmds[0].contains("-createnetworkservice 'Thunderbolt Bridge' bridge0"));
        let u = mac(Some(&p.saved), false, "", svc, true);
        assert_eq!(
            u.cmds,
            ["networksetup -removenetworkservice 'Thunderbolt Bridge'"]
        );

        // An older version: its firewall entry goes. Yours stays.
        let u = mac(None, true, allowed, svc, true);
        assert_eq!(u.cmds, [format!("{FW} --remove '{MAC_EXE}'")]);
        let s = Saved::default();
        assert!(mac(Some(&s), true, allowed, svc, true).cmds.is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn plan_line_stores_first_and_forgets_last() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("it's new/setup.json");
        let file = file.to_str().unwrap();
        let mut p = Plan {
            cmds: vec!["false".into()],
            ..Plan::default()
        };
        p.saved.firewall.insert("/a b/it's".into(), WasListed::No);
        let read = || std::fs::read_to_string(file).ok();
        let run = |p: &Plan, undo| {
            let line = plan_line(p, undo, file).unwrap();
            Command::new("sh").args(["-c", &line]).status().unwrap();
        };
        // Undo failed: still stored (here: nothing yet).
        run(&p, true);
        assert_eq!(read(), None);
        // Setup failed half way: what it may have changed is known.
        run(&p, false);
        let got: Saved = serde_json::from_str(&read().unwrap()).unwrap();
        assert_eq!(got, p.saved);
    }

    /// Changes this machine: run as administrator, with a virtual port named
    /// by CABLECOPY_TEST_PORT that has a 169.254 address, and another one.
    #[test]
    #[ignore]
    #[cfg(windows)]
    fn windows_undo_restores_real_settings() {
        let port = std::env::var("CABLECOPY_TEST_PORT").unwrap();
        let ps = |s: &str| {
            let r = run_powershell(s).unwrap();
            println!("{r}");
            r.trim().replace("\r\n", "\n")
        };
        let q = ps_quote(&port);
        let find = format!("$a = Get-NetAdapter -Name {q}; $i = $a.ifIndex\n");
        let desc = ps(&format!("{find}$a.InterfaceDescription"));
        let index: u32 = ps(&format!("{find}$i")).parse().unwrap();
        let only = format!("^{}$", desc.replace('(', "\\(").replace(')', "\\)"));
        let exe = r"C:\it's [new]\cablecopy.exe";
        let rule = "New-NetFirewallRule -Direction Inbound -Action Block";
        let e = ps_quote(exe);
        // Everything different from both the defaults and what setup sets.
        // The other ports get ahead, so that the route metric changes too.
        ps(&format!(
            "{find}\
             {rule} -Name 'TCP Query User{{1}}C:\\it''s [new]\\cablecopy.exe' -DisplayName mine -Description 'a b' -Protocol TCP -LocalPort 5000 -Program {e} | Out-Null\n\
             {rule} -Name offrule -DisplayName mine -Enabled False -Program {e} | Out-Null\n\
             Set-NetConnectionProfile -InterfaceIndex $i -NetworkCategory Public -ErrorAction Stop\n\
             Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -InterfaceMetric 37\n\
             Get-NetRoute -DestinationPrefix 169.254.0.0/16 | Where-Object ifIndex -ne $i | Set-NetRoute -RouteMetric 1\n\
             Get-NetRoute -DestinationPrefix 169.254.0.0/16 | Where-Object ifIndex -eq $i | Set-NetRoute -RouteMetric 300\n\
             'ok'"
        ));
        let state = || {
            ps(&format!(
                "{find}$n = Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4\n\
                 \"$((Get-NetConnectionProfile -InterfaceIndex $i).NetworkCategory) $($n.AutomaticMetric) $($n.InterfaceMetric) $((Get-NetRoute -InterfaceIndex $i -DestinationPrefix 169.254.0.0/16).RouteMetric)\"\n\
                 Get-NetFirewallRule -DisplayName mine | Sort-Object Name | ForEach-Object {{ \"$($_.Name) $($_.Enabled) $($_.Action) $($_.Description) $(($_ | Get-NetFirewallPortFilter).LocalPort)\" }}\n\
                 \"made $(@(Get-NetFirewallRule -DisplayName cablecopy* -ErrorAction SilentlyContinue).Count) stored $(Test-Path HKLM:\\SOFTWARE\\cablecopy)\""
            ))
        };
        let go = |undo: bool| {
            let ifs: &[u32] = if undo { &[] } else { &[index] };
            ps(&windows_script_for(&only, 46702, exe, undo, ifs))
        };
        let before = state();
        assert!(before.starts_with("Public Disabled 37 300\n"), "{before}");
        assert!(before.ends_with("made 0 stored False"), "{before}");
        go(false);
        let during = state();
        assert!(during.starts_with("Private Disabled 1 0\n"), "{during}");
        assert!(during.contains("cablecopy.exe False Block"), "{during}");
        assert!(during.ends_with("made 5 stored True"), "{during}");
        // Again: does not take its own values for yours.
        go(false);
        assert_eq!(state(), during);
        go(true);
        assert_eq!(state(), before);
        // And a second undo leaves them alone.
        go(true);
        assert_eq!(state(), before);

        // Port gone at undo: kept for the next one.
        go(false);
        ps(&format!(
            "Disable-NetAdapter -Name {q} -Confirm:$false; 'ok'"
        ));
        go(true);
        ps(&format!(
            "Enable-NetAdapter -Name {q}\n\
             foreach ($n in 1..60) {{ {find} if ((Get-NetConnectionProfile -InterfaceIndex $i -ErrorAction SilentlyContinue | Where-Object Name -notlike 'Identifying*') -and (Get-NetRoute -InterfaceIndex $i -DestinationPrefix 169.254.0.0/16 -ErrorAction SilentlyContinue)) {{ break }}; Start-Sleep 1 }}; 'ok'"
        ));
        println!("back: {}", state());
        go(true);
        let after = state();
        assert!(after.starts_with("Public Disabled 37 "), "{after}");
        assert!(after.ends_with("made 0 stored False"), "{after}");

        // An older version had set 1 and Private and stored nothing.
        ps(&format!(
            "{find}New-NetFirewallRule -DisplayName cablecopy -Direction Inbound -Action Allow | Out-Null\n\
             Set-NetConnectionProfile -InterfaceIndex $i -NetworkCategory Private\n\
             Set-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4 -InterfaceMetric 1; 'ok'"
        ));
        go(false);
        let said = go(true);
        assert!(said.contains("-NetworkCategory Public"), "{said}");
        let after = state();
        assert!(after.starts_with("Private Enabled "), "{after}");
        assert!(after.ends_with("made 0 stored False"), "{after}");
        ps("Remove-NetFirewallRule -DisplayName mine; 'ok'");
    }
}
