//! Alfa Manager: a small GUI for an Alfa AWUS036H (RTL8187L) Wi-Fi adapter.
//! Lists nearby access points with their signal quality.

mod alerts;
mod analysis;
mod analysis_ui;
mod ap;
mod ap_details;
mod ap_engine;
mod app;
mod card;
mod card_ui;
mod details_ui;
mod device;
mod domains;
mod export;
mod frame_info;
mod frames;
mod history;
mod ids;
mod monitor;
mod monitor_helper;
mod monitor_ui;
mod netdev;
mod netlog;
mod nl80211;
mod oui;
mod png;
mod privacy;
mod privileged;
mod quic;
mod rawio;
mod scanner;
mod settings;
mod setup;
mod sites;
mod sites_ui;
mod softap;
mod softap_helper;
mod softap_ui;
mod stats;
mod stats_ui;
mod theme;

use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use eframe::egui;

const USAGE: &str = "\
alfa-manager: list nearby Wi-Fi access points and their signal quality

USAGE:
    alfa-manager [OPTIONS]

OPTIONS:
    -i, --iface <NAME>      Interface to use (default: the Alfa AWUS036H if present)
    -l, --list              Print the access points to the terminal instead of opening a window
        --json              With --list: print JSON instead (for scripts)
        --card              Open the Card settings panel at start
        --tab <networks|channels|stats>
                            Start on the Networks list, the Channels view or Stats
        --history <session|all-time>
                            Show this session's history or every network remembered
        --select <BSSID>    Open the details of this access point at start
        --demo <devices|websites|setup|capture|frames|roaming>  Show a pretend
                            Alfa with made-up data: the soft AP (devices, websites,
                            setup) or a capture (security, frames, roaming tab).
                            Changes nothing
        --screenshot <FILE> Open the window, save a PNG of it once results are in, then exit
        --screenshot-delay <SECS>
                            How long to run before taking that screenshot (default 4)
    -h, --help              Show this help
";

struct Args {
    iface: Option<String>,
    list: bool,
    json: bool,
    screenshot: Option<PathBuf>,
    screenshot_delay: Duration,
    helper: Option<Vec<String>>,
    card: bool,
    tab: Option<String>,
    history_all: bool,
    select: Option<[u8; 6]>,
    demo: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        iface: None,
        list: false,
        json: false,
        screenshot: None,
        screenshot_delay: Duration::from_secs(4),
        helper: None,
        card: false,
        tab: None,
        history_all: false,
        select: None,
        demo: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            // Internal: privileged card changes, run as root through pkexec.
            // Everything after it belongs to the helper.
            "--helper" => {
                args.helper = Some(it.by_ref().collect());
            }
            "-i" | "--iface" => args.iface = Some(it.next().ok_or("--iface needs a name")?),
            "-l" | "--list" => args.list = true,
            "--json" => args.json = true,
            "--card" => args.card = true,
            "--tab" => {
                let t = it.next().unwrap_or_default();
                if !["networks", "channels", "stats"].contains(&t.as_str()) {
                    return Err("--tab needs `networks`, `channels` or `stats`".into());
                }
                args.tab = Some(t);
            }
            "--history" => {
                args.history_all = match it.next().as_deref() {
                    Some("all-time") => true,
                    Some("session") => false,
                    _ => return Err("--history needs `session` or `all-time`".into()),
                }
            }
            "--demo" => match it.next().as_deref() {
                Some(v @ ("devices" | "websites" | "setup" | "capture" | "frames" | "roaming")) => {
                    args.demo = Some(v.to_string())
                }
                _ => {
                    return Err(
                        "--demo needs devices, websites, setup, capture, frames or roaming".into(),
                    );
                }
            },
            "--select" => {
                let mac = it.next().ok_or("--select needs a BSSID")?;
                args.select =
                    Some(netdev::parse_mac(&mac).ok_or(format!("`{mac}` is not a BSSID"))?);
            }
            "--screenshot" => {
                args.screenshot = Some(it.next().ok_or("--screenshot needs a file")?.into())
            }
            "--screenshot-delay" => {
                let secs = it.next().ok_or("--screenshot-delay needs seconds")?;
                let secs: u64 = secs
                    .parse()
                    .map_err(|_| format!("--screenshot-delay: `{secs}` is not a number"))?;
                args.screenshot_delay = Duration::from_secs(secs);
            }
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            other => return Err(format!("unknown option `{other}`\n\n{USAGE}")),
        }
    }
    Ok(args)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if let Some(helper_args) = &args.helper {
        // The long-running capture helper; everything else is a one-shot action.
        if let [cmd, iface] = helper_args.as_slice()
            && cmd == "monitor-session"
        {
            return match privileged::check_iface(iface) {
                Ok(iface) => monitor_helper::run(&iface),
                Err(e) => {
                    eprintln!("error {e}");
                    ExitCode::from(2)
                }
            };
        }
        if helper_args.first().is_some_and(|c| c == "softap") {
            return softap_helper::run(&helper_args[1..]);
        }
        if helper_args.first().is_some_and(|c| c == "setup") {
            return setup::helper_main(&helper_args[1..]);
        }
        return privileged::helper_main(helper_args);
    }
    setup::note_start();
    oui::preload();
    if args.list {
        return list(args.iface, args.json);
    }

    // Screenshot runs read the settings but never write them.
    let (saved, settings_problem) = app::load_saved();
    let size = saved
        .window
        .filter(|[w, h]| *w >= 760.0 && *h >= 480.0 && *w < 10_000.0 && *h < 10_000.0)
        .unwrap_or([1180.0, 800.0]);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Alfa Manager")
            .with_app_id("alfa-manager")
            .with_inner_size(size)
            .with_min_inner_size([760.0, 480.0]),
        ..Default::default()
    };
    let opts = app::Options {
        saved,
        settings_problem,
        iface: args.iface,
        screenshot: args.screenshot,
        screenshot_delay: args.screenshot_delay,
        card_open: args.card,
        tab: args.tab.clone(),
        history_all: args.history_all,
        select: args.select,
        demo: args.demo,
    };
    let result = eframe::run_native(
        "Alfa Manager",
        options,
        Box::new(|cc| {
            theme::install(&cc.egui_ctx);
            Ok(Box::new(app::AlfaApp::new(cc, opts)))
        }),
    );
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("alfa-manager: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--list`: request one scan, wait for it, print a table.
fn list(iface: Option<String>, json: bool) -> ExitCode {
    let handle = scanner::spawn(iface, None, || {});
    // The worker scans once on start; give the radio time to sweep 2.4 GHz.
    let mut snap = scanner::Snapshot::default();
    for _ in 0..6 {
        thread::sleep(Duration::from_secs(1));
        while let Ok(s) = handle.snapshots.try_recv() {
            snap = s;
        }
    }

    if let Some(err) = &snap.error {
        eprintln!("{err}");
        return ExitCode::FAILURE;
    }
    if json {
        return list_json(snap);
    }
    if let Some(iface) = snap.selected_iface() {
        println!("{}  ·  {}", iface.label(), iface.details());
    }
    if let Some(reg) = &snap.reg {
        println!("Country (regulatory domain): {}", reg.alpha2);
    }
    if let Some(scan) = &snap.scan {
        println!("{}", scan.text);
    }
    println!();

    let mut aps = snap.aps;
    aps.sort_by(|a, b| {
        let key = |x: &ap::AccessPoint| x.signal_dbm.unwrap_or(f32::MIN);
        key(b).total_cmp(&key(a))
    });
    println!(
        "{:<32} {:<17} {:<14} {:>3} {:>8} {:>4}  {:<16} {:<10} {:>6}",
        "SSID", "BSSID", "VENDOR", "CH", "SIGNAL", "QUAL", "SECURITY", "STANDARD", "SEEN"
    );
    let twins = analysis::twin_flags(&aps);
    for a in &aps {
        let mut sec = a.security.clone();
        if a.wps {
            sec.push_str(" +WPS");
        }
        let vendor = oui::vendor(&a.bssid).map(oui::short).unwrap_or_default();
        println!(
            "{:<32} {:<17} {:<14} {:>3} {:>8} {:>3}%  {:<16} {:<10} {:>5.1}s{}",
            truncate(a.ssid_display(), 32),
            a.bssid_str(),
            truncate(&vendor, 14),
            a.channel.map(|c| c.to_string()).unwrap_or_default(),
            a.signal_dbm
                .map(|d| format!("{d:.0} dBm"))
                .unwrap_or_else(|| "n/a".into()),
            a.quality,
            sec,
            a.standards,
            a.seen_ms_ago.unwrap_or(0) as f32 / 1000.0,
            if a.associated { "  (connected)" } else { "" },
        );
    }
    println!("\n{} BSSIDs", aps.len());
    for (bssid, t) in &twins {
        let tag = match t.level {
            analysis::TwinLevel::Warn => "WARNING",
            analysis::TwinLevel::Note => "note",
        };
        println!("{tag} {}: {}", ap::format_mac(bssid), t.reason);
    }
    ExitCode::SUCCESS
}

/// `--list --json`: one JSON document on stdout.
fn list_json(snap: scanner::Snapshot) -> ExitCode {
    let mut aps = snap.aps.clone();
    aps.sort_by(|a, b| {
        let key = |x: &ap::AccessPoint| x.signal_dbm.unwrap_or(f32::MIN);
        key(b).total_cmp(&key(a))
    });
    let refs: Vec<&ap::AccessPoint> = aps.iter().collect();
    let warnings: Vec<serde_json::Value> = analysis::twin_flags(&aps)
        .iter()
        .map(|(bssid, t)| {
            serde_json::json!({
                "bssid": ap::format_mac(bssid),
                "level": match t.level {
                    analysis::TwinLevel::Warn => "possible-evil-twin",
                    analysis::TwinLevel::Note => "different-maker",
                },
                "reason": t.reason,
            })
        })
        .collect();
    let interface = snap.selected_iface().map(|i| {
        serde_json::json!({
            "name": i.name,
            "driver": i.driver,
            "mac": i.mac_str(),
            "mode": i.mode.as_str(),
            "alfa_awus036h": i.is_alfa_awus036h(),
        })
    });
    let doc = serde_json::json!({
        "interface": interface,
        "country": snap.reg.as_ref().map(|r| r.alpha2.clone()),
        "scan": snap.scan.as_ref().map(|s| s.text.clone()),
        "networks": export::list_rows(&refs),
        "warnings": warnings,
    });
    match serde_json::to_string_pretty(&doc) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('…');
        t
    }
}
