pub mod config;
pub mod discover;
pub mod monitor;
pub mod ops;

use std::env;

fn main() {
    let args: Vec<String> = env::args_os()
        .map(|arg| {
            arg.into_string().unwrap_or_else(|_| {
                eprintln!("invalid non-UTF-8 CLI argument");
                std::process::exit(1);
            })
        })
        .collect();
    if args.len() < 2 {
        ops::print_usage();
        return;
    }

    match args[1].as_str() {
        "init" => run_init_cmd(&args[2..]),
        "trust" => {
            if args.len() < 3 {
                eprintln!("Usage: ghostmesh trust <peer_id_hex>");
                std::process::exit(1);
            }
            ops::run_trust(&args[2]);
        }
        "keygen" => {
            expect_no_args(&args[2..], "ghostmesh keygen");
            ops::run_keygen();
        }
        "sim-sync" => {
            expect_no_args(&args[2..], "ghostmesh sim-sync");
            ops::run_sim_sync();
        }
        "pack" => {
            if args.len() < 3 {
                eprintln!("Usage: ghostmesh pack <file>");
                std::process::exit(1);
            }
            ops::run_pack(&args[2]);
        }
        "verify" => {
            if args.len() < 4 {
                eprintln!("Usage: ghostmesh verify <manifest.json> <source_file>");
                std::process::exit(1);
            }
            ops::run_verify(&args[2], &args[3]);
        }
        "live-demo" => {
            expect_no_args(&args[2..], "ghostmesh live-demo");
            ops::run_live_demo();
        }
        "listen" => {
            if args.len() < 3 {
                eprintln!("Usage: ghostmesh listen <addr>");
                std::process::exit(1);
            }
            ops::run_listen(&args[2]);
        }
        "send" => {
            if args.len() < 4 {
                eprintln!("Usage: ghostmesh send <addr> <file>");
                std::process::exit(1);
            }
            ops::run_send(&args[2], &args[3]);
        }
        "tui" | "monitor" => run_tui_cmd(&args[2..]),
        "discover" => run_discover_cmd(&args[2..]),
        "sync" => run_sync_cmd(&args[2..]),
        _ => {
            ops::print_usage();
            std::process::exit(1);
        }
    }
}

fn run_tui_cmd(args: &[String]) {
    const USAGE: &str = "ghostmesh tui [--demo] [--ticks N]";
    let (mut demo, mut ticks, mut i) = (false, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => demo = true,
            "--ticks" => ticks = Some(parse_u64_flag(args, &mut i, USAGE)),
            _ => usage_exit(USAGE),
        }
        i += 1;
    }
    if demo {
        monitor::run_monitor(ticks);
    } else {
        monitor::run_live_monitor(ticks);
    }
}

fn parse_u64_flag(args: &[String], idx: &mut usize, usage: &str) -> u64 {
    *idx += 1;
    let raw = args.get(*idx).unwrap_or_else(|| usage_exit(usage));
    raw.parse::<u64>().unwrap_or_else(|_| usage_exit(usage))
}

fn run_discover_cmd(args: &[String]) {
    const USAGE: &str = "ghostmesh discover [--timeout-ms N] [--json]";
    let (mut json, mut timeout_ms, mut i) = (false, 1500, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--timeout-ms" => timeout_ms = parse_u64_flag(args, &mut i, USAGE),
            _ => usage_exit(USAGE),
        }
        i += 1;
    }
    discover::run_discover(timeout_ms, json);
}

fn usage_exit(usage: &str) -> ! {
    eprintln!("Usage: {usage}");
    std::process::exit(1);
}

fn expect_no_args(args: &[String], usage: &str) {
    if !args.is_empty() {
        usage_exit(usage);
    }
}

fn run_init_cmd(args: &[String]) {
    let mut force = false;
    for arg in args {
        match arg.as_str() {
            "--force" => force = true,
            _ => usage_exit("ghostmesh init [--force]"),
        }
    }
    ops::run_init(force);
}

fn run_sync_cmd(args: &[String]) {
    const USAGE: &str = "ghostmesh sync <dir> [--json]";
    let (mut json, mut dir) = (false, None);
    for arg in args {
        if arg == "--json" {
            json = true;
        } else if arg.starts_with('-') || dir.is_some() {
            usage_exit(USAGE);
        } else {
            dir = Some(arg.as_str());
        }
    }
    ops::run_sync(dir.unwrap_or_else(|| usage_exit(USAGE)), json);
}
