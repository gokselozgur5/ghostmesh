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
        "trust" => ops::run_trust(expect_one_arg(&args[2..], "ghostmesh trust <peer_id_hex>")),
        "untrust" => ops::run_untrust(expect_one_arg(
            &args[2..],
            "ghostmesh untrust <peer_id_hex>",
        )),
        "status" => run_status_cmd(&args[2..]),
        "keygen" => {
            expect_no_args(&args[2..], "ghostmesh keygen");
            ops::run_keygen();
        }
        "sim-sync" => {
            expect_no_args(&args[2..], "ghostmesh sim-sync");
            ops::run_sim_sync();
        }
        "pack" => ops::run_pack(expect_one_arg(&args[2..], "ghostmesh pack <file>")),
        "inspect" => run_inspect_cmd(&args[2..]),
        "verify" => {
            let (m, f) =
                expect_two_args(&args[2..], "ghostmesh verify <manifest.json> <source_file>");
            ops::run_verify(m, f);
        }
        "live-demo" => {
            expect_no_args(&args[2..], "ghostmesh live-demo");
            ops::run_live_demo();
        }
        "listen" => run_listen_cmd(&args[2..]),
        "send" => {
            let ([addr, file], allow) = take_allow_untrusted(
                &args[2..],
                "ghostmesh send <addr> <file> [--allow-untrusted]",
            );
            ops::run_send(addr, file, allow);
        }
        "tui" | "monitor" => run_tui_cmd(&args[2..]),
        "discover" => run_discover_cmd(&args[2..]),
        "sync" => run_sync_cmd(&args[2..]),
        "bench" => run_bench_cmd(&args[2..]),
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

fn run_listen_cmd(args: &[String]) {
    const USAGE: &str =
        "ghostmesh listen <addr> [--allow-untrusted] [--out-dir <dir>] [--announce <addr>]";
    let (mut allow, mut addr, mut out_dir, mut announce, mut i) = (false, None, None, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--allow-untrusted" => allow = true,
            "--out-dir" => parse_unique_flag(&mut out_dir, args, &mut i, USAGE),
            "--announce" => parse_unique_flag(&mut announce, args, &mut i, USAGE),
            a if a.starts_with('-') || addr.is_some() => usage_exit(USAGE),
            a => addr = Some(a),
        }
        i += 1;
    }
    let addr = addr.unwrap_or_else(|| usage_exit(USAGE));
    ops::run_listen_with_options(addr, allow, out_dir.map(std::path::Path::new), announce);
}

fn parse_unique_flag<'a>(
    slot: &mut Option<&'a str>,
    args: &'a [String],
    idx: &mut usize,
    usage: &str,
) {
    *idx += 1;
    let raw = args.get(*idx).unwrap_or_else(|| usage_exit(usage));
    if raw.is_empty() || raw.starts_with('-') || slot.replace(raw).is_some() {
        usage_exit(usage);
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

fn expect_one_arg<'a>(args: &'a [String], usage: &str) -> &'a str {
    if args.len() != 1 || args[0].starts_with('-') {
        usage_exit(usage);
    }
    &args[0]
}

fn expect_two_args<'a>(args: &'a [String], usage: &str) -> (&'a str, &'a str) {
    if args.len() != 2 || args[0].starts_with('-') || args[1].starts_with('-') {
        usage_exit(usage);
    }
    (&args[0], &args[1])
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
    const USAGE: &str = "ghostmesh sync <dir> [--json] [--push <addr>] [--allow-untrusted]";
    let (mut json, mut allow, mut push, mut dir, mut i) = (false, false, None, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--json" if !json => json = true,
            "--allow-untrusted" if !allow => allow = true,
            "--push" => parse_unique_flag(&mut push, args, &mut i, USAGE),
            a if a.starts_with('-') || a.is_empty() || dir.is_some() => usage_exit(USAGE),
            a => dir = Some(a),
        }
        i += 1;
    }
    let dir = dir.unwrap_or_else(|| usage_exit(USAGE));
    ops::run_sync_with_options(dir, json, push, allow);
}

fn run_bench_cmd(args: &[String]) {
    const USAGE: &str = "ghostmesh bench [--bytes N] [--json]";
    let (mut json, mut bytes, mut i) = (false, None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--json" if !json => json = true,
            "--bytes" if bytes.is_none() => {
                let n = parse_u64_flag(args, &mut i, USAGE);
                if !(1..=ops::MAX_BENCH_BYTES as u64).contains(&n) {
                    usage_exit(USAGE);
                }
                bytes = Some(n as usize);
            }
            _ => usage_exit(USAGE),
        }
        i += 1;
    }
    ops::run_bench(bytes.unwrap_or(ops::DEFAULT_BENCH_BYTES), json);
}

fn run_status_cmd(args: &[String]) {
    const USAGE: &str = "ghostmesh status [--json]";
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" if !json => json = true,
            _ => usage_exit(USAGE),
        }
    }
    ops::run_status(json);
}

fn run_inspect_cmd(args: &[String]) {
    const USAGE: &str = "ghostmesh inspect <manifest> [--json]";
    let (mut json, mut manifest) = (false, None);
    for arg in args {
        match arg.as_str() {
            "--json" if !json => json = true,
            a if a.starts_with('-') || a.is_empty() || manifest.is_some() => usage_exit(USAGE),
            a => manifest = Some(a),
        }
    }
    let manifest = manifest.unwrap_or_else(|| usage_exit(USAGE));
    ops::run_inspect(manifest, json);
}

fn take_allow_untrusted<'a, const N: usize>(
    args: &'a [String],
    usage: &str,
) -> ([&'a str; N], bool) {
    let (mut pos, mut allow) = (Vec::new(), false);
    for arg in args {
        if arg == "--allow-untrusted" {
            allow = true;
        } else if arg.starts_with('-') {
            usage_exit(usage);
        } else {
            pos.push(arg.as_str());
        }
    }
    let arr: [&str; N] = pos.try_into().unwrap_or_else(|_| usage_exit(usage));
    (arr, allow)
}
