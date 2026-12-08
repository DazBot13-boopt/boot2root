#[path = "enum.rs"]
mod enum_hints;
mod listen;
mod net;
mod ports;
mod shells;
mod web;

use std::net::IpAddr;
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        usage();
        return;
    };
    let rest = &args[1..];

    let code = match cmd.as_str() {
        "scan" => cmd_scan(rest),
        "enum" => cmd_enum(rest),
        "web" => cmd_web(rest),
        "rev" => cmd_rev(rest),
        "listen" => cmd_listen(rest),
        "tty" => {
            listen::tty_cheatsheet();
            0
        }
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        other => {
            eprintln!("koth-red : commande inconnue '{other}'");
            usage();
            2
        }
    };
    std::process::exit(code);
}

fn usage() {
    println!(
        "koth-red {} — côté attaquant de la boîte à outils KoTH (statique, sans dépendance)

UTILISATION :
  koth-red <commande> [options]

ATTAQUE :
  scan <cible> [--ports SPEC] [--timeout MS] [--concurrency N]
                         scan TCP connect par epoll (SPEC : top, all, 80, 1-1024)
  enum <cible> [--ports SPEC] [--timeout MS]
                         scan si besoin, puis bannières + indices de premier essai
  web <url> [-w LISTE] [--timeout MS]
                         en-têtes, fichiers standards, énumération de répertoires
  rev <lhost|me> [port]  reverse shells en une ligne + variante base64
  listen [port] [--shell CHEMIN]
                         écouteur pty : vrai tty, job control, sans rlwrap
  tty                    aide-mémoire d'amélioration du tty

EXEMPLES :
  koth-red scan 10.10.10.5 --ports 1-1000 --concurrency 512
  koth-red enum 10.10.10.5
  koth-red web http://10.10.10.5:8080/ -w /usr/share/wordlists/dirb/common.txt
  koth-red rev me 4444
  koth-red listen 4444",
        env!("CARGO_PKG_VERSION")
    );
}

struct ScanOpts {
    target: String,
    spec: String,
    timeout: Duration,
    concurrency: usize,
}

fn parse_scan_args(args: &[String]) -> Result<ScanOpts, String> {
    let mut opts = ScanOpts {
        target: String::new(),
        spec: "top".to_string(),
        timeout: Duration::from_millis(1500),
        concurrency: 512,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--ports" | "-p" => {
                opts.spec = it.next().ok_or("--ports attend une valeur")?.clone();
            }
            "--timeout" => {
                let raw = it.next().ok_or("--timeout attend une valeur")?;
                let ms: u64 = raw.parse().map_err(|_| format!("délai invalide '{raw}'"))?;
                opts.timeout = Duration::from_millis(ms.max(1));
            }
            "--concurrency" | "-c" => {
                let raw = it.next().ok_or("--concurrency attend une valeur")?;
                opts.concurrency = raw
                    .parse()
                    .map_err(|_| format!("parallélisme invalide '{raw}'"))?;
            }
            other if other.starts_with('-') => return Err(format!("option inconnue '{other}'")),
            other => {
                if opts.target.is_empty() {
                    opts.target = other.to_string();
                } else {
                    return Err(format!("argument inattendu '{other}'"));
                }
            }
        }
    }
    if opts.target.is_empty() {
        return Err("cible manquante".to_string());
    }
    Ok(opts)
}

fn do_scan(opts: &ScanOpts) -> Result<(IpAddr, Vec<u16>), String> {
    let ip = net::resolve(&opts.target).map_err(|e| format!("résolution {} : {e}", opts.target))?;
    let list = ports::parse(&opts.spec)?;
    println!(
        "[*] {} ({} ports, délai {} ms, {} en vol)",
        ip,
        list.len(),
        opts.timeout.as_millis(),
        opts.concurrency
    );

    let started = Instant::now();
    let report = net::scan(
        ip,
        &list,
        opts.timeout,
        opts.concurrency,
        |port, elapsed| {
            println!(
                "  {port:>5}/tcp ouvert  ({:.1} ms)",
                elapsed.as_secs_f64() * 1000.0
            );
        },
    )
    .map_err(|e| format!("scan : {e}"))?;

    println!(
        "[+] {} ouverts, {} fermés, {} filtrés en {:.2}s",
        report.open.len(),
        report.closed,
        report.filtered,
        started.elapsed().as_secs_f64()
    );
    Ok((ip, report.open.iter().map(|(port, _)| *port).collect()))
}

fn cmd_scan(args: &[String]) -> i32 {
    let opts = match parse_scan_args(args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("koth-red scan : {err}");
            return 2;
        }
    };
    match do_scan(&opts) {
        Ok(_) => 0,
        Err(err) => {
            eprintln!("{err}");
            1
        }
    }
}

fn cmd_enum(args: &[String]) -> i32 {
    let mut opts = match parse_scan_args(args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("koth-red enum : {err}");
            return 2;
        }
    };
    opts.timeout = opts.timeout.min(Duration::from_millis(800));
    let (ip, open) = match do_scan(&opts) {
        Ok(result) => result,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    if open.is_empty() {
        println!("rien d'ouvert — essayez --ports all");
        return 0;
    }
    println!();
    enum_hints::run(ip, &open, Duration::from_millis(800));
    0
}

fn cmd_web(args: &[String]) -> i32 {
    let mut url = String::new();
    let mut wordlist: Option<String> = None;
    let mut timeout = Duration::from_secs(6);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-w" | "--wordlist" => match it.next() {
                Some(path) => wordlist = Some(path.clone()),
                None => {
                    eprintln!("koth-red web : -w attend un chemin");
                    return 2;
                }
            },
            "--timeout" => match it.next().and_then(|v| v.parse::<u64>().ok()) {
                Some(secs) => timeout = Duration::from_secs(secs.max(1)),
                None => {
                    eprintln!("koth-red web : --timeout attend des secondes");
                    return 2;
                }
            },
            other if other.starts_with('-') => {
                eprintln!("koth-red web : option inconnue '{other}'");
                return 2;
            }
            other => url = other.to_string(),
        }
    }
    if url.is_empty() {
        eprintln!("koth-red web : url manquante");
        return 2;
    }
    match web::run(&url, wordlist.as_deref(), timeout) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("koth-red web : {err}");
            1
        }
    }
}

fn cmd_rev(args: &[String]) -> i32 {
    let mut host = String::new();
    let mut port: u16 = 4444;
    for (i, arg) in args.iter().enumerate() {
        if i == 0 {
            host = arg.clone();
        } else if let Ok(parsed) = arg.parse::<u16>() {
            port = parsed;
        }
    }
    if host.is_empty() {
        eprintln!("koth-red rev : usage : koth-red rev <lhost|me> [port]");
        return 2;
    }
    if host == "me" {
        match listen::local_ip() {
            Some(ip) => host = ip,
            None => {
                eprintln!("koth-red rev : impossible de détecter une adresse locale, passez-la explicitement");
                return 1;
            }
        }
    }

    println!("=== reverse shells vers {host}:{port} ===");
    for shell in shells::generate(&host, port) {
        println!("{:<12} {}", shell.label, shell.command);
    }
    println!("\nécouteur : koth-red listen {port}");
    0
}

fn cmd_listen(args: &[String]) -> i32 {
    let mut port: u16 = 4444;
    let mut shell = "/bin/bash".to_string();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--shell" => match it.next() {
                Some(path) => shell = path.clone(),
                None => {
                    eprintln!("koth-red listen : --shell attend un chemin");
                    return 2;
                }
            },
            other => match other.parse::<u16>() {
                Ok(parsed) => port = parsed,
                Err(_) => {
                    eprintln!("koth-red listen : port invalide '{other}'");
                    return 2;
                }
            },
        }
    }
    match listen::run(port, &shell) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("koth-red listen : {err}");
            1
        }
    }
}
