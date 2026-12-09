mod cli;
mod hunter;
mod integrity;
mod king;
mod log;
mod procfs;
mod sys;

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = match cli::parse(args.into_iter()) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => {
            cli::usage();
            return;
        }
        Err(err) => {
            eprintln!("koth-blue : {err}");
            eprintln!("essayez : koth-blue --help");
            std::process::exit(2);
        }
    };

    // Le fork n'est sûr qu'avant tout thread ou verrou.
    if cfg.daemon {
        if let Err(err) = sys::daemonize() {
            eprintln!("koth-blue : démonisation impossible : {err}");
            std::process::exit(1);
        }
    }

    if let Err(err) = log::init(cfg.logfile.as_deref(), cfg.verbose) {
        eprintln!("koth-blue : ouverture du journal impossible : {err}");
        std::process::exit(1);
    }
    cli::expand_home_keys(&mut cfg);
    sys::set_process_name(&cfg.proc_name);
    sys::install_signals();

    if sys::uid() != 0 {
        log::warn("pas root : le bit immutable, les restaurations /etc et les kills échoueront");
    }

    let cfg = Arc::new(cfg);
    let pidfile = pidfile_path(&cfg);
    if let Some(path) = &pidfile {
        let _ = fs::write(path, format!("{}\n", std::process::id()));
    }

    log::info(format!(
        "koth-blue {} — pseudo='{}' couronne='{}'",
        env!("CARGO_PKG_VERSION"),
        cfg.name,
        cfg.king.display()
    ));

    if cfg.once {
        run_once(&cfg);
    } else {
        run_forever(&cfg);
    }

    if let Some(path) = &pidfile {
        let _ = fs::remove_file(path);
    }
}

fn run_forever(cfg: &Arc<cli::Config>) {
    if cfg.no_king && cfg.no_integrity && cfg.no_hunter {
        log::warn("tous les modules sont désactivés, rien à faire");
        return;
    }

    let mut handles = Vec::new();
    if !cfg.no_king {
        let c = Arc::clone(cfg);
        handles.push(spawn("king", move || king::run(c)));
    }
    if !cfg.no_integrity {
        let c = Arc::clone(cfg);
        handles.push(spawn("integrity", move || integrity::run(c)));
    }
    if !cfg.no_hunter {
        let c = Arc::clone(cfg);
        handles.push(spawn("hunter", move || hunter::run(c)));
    }

    for handle in handles {
        let _ = handle.join();
    }
    log::info("arrêté");
}

fn spawn<F>(name: &str, body: F) -> thread::JoinHandle<()>
where
    F: FnOnce() + Send + 'static,
{
    thread::Builder::new()
        .name(name.to_string())
        .spawn(body)
        .unwrap_or_else(|err| {
            log::warn(format!("démarrage du thread {name} impossible : {err}"));
            thread::spawn(|| {})
        })
}

fn run_once(cfg: &cli::Config) {
    let mut immutable_warned = false;
    if !cfg.no_king {
        match king::tick(cfg, &mut immutable_warned) {
            Ok(true) if cfg.dry_run => log::info("couronne : reprise possible (simulation)"),
            Ok(true) => log::info("couronne : reprise"),
            Ok(false) => log::info("couronne : déjà à nous"),
            Err(err) => log::warn(format!("couronne : {err}")),
        }
    }
    if !cfg.no_integrity {
        let baseline = integrity::build(cfg);
        integrity::verify_all(cfg, &baseline);
    }
    if !cfg.no_hunter {
        let hits = hunter::once(cfg);
        log::info(format!("chasseur : {hits} trouvaille(s)"));
    }
}

fn pidfile_path(cfg: &cli::Config) -> Option<PathBuf> {
    cfg.pidfile.clone().or_else(|| {
        if cfg.daemon {
            Some(PathBuf::from("/dev/shm/.k.pid"))
        } else {
            None
        }
    })
}
