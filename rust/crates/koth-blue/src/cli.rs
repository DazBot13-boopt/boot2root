use std::path::PathBuf;

pub const DEFAULT_KING: &str = "/root/king.txt";

#[derive(Debug, Clone)]
pub struct Config {
    pub name: String,
    pub king: PathBuf,
    pub king_interval_ms: u64,
    pub immutable: bool,
    pub watch_files: Vec<PathBuf>,
    pub watch_dirs: Vec<PathBuf>,
    pub verify_secs: u64,
    pub purge_new: bool,
    pub proc_interval_ms: u64,
    pub kill: bool,
    pub kill_conns: bool,
    pub allow_ports: Vec<u16>,
    pub dry_run: bool,
    pub daemon: bool,
    pub pidfile: Option<PathBuf>,
    pub logfile: Option<PathBuf>,
    pub verbose: bool,
    pub once: bool,
    pub proc_name: String,
    pub no_king: bool,
    pub no_integrity: bool,
    pub no_hunter: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            name: String::new(),
            king: PathBuf::from(DEFAULT_KING),
            king_interval_ms: 500,
            immutable: true,
            watch_files: default_watch_files(),
            watch_dirs: default_watch_dirs(),
            verify_secs: 30,
            purge_new: false,
            proc_interval_ms: 2000,
            kill: false,
            kill_conns: false,
            allow_ports: Vec::new(),
            dry_run: false,
            daemon: false,
            pidfile: None,
            logfile: None,
            verbose: false,
            once: false,
            proc_name: ".k".to_string(),
            no_king: false,
            no_integrity: false,
            no_hunter: false,
        }
    }
}

fn default_watch_files() -> Vec<PathBuf> {
    [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/crontab",
        "/etc/ssh/sshd_config",
        "/etc/ld.so.preload",
        "/etc/rc.local",
        "/root/.ssh/authorized_keys",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

fn default_watch_dirs() -> Vec<PathBuf> {
    [
        "/etc/sudoers.d",
        "/etc/cron.d",
        "/etc/cron.hourly",
        "/etc/cron.daily",
        "/etc/cron.weekly",
        "/etc/cron.monthly",
        "/etc/profile.d",
        "/etc/systemd/system",
    ]
    .iter()
    .map(PathBuf::from)
    .collect()
}

/// Ajoute `/home/*/.ssh/authorized_keys`, impossible à lister statiquement.
pub fn expand_home_keys(cfg: &mut Config) {
    let Ok(entries) = std::fs::read_dir("/home") else {
        return;
    };
    for entry in entries.flatten() {
        let keys = entry.path().join(".ssh/authorized_keys");
        if keys.exists() {
            cfg.watch_files.push(keys);
        }
    }
}

pub fn usage() {
    println!(
        "koth-blue {} — défenseur King of the Hill (statique, sans dépendance)

UTILISATION :
  koth-blue <pseudo> [options]

COURONNE :
  --king <chemin>        fichier couronne (défaut {DEFAULT_KING})
  --interval-ms <n>      période de vérification (défaut 500)
  --no-immutable         ne pas poser le bit immutable

INTÉGRITÉ :
  --watch <chemin>       fichier supplémentaire à protéger (répétable)
  --watch-dir <chemin>   dossier supplémentaire à surveiller (répétable)
  --no-default-watch     retire la liste intégrée
  --verify-secs <n>      période de re-vérification complète (défaut 30)
  --purge-new            supprime les fichiers inattendus des dossiers surveillés

CHASSEUR :
  --proc-interval-ms <n> période d'analyse des processus (défaut 2000)
  --kill                 tue les processus qui ressemblent à un reverse shell
  --kill-conns           tue le propriétaire de toute nouvelle connexion sortante
  --allow-port <p>       port sortant considéré comme légitime (répétable)

PROCESSUS :
  --daemon               double fork, détache, survit à la déconnexion
  --pidfile <chemin>     fichier pid (défaut /dev/shm/.k.pid en mode démon)
  --log <chemin>         ajoute les journaux dans un fichier
  --proc-name <s>        nom comm, 15 caractères maximum (défaut .k)
  --once                 une passe par module puis sortie
  --dry-run              signale seulement, n'écrit jamais
  -v, --verbose          sortie de débogage
  -h, --help             cette aide

MODULES :
  --no-king  --no-integrity  --no-hunter",
        env!("CARGO_PKG_VERSION")
    );
}

pub fn parse<I: Iterator<Item = String>>(args: I) -> Result<Option<Config>, String> {
    let mut cfg = Config::default();
    let mut it = args.peekable();
    let mut extra_files = Vec::new();
    let mut extra_dirs = Vec::new();

    while let Some(arg) = it.next() {
        let mut value = |flag: &str| -> Result<String, String> {
            it.next().ok_or_else(|| format!("{flag} attend une valeur"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(None),
            "--king" => cfg.king = PathBuf::from(value("--king")?),
            "--interval-ms" => cfg.king_interval_ms = num(&value("--interval-ms")?)?,
            "--no-immutable" => cfg.immutable = false,
            "--watch" => extra_files.push(PathBuf::from(value("--watch")?)),
            "--watch-dir" => extra_dirs.push(PathBuf::from(value("--watch-dir")?)),
            "--no-default-watch" => {
                cfg.watch_files.clear();
                cfg.watch_dirs.clear();
            }
            "--verify-secs" => cfg.verify_secs = num(&value("--verify-secs")?)?,
            "--purge-new" => cfg.purge_new = true,
            "--proc-interval-ms" => cfg.proc_interval_ms = num(&value("--proc-interval-ms")?)?,
            "--kill" => cfg.kill = true,
            "--kill-conns" => cfg.kill_conns = true,
            "--allow-port" => cfg.allow_ports.push(num(&value("--allow-port")?)?),
            "--daemon" => cfg.daemon = true,
            "--pidfile" => cfg.pidfile = Some(PathBuf::from(value("--pidfile")?)),
            "--log" => cfg.logfile = Some(PathBuf::from(value("--log")?)),
            "--proc-name" => cfg.proc_name = value("--proc-name")?,
            "--once" => cfg.once = true,
            "--dry-run" => cfg.dry_run = true,
            "-v" | "--verbose" => cfg.verbose = true,
            "--no-king" => cfg.no_king = true,
            "--no-integrity" => cfg.no_integrity = true,
            "--no-hunter" => cfg.no_hunter = true,
            other if other.starts_with('-') => return Err(format!("option inconnue '{other}'")),
            other => {
                if cfg.name.is_empty() {
                    cfg.name = other.to_string();
                } else {
                    return Err(format!("argument inattendu '{other}'"));
                }
            }
        }
    }

    if cfg.name.is_empty() {
        return Err("pseudo manquant — le nom écrit dans la couronne".to_string());
    }
    if cfg.proc_name.len() > 15 {
        return Err("--proc-name est limité à 15 octets par le noyau".to_string());
    }
    cfg.watch_files.extend(extra_files);
    cfg.watch_dirs.extend(extra_dirs);
    Ok(Some(cfg))
}

fn num<T: std::str::FromStr>(raw: &str) -> Result<T, String> {
    raw.parse::<T>()
        .map_err(|_| format!("nombre invalide '{raw}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_vec(args: &[&str]) -> Result<Option<Config>, String> {
        parse(args.iter().map(|s| s.to_string()))
    }

    #[test]
    fn name_and_defaults() {
        let cfg = parse_vec(&["alice"]).unwrap().unwrap();
        assert_eq!(cfg.name, "alice");
        assert_eq!(cfg.king, PathBuf::from("/root/king.txt"));
        assert!(cfg.immutable);
        assert!(cfg.watch_files.iter().any(|p| p.ends_with("/etc/shadow")));
    }

    #[test]
    fn flags_are_parsed() {
        let cfg = parse_vec(&[
            "bob",
            "--king",
            "/tmp/k.txt",
            "--interval-ms",
            "250",
            "--no-immutable",
            "--kill",
            "--allow-port",
            "443",
            "--watch",
            "/tmp/x",
        ])
        .unwrap()
        .unwrap();
        assert_eq!(cfg.king, PathBuf::from("/tmp/k.txt"));
        assert_eq!(cfg.king_interval_ms, 250);
        assert!(!cfg.immutable);
        assert!(cfg.kill);
        assert_eq!(cfg.allow_ports, vec![443]);
        assert!(cfg.watch_files.contains(&PathBuf::from("/tmp/x")));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse_vec(&[]).is_err());
        assert!(parse_vec(&["alice", "--nope"]).is_err());
        assert!(parse_vec(&["alice", "bob"]).is_err());
        assert!(parse_vec(&["alice", "--interval-ms", "abc"]).is_err());
        assert!(parse_vec(&["alice", "--proc-name", "0123456789abcdef"]).is_err());
    }
}
