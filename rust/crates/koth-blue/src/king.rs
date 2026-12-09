//! Gardien de la couronne : maintient `king.txt` égal à notre pseudo.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::cli::Config;
use crate::{log, sys};

pub struct Stats {
    pub reclaims: u64,
}

pub fn run(cfg: Arc<Config>) {
    let mut stats = Stats { reclaims: 0 };
    let mut immutable_warned = false;
    loop {
        if sys::stop_requested() {
            return;
        }
        match tick(&cfg, &mut immutable_warned) {
            Ok(true) => stats.reclaims += 1,
            Ok(false) => {}
            Err(err) => log::warn(format!("couronne : {err}")),
        }
        if stats.reclaims > 0 && stats.reclaims.is_multiple_of(100) {
            log::dbg(format!("couronne reprise {} fois", stats.reclaims));
        }
        thread::sleep(Duration::from_millis(cfg.king_interval_ms));
    }
}

/// Une vérification. Renvoie true si la couronne a dû être réécrite.
pub fn tick(cfg: &Config, immutable_warned: &mut bool) -> io::Result<bool> {
    let path = &cfg.king;
    let current = fs::read_to_string(path).unwrap_or_default();
    if current.trim() == cfg.name {
        if cfg.immutable {
            ensure_immutable(path, immutable_warned);
        }
        return Ok(false);
    }

    if cfg.dry_run {
        log::hit(format!(
            "la couronne contient '{}' (à reprendre pour '{}')",
            current.trim(),
            cfg.name
        ));
        return Ok(true);
    }

    // Un fichier immutable refuse l'ouverture en écriture comme le rename :
    // il faut retirer le drapeau avant chaque écriture.
    sys::clear_immutable(path);
    write_crown(path, &cfg.name)?;
    if cfg.immutable {
        ensure_immutable(path, immutable_warned);
    }
    log::hit(format!(
        "couronne reprise : '{}' -> '{}'",
        current.trim(),
        cfg.name
    ));
    Ok(true)
}

fn write_crown(path: &Path, name: &str) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    file.write_all(format!("{name}\n").as_bytes())?;
    file.sync_all()
}

fn ensure_immutable(path: &Path, warned: &mut bool) {
    match sys::get_immutable(path) {
        Ok(true) => {}
        Ok(false) => {
            if let Err(err) = sys::set_immutable(path, true) {
                warn_once(warned, format!("bit immutable refusé : {err}"));
            }
        }
        Err(err) => warn_once(
            warned,
            format!("bit immutable indisponible sur ce système de fichiers : {err}"),
        ),
    }
}

fn warn_once(warned: &mut bool, msg: String) {
    if !*warned {
        log::warn(msg);
        *warned = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_for(dir: &Path) -> Config {
        Config {
            name: "alice".to_string(),
            king: dir.join("king.txt"),
            immutable: false,
            ..Config::default()
        }
    }

    #[test]
    fn writes_missing_crown() {
        let dir = std::env::temp_dir().join(format!("kothblue-king-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = cfg_for(&dir);
        let mut warned = false;
        assert!(tick(&cfg, &mut warned).unwrap());
        assert_eq!(fs::read_to_string(&cfg.king).unwrap(), "alice\n");
        assert!(
            !tick(&cfg, &mut warned).unwrap(),
            "la seconde passe ne fait rien"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn overwrites_foreign_crown() {
        let dir = std::env::temp_dir().join(format!("kothblue-king2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let cfg = cfg_for(&dir);
        fs::write(&cfg.king, "bob\n").unwrap();
        let mut warned = false;
        assert!(tick(&cfg, &mut warned).unwrap());
        assert_eq!(fs::read_to_string(&cfg.king).unwrap(), "alice\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dry_run_does_not_write() {
        let dir = std::env::temp_dir().join(format!("kothblue-king3-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut cfg = cfg_for(&dir);
        cfg.dry_run = true;
        fs::write(&cfg.king, "bob\n").unwrap();
        let mut warned = false;
        assert!(tick(&cfg, &mut warned).unwrap());
        assert_eq!(fs::read_to_string(&cfg.king).unwrap(), "bob\n");
        fs::remove_dir_all(&dir).unwrap();
    }
}
