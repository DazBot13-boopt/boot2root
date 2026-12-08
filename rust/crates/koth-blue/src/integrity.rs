//! Surveillance d'intégrité : inotify sur la surface de persistance, avec une
//! empreinte en mémoire et restauration automatique.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::cli::Config;
use crate::log;
use crate::sys::{self, Inotify};

const WATCH_FILE_MASK: u32 =
    sys::IN_MODIFY | sys::IN_CLOSE_WRITE | sys::IN_ATTRIB | sys::IN_DELETE_SELF | sys::IN_MOVE_SELF;
const MAX_DIR_FILE_BYTES: u64 = 256 * 1024;
const WATCH_DIR_MASK: u32 = sys::IN_CREATE
    | sys::IN_DELETE
    | sys::IN_MOVED_TO
    | sys::IN_MOVED_FROM
    | sys::IN_MODIFY
    | sys::IN_CLOSE_WRITE;

#[derive(Clone)]
pub struct Snapshot {
    pub bytes: Vec<u8>,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub immutable: bool,
}

pub struct Baseline {
    pub files: HashMap<PathBuf, Snapshot>,
    pub dirs: HashMap<PathBuf, Vec<OsString>>,
}

enum Target {
    File(PathBuf),
    Dir(PathBuf),
}

pub fn capture(path: &Path) -> io::Result<Snapshot> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "déjà un lien symbolique, empreinte refusée",
        ));
    }
    Ok(Snapshot {
        bytes: fs::read(path)?,
        mode: meta.mode(),
        uid: meta.uid(),
        gid: meta.gid(),
        immutable: sys::get_immutable(path).unwrap_or(false),
    })
}

pub fn build(cfg: &Config) -> Baseline {
    let mut files = HashMap::new();
    for path in &cfg.watch_files {
        match capture(path) {
            Ok(snap) => {
                files.insert(path.clone(), snap);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                log::dbg(format!("ignoré {} (absent)", path.display()));
            }
            Err(err) => log::warn(format!("empreinte impossible {} : {err}", path.display())),
        }
    }

    let mut dirs = HashMap::new();
    for dir in &cfg.watch_dirs {
        match fs::read_dir(dir) {
            Ok(entries) => {
                let names: Vec<OsString> = entries
                    .flatten()
                    .map(|e| e.file_name())
                    .filter(|n| !is_noise(n))
                    .collect();
                // Les fichiers déjà présents dans un dossier surveillé sont aussi
                // empreintés, sinon modifier un cron existant passe inaperçu.
                for name in &names {
                    let path = dir.join(name);
                    let Ok(meta) = fs::symlink_metadata(&path) else {
                        continue;
                    };
                    if !meta.is_file() || meta.len() > MAX_DIR_FILE_BYTES {
                        continue;
                    }
                    if let Ok(snap) = capture(&path) {
                        files.insert(path, snap);
                    }
                }
                dirs.insert(dir.clone(), names);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => log::warn(format!("liste impossible {} : {err}", dir.display())),
        }
    }

    log::info(format!(
        "empreinte : {} fichier(s), {} dossier(s)",
        files.len(),
        dirs.len()
    ));
    Baseline { files, dirs }
}

pub fn run(cfg: Arc<Config>) {
    let baseline = Arc::new(build(&cfg));
    let inotify = match Inotify::new() {
        Ok(i) => i,
        Err(err) => {
            log::warn(format!(
                "inotify indisponible ({err}), bascule en scrutation"
            ));
            poll_only(&cfg, &baseline);
            return;
        }
    };

    let mut targets: HashMap<i32, Target> = HashMap::new();
    for path in baseline.files.keys() {
        match inotify.add(path, WATCH_FILE_MASK) {
            Ok(wd) => {
                targets.insert(wd, Target::File(path.clone()));
            }
            Err(err) => log::warn(format!("surveillance {} : {err}", path.display())),
        }
    }
    for dir in baseline.dirs.keys() {
        match inotify.add(dir, WATCH_DIR_MASK) {
            Ok(wd) => {
                targets.insert(wd, Target::Dir(dir.clone()));
            }
            Err(err) => log::warn(format!("surveillance {} : {err}", dir.display())),
        }
    }

    let mut cooldown: HashMap<PathBuf, Instant> = HashMap::new();
    let mut next_verify = Instant::now() + Duration::from_secs(cfg.verify_secs);
    let mut buf = [0u8; 8192];

    while !sys::stop_requested() {
        match inotify.read_events(&mut buf) {
            Ok(0) => {}
            Ok(n) => handle_events(&cfg, &baseline, &targets, &buf[..n], &mut cooldown),
            Err(err) if err.kind() == ErrorKind::WouldBlock => {}
            Err(err) => log::warn(format!("lecture inotify : {err}")),
        }

        if Instant::now() >= next_verify {
            verify_all(&cfg, &baseline);
            next_verify = Instant::now() + Duration::from_secs(cfg.verify_secs);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn poll_only(cfg: &Config, baseline: &Baseline) {
    while !sys::stop_requested() {
        verify_all(cfg, baseline);
        thread::sleep(Duration::from_secs(cfg.verify_secs.max(1)));
    }
}

/// Passe complète sur l'empreinte. C'est le filet de sécurité pour les
/// événements qu'inotify peut manquer (renommage du parent, montage).
pub fn verify_all(cfg: &Config, baseline: &Baseline) {
    for (path, snap) in &baseline.files {
        if let Err(err) = verify_file(cfg, path, snap) {
            log::warn(format!("vérification {} : {err}", path.display()));
        }
    }
}

pub fn verify_file(cfg: &Config, path: &Path, snap: &Snapshot) -> io::Result<bool> {
    let same = match fs::symlink_metadata(path) {
        Ok(meta) => {
            !meta.file_type().is_symlink()
                && meta.is_file()
                && (meta.mode() & 0o7777) == (snap.mode & 0o7777)
                && fs::read(path).map(|b| b == snap.bytes).unwrap_or(false)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(err) => return Err(err),
    };
    if same {
        return Ok(false);
    }

    if cfg.dry_run {
        log::hit(format!("altéré (simulation) : {}", path.display()));
        return Ok(true);
    }
    restore(path, snap)?;
    log::hit(format!("restauré {}", path.display()));
    Ok(true)
}

fn restore(path: &Path, snap: &Snapshot) -> io::Result<()> {
    let meta = fs::symlink_metadata(path).ok();
    let replace = match &meta {
        None => true,
        Some(m) => m.file_type().is_symlink() || !m.is_file(),
    };

    if meta.is_some() {
        sys::clear_immutable(path);
    }

    if replace {
        if meta.map(|m| m.file_type().is_symlink()).unwrap_or(false) {
            fs::remove_file(path)?;
        }
        let parent = path.parent().unwrap_or(Path::new("/"));
        let tmp = parent.join(format!(".{}.kothblue.tmp", file_name(path)));
        {
            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)?;
            file.write_all(&snap.bytes)?;
            file.sync_all()?;
        }
        let _ = sys::chown(&tmp, snap.uid, snap.gid);
        fs::set_permissions(&tmp, fs::Permissions::from_mode(snap.mode & 0o7777))?;
        fs::rename(&tmp, path)?;
    } else {
        // La réécriture sur place garde l'inode, donc la surveillance reste valide.
        let mut file = OpenOptions::new().write(true).truncate(true).open(path)?;
        file.write_all(&snap.bytes)?;
        file.sync_all()?;
        let _ = sys::chown(path, snap.uid, snap.gid);
        fs::set_permissions(path, fs::Permissions::from_mode(snap.mode & 0o7777))?;
    }

    if snap.immutable {
        let _ = sys::set_immutable(path, true);
    }
    Ok(())
}

fn handle_events(
    cfg: &Config,
    baseline: &Baseline,
    targets: &HashMap<i32, Target>,
    buf: &[u8],
    cooldown: &mut HashMap<PathBuf, Instant>,
) {
    for (wd, mask, name) in parse_events(buf) {
        let Some(target) = targets.get(&wd) else {
            continue;
        };
        match target {
            Target::File(path) => {
                if mask & (sys::IN_IGNORED | sys::IN_DELETE_SELF | sys::IN_MOVE_SELF) != 0 {
                    log::hit(format!("surveillance perdue sur {}", path.display()));
                }
                let Some(snap) = baseline.files.get(path) else {
                    continue;
                };
                // Les restaurations génèrent leurs propres événements ; la limitation
                // évite une boucle serrée quand une écriture échoue en boucle.
                if let Some(last) = cooldown.get(path) {
                    if last.elapsed() < Duration::from_secs(1) {
                        continue;
                    }
                }
                if verify_file(cfg, path, snap).unwrap_or(false) {
                    cooldown.insert(path.clone(), Instant::now());
                }
            }
            Target::Dir(dir) => {
                let Some(name) = name else { continue };
                if is_noise(std::ffi::OsStr::new(&name)) {
                    continue;
                }
                let entry = dir.join(&name);
                // inotify émet CREATE, MODIFY et CLOSE_WRITE pour une seule écriture.
                if let Some(last) = cooldown.get(&entry) {
                    if last.elapsed() < Duration::from_secs(2) {
                        continue;
                    }
                }
                let known = baseline
                    .dirs
                    .get(dir)
                    .map(|names| names.iter().any(|n| n == std::ffi::OsStr::new(&name)))
                    .unwrap_or(false);
                if known {
                    if mask & (sys::IN_MODIFY | sys::IN_CLOSE_WRITE | sys::IN_ATTRIB) != 0 {
                        if let Some(snap) = baseline.files.get(&entry) {
                            if let Some(last) = cooldown.get(&entry) {
                                if last.elapsed() < Duration::from_secs(1) {
                                    continue;
                                }
                            }
                            if verify_file(cfg, &entry, snap).unwrap_or(false) {
                                cooldown.insert(entry, Instant::now());
                            }
                        }
                    }
                    continue;
                }
                if mask & (sys::IN_DELETE | sys::IN_MOVED_FROM) != 0 {
                    continue;
                }
                cooldown.insert(entry.clone(), Instant::now());
                log::hit(format!("entrée inattendue {}", entry.display()));
                if cfg.purge_new && !cfg.dry_run {
                    if entry.is_dir() {
                        let _ = fs::remove_dir_all(&entry);
                    } else {
                        let _ = fs::remove_file(&entry);
                    }
                    log::warn(format!("supprimé {}", entry.display()));
                }
            }
        }
    }
}

pub fn parse_events(buf: &[u8]) -> Vec<(i32, u32, Option<String>)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 16 <= buf.len() {
        let wd = i32::from_ne_bytes(buf[off..off + 4].try_into().unwrap());
        let mask = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
        let len = u32::from_ne_bytes(buf[off + 12..off + 16].try_into().unwrap()) as usize;
        let start = off + 16;
        if start + len > buf.len() {
            break;
        }
        let raw_name = &buf[start..start + len];
        let name = raw_name
            .iter()
            .position(|b| *b == 0)
            .map(|end| &raw_name[..end])
            .unwrap_or(raw_name);
        let name = if name.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(name).into_owned())
        };
        out.push((wd, mask, name));
        off = start + len;
    }
    out
}

fn is_noise(name: &std::ffi::OsStr) -> bool {
    let text = name.to_string_lossy();
    text.starts_with('.') || text.ends_with(".kothblue.tmp")
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "target".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(wd: i32, mask: u32, name: &str) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&wd.to_ne_bytes());
        raw.extend_from_slice(&mask.to_ne_bytes());
        raw.extend_from_slice(&0u32.to_ne_bytes());
        let mut payload = name.as_bytes().to_vec();
        payload.push(0);
        let padded = payload.len().div_ceil(16) * 16;
        raw.extend_from_slice(&(padded as u32).to_ne_bytes());
        payload.resize(padded, 0);
        raw.extend_from_slice(&payload);
        raw
    }

    #[test]
    fn events_are_split() {
        let mut buf = event(3, sys::IN_MODIFY, "passwd");
        buf.extend(event(3, sys::IN_CREATE, ""));
        let parsed = parse_events(&buf);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].0, 3);
        assert_eq!(parsed[0].2.as_deref(), Some("passwd"));
        assert_eq!(parsed[1].2, None);
    }

    #[test]
    fn truncated_buffer_is_ignored() {
        let buf = event(1, sys::IN_MODIFY, "x");
        assert!(parse_events(&buf[..buf.len() - 2]).is_empty());
    }

    #[test]
    fn restore_brings_back_content_and_mode() {
        let dir = std::env::temp_dir().join(format!("kothblue-int-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("shadow");
        fs::write(&path, "root:x:0\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        let snap = capture(&path).unwrap();

        fs::write(&path, "root::0\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(verify_file(&Config::default(), &path, &snap).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "root:x:0\n");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o640);
        assert!(!verify_file(&Config::default(), &path, &snap).unwrap());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn deleted_file_is_recreated() {
        let dir = std::env::temp_dir().join(format!("kothblue-int2-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("crontab");
        fs::write(&path, "0 * * * * root true\n").unwrap();
        let snap = capture(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(verify_file(&Config::default(), &path, &snap).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "0 * * * * root true\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn symlink_replacement_is_reverted() {
        let dir = std::env::temp_dir().join(format!("kothblue-int3-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sudoers");
        fs::write(&path, "root ALL=(ALL) ALL\n").unwrap();
        let snap = capture(&path).unwrap();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        assert!(verify_file(&Config::default(), &path, &snap).unwrap());
        assert!(!fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_to_string(&path).unwrap(), "root ALL=(ALL) ALL\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dry_run_never_writes() {
        let dir = std::env::temp_dir().join(format!("kothblue-int4-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("passwd");
        fs::write(&path, "ok\n").unwrap();
        let snap = capture(&path).unwrap();
        fs::write(&path, "tampered\n").unwrap();
        let cfg = Config {
            dry_run: true,
            ..Config::default()
        };
        assert!(verify_file(&cfg, &path, &snap).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "tampered\n");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn noise_filter() {
        assert!(is_noise(std::ffi::OsStr::new(".hidden")));
        assert!(is_noise(std::ffi::OsStr::new("x.kothblue.tmp")));
        assert!(!is_noise(std::ffi::OsStr::new("evil.sh")));
    }
}
