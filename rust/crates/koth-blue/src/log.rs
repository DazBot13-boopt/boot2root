//! Journalisation horodatée vers stderr et, en option, vers un fichier.

use std::fs::{File, OpenOptions};
use std::io::{IsTerminal, Write};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

struct Logger {
    file: Option<Mutex<File>>,
    color: bool,
    verbose: bool,
}

static LOGGER: OnceLock<Logger> = OnceLock::new();

pub fn init(path: Option<&Path>, verbose: bool) -> std::io::Result<()> {
    let file = match path {
        Some(p) => Some(Mutex::new(
            OpenOptions::new().create(true).append(true).open(p)?,
        )),
        None => None,
    };
    let _ = LOGGER.set(Logger {
        file,
        color: std::io::stderr().is_terminal(),
        verbose,
    });
    Ok(())
}

fn emit(level: &str, color: &str, msg: &str) {
    let Some(logger) = LOGGER.get() else { return };
    let line = format!("{} {:<5} {}\n", timestamp(), level, msg);
    if logger.color {
        let _ = write!(std::io::stderr(), "\x1b[{}m{}\x1b[0m", color, line);
    } else {
        let _ = std::io::stderr().write_all(line.as_bytes());
    }
    if let Some(file) = &logger.file {
        if let Ok(mut f) = file.lock() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

pub fn info(msg: impl AsRef<str>) {
    emit("[+]", "32", msg.as_ref());
}

pub fn warn(msg: impl AsRef<str>) {
    emit("[!]", "33", msg.as_ref());
}

pub fn hit(msg: impl AsRef<str>) {
    emit("[X]", "31;1", msg.as_ref());
}

pub fn dbg(msg: impl AsRef<str>) {
    if LOGGER.get().map(|l| l.verbose).unwrap_or(false) {
        emit("[.]", "90", msg.as_ref());
    }
}

fn timestamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    hms(secs)
}

/// Sans gestion des fuseaux via libc, les journaux sont en UTC.
pub fn hms(epoch: u64) -> String {
    let days = (epoch / 86_400) as i64;
    let rem = epoch % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_formatting() {
        assert_eq!(hms(0), "1970-01-01 00:00:00Z");
        assert_eq!(hms(1_767_225_600), "2026-01-01 00:00:00Z");
        assert_eq!(hms(1_767_225_600 + 3661), "2026-01-01 01:01:01Z");
    }
}
