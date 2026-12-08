//! Appels système Linux déclarés à la main pour garder zéro dépendance.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const SIGINT: c_int = 2;
pub const SIGKILL: c_int = 9;
pub const SIGTERM: c_int = 15;

const PR_SET_NAME: c_int = 15;

const FS_IOC_GETFLAGS: c_ulong = 0x8008_6601;
const FS_IOC_SETFLAGS: c_ulong = 0x4008_6602;
pub const FS_IMMUTABLE_FL: c_ulong = 0x0000_0010;

pub const IN_MODIFY: u32 = 0x0000_0002;
pub const IN_ATTRIB: u32 = 0x0000_0004;
pub const IN_CLOSE_WRITE: u32 = 0x0000_0008;
pub const IN_MOVED_FROM: u32 = 0x0000_0040;
pub const IN_MOVED_TO: u32 = 0x0000_0080;
pub const IN_CREATE: u32 = 0x0000_0100;
pub const IN_DELETE: u32 = 0x0000_0200;
pub const IN_DELETE_SELF: u32 = 0x0000_0400;
pub const IN_MOVE_SELF: u32 = 0x0000_0800;
pub const IN_IGNORED: u32 = 0x0000_8000;
const IN_NONBLOCK: c_int = 0o4000;
const IN_CLOEXEC: c_int = 0o2000000;

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
    fn prctl(option: c_int, ...) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn getuid() -> c_uint;
    fn signal(signum: c_int, handler: usize) -> usize;
    fn fork() -> c_int;
    fn setsid() -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn _exit(code: c_int) -> !;
}

pub static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: c_int) {
    STOP.store(true, Ordering::SeqCst);
}

pub fn install_signals() {
    unsafe {
        signal(SIGINT, on_signal as *const () as usize);
        signal(SIGTERM, on_signal as *const () as usize);
    }
}

pub fn stop_requested() -> bool {
    STOP.load(Ordering::SeqCst)
}

pub fn uid() -> u32 {
    unsafe { getuid() }
}

pub fn kill_pid(pid: i32) -> io::Result<()> {
    let rc = unsafe { kill(pid, SIGKILL) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_process_name(name: &str) {
    if let Ok(c) = CString::new(name) {
        unsafe {
            prctl(
                PR_SET_NAME,
                c.as_ptr() as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            );
        }
    }
}

/// Lit les drapeaux de l'inode. Renvoie une erreur quand le système de
/// fichiers ne gère pas ce concept (tmpfs ancien, NFS...), ce qui n'est pas fatal.
pub fn get_immutable(path: &Path) -> io::Result<bool> {
    let file = File::open(path)?;
    let mut flags: c_ulong = 0;
    let rc = unsafe {
        ioctl(
            file.as_raw_fd(),
            FS_IOC_GETFLAGS,
            &mut flags as *mut c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags & FS_IMMUTABLE_FL != 0)
}

pub fn set_immutable(path: &Path, on: bool) -> io::Result<()> {
    let file = File::open(path)?;
    let mut flags: c_ulong = 0;
    let rc = unsafe {
        ioctl(
            file.as_raw_fd(),
            FS_IOC_GETFLAGS,
            &mut flags as *mut c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let wanted = if on {
        flags | FS_IMMUTABLE_FL
    } else {
        flags & !FS_IMMUTABLE_FL
    };
    if wanted == flags {
        return Ok(());
    }
    let rc = unsafe { ioctl(file.as_raw_fd(), FS_IOC_SETFLAGS, &wanted as *const c_ulong) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn clear_immutable(path: &Path) {
    let _ = set_immutable(path, false);
}

/// chown(2) n'est pas exposé par std, et restaurer /etc/shadow en a besoin.
pub fn chown(path: &Path, owner: u32, group: u32) -> io::Result<()> {
    extern "C" {
        fn chown(pathname: *const c_char, owner: c_uint, group: c_uint) -> c_int;
    }
    let c = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul byte in path"))?;
    let rc = unsafe { chown(c.as_ptr(), owner, group) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Double fork classique. Sûr uniquement avant tout démarrage de thread.
pub fn daemonize() -> io::Result<()> {
    unsafe {
        match fork() {
            -1 => return Err(io::Error::last_os_error()),
            0 => {}
            _ => _exit(0),
        }
        if setsid() < 0 {
            return Err(io::Error::last_os_error());
        }
        match fork() {
            -1 => return Err(io::Error::last_os_error()),
            0 => {}
            _ => _exit(0),
        }
        let devnull = open(c"/dev/null".as_ptr(), 2);
        if devnull >= 0 {
            dup2(devnull, 0);
            dup2(devnull, 1);
            dup2(devnull, 2);
            if devnull > 2 {
                close(devnull);
            }
        }
    }
    Ok(())
}

pub struct Inotify {
    fd: RawFd,
}

impl Inotify {
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    pub fn add(&self, path: &Path, mask: u32) -> io::Result<i32> {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul byte in path"))?;
        let wd = unsafe { inotify_add_watch(self.fd, c.as_ptr(), mask) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(wd)
    }

    /// Lecture non bloquante ; `WouldBlock` signifie simplement « aucun événement ».
    pub fn read_events(&self, buf: &mut [u8]) -> io::Result<usize> {
        let n = unsafe { read(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

impl Drop for Inotify {
    fn drop(&mut self) {
        unsafe {
            close(self.fd);
        }
    }
}
