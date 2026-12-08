//! Scanner TCP connect et récupération de bannières, à base d'epoll.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::raw::{c_int, c_void};
use std::time::{Duration, Instant};

const AF_INET: c_int = 2;
const AF_INET6: c_int = 10;
const SOCK_STREAM: c_int = 1;
const SOCK_NONBLOCK: c_int = 0o4000;
const SOCK_CLOEXEC: c_int = 0o2000000;

const EPOLLOUT: u32 = 0x004;
const EPOLLERR: u32 = 0x008;
const EPOLLHUP: u32 = 0x010;
const EPOLL_CTL_ADD: c_int = 1;
const EPOLL_CTL_DEL: c_int = 2;

const SOL_SOCKET: c_int = 1;
const SO_ERROR: c_int = 4;
const EINPROGRESS: i32 = 115;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct EpollEvent {
    events: u32,
    data: u64,
}

extern "C" {
    fn epoll_create1(flags: c_int) -> c_int;
    fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut EpollEvent) -> c_int;
    fn epoll_wait(epfd: c_int, events: *mut EpollEvent, maxevents: c_int, timeout: c_int) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, opt: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    fn close(fd: c_int) -> c_int;
}

pub struct ScanReport {
    pub open: Vec<(u16, Duration)>,
    pub closed: usize,
    pub filtered: usize,
}

pub fn resolve(target: &str) -> io::Result<IpAddr> {
    if let Ok(ip) = target.parse::<IpAddr>() {
        return Ok(ip);
    }
    let mut addrs = (target, 0u16).to_socket_addrs()?;
    addrs
        .next()
        .map(|a| a.ip())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "name does not resolve"))
}

fn sockaddr(ip: IpAddr, port: u16) -> (Vec<u8>, u32) {
    match ip {
        IpAddr::V4(v4) => {
            let mut raw = vec![0u8; 16];
            raw[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            raw[2..4].copy_from_slice(&port.to_be_bytes());
            raw[4..8].copy_from_slice(&v4.octets());
            (raw, 16)
        }
        IpAddr::V6(v6) => {
            let mut raw = vec![0u8; 28];
            raw[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            raw[2..4].copy_from_slice(&port.to_be_bytes());
            raw[8..24].copy_from_slice(&v6.octets());
            (raw, 28)
        }
    }
}

fn socket_for(ip: IpAddr) -> io::Result<c_int> {
    let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
    let fd = unsafe { socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Scan connect non bloquant piloté par epoll : un seul thread, des milliers
/// de sockets en vol, aucune dépendance à nmap.
pub fn scan(
    ip: IpAddr,
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    mut on_open: impl FnMut(u16, Duration),
) -> io::Result<ScanReport> {
    let epfd = unsafe { epoll_create1(0) };
    if epfd < 0 {
        return Err(io::Error::last_os_error());
    }

    let concurrency = concurrency.max(1);
    let mut pending: HashMap<c_int, (u16, Instant)> = HashMap::new();
    let mut open = Vec::new();
    let mut closed = 0usize;
    let mut filtered = 0usize;
    let mut next = 0usize;
    let mut events = [EpollEvent { events: 0, data: 0 }; 64];

    while next < ports.len() || !pending.is_empty() {
        while next < ports.len() && pending.len() < concurrency {
            let port = ports[next];
            next += 1;

            let fd = match socket_for(ip) {
                Ok(fd) => fd,
                Err(_) => continue,
            };
            let (raw, len) = sockaddr(ip, port);
            let rc = unsafe { connect(fd, raw.as_ptr() as *const c_void, len) };
            if rc == 0 {
                let elapsed = Duration::ZERO;
                open.push((port, elapsed));
                on_open(port, elapsed);
                unsafe { close(fd) };
                continue;
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(EINPROGRESS) {
                closed += 1;
                unsafe { close(fd) };
                continue;
            }

            let mut ev = EpollEvent {
                events: EPOLLOUT | EPOLLERR | EPOLLHUP,
                data: fd as u64,
            };
            if unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) } != 0 {
                unsafe { close(fd) };
                continue;
            }
            pending.insert(fd, (port, Instant::now()));
        }

        let wait = if pending.is_empty() {
            0
        } else {
            let soonest = pending
                .values()
                .map(|(_, start)| start.elapsed())
                .min()
                .unwrap_or_default();
            if soonest >= timeout {
                0
            } else {
                (timeout - soonest).as_millis().clamp(1, 50) as c_int
            }
        };

        let ready = unsafe { epoll_wait(epfd, events.as_mut_ptr(), events.len() as c_int, wait) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                unsafe { close(epfd) };
                return Err(err);
            }
            continue;
        }

        for ev in events.iter().take(ready as usize) {
            let fd = ev.data as c_int;
            let Some((port, start)) = pending.remove(&fd) else {
                continue;
            };
            let mut err_code: c_int = 0;
            let mut len: u32 = std::mem::size_of::<c_int>() as u32;
            let ok = unsafe {
                getsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_ERROR,
                    &mut err_code as *mut c_int as *mut c_void,
                    &mut len,
                )
            } == 0;
            let mut ev = EpollEvent { events: 0, data: 0 };
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_DEL, fd, &mut ev);
                close(fd);
            }
            if ok && err_code == 0 {
                let elapsed = start.elapsed();
                open.push((port, elapsed));
                on_open(port, elapsed);
            } else {
                closed += 1;
            }
        }

        let expired: Vec<c_int> = pending
            .iter()
            .filter(|(_, (_, start))| start.elapsed() >= timeout)
            .map(|(fd, _)| *fd)
            .collect();
        for fd in expired {
            pending.remove(&fd);
            let mut ev = EpollEvent { events: 0, data: 0 };
            unsafe {
                epoll_ctl(epfd, EPOLL_CTL_DEL, fd, &mut ev);
                close(fd);
            }
            filtered += 1;
        }
    }

    unsafe { close(epfd) };
    open.sort_by_key(|(port, _)| *port);
    Ok(ScanReport {
        open,
        closed,
        filtered,
    })
}

/// Ports qui parlent les premiers quand on se connecte sans rien envoyer.
fn is_http(port: u16) -> bool {
    matches!(
        port,
        80 | 81
            | 3000
            | 5000
            | 5601
            | 8000
            | 8008
            | 8080
            | 8081
            | 8086
            | 8088
            | 8888
            | 9000
            | 9001
            | 9090
            | 9200
            | 9999
    )
}

pub fn banner(ip: IpAddr, port: u16, timeout: Duration) -> Option<String> {
    let addr = SocketAddr::new(ip, port);
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    if is_http(port) {
        let _ = stream.write_all(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n");
    }

    let mut buf = [0u8; 1024];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let line = text
        .lines()
        .map(|l| l.trim_end_matches(['\r', '\n']))
        .find(|l| !l.is_empty())?;
    let clean: String = line.chars().filter(|c| !c.is_control()).collect();
    Some(clean.chars().take(120).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_v4_layout() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        let (raw, len) = sockaddr(ip, 443);
        assert_eq!(len, 16);
        assert_eq!(&raw[0..2], &(AF_INET as u16).to_ne_bytes());
        assert_eq!(&raw[2..4], &443u16.to_be_bytes());
        assert_eq!(&raw[4..8], &[10, 0, 0, 1]);
    }

    #[test]
    fn sockaddr_v6_layout() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        let (raw, len) = sockaddr(ip, 22);
        assert_eq!(len, 28);
        assert_eq!(&raw[0..2], &(AF_INET6 as u16).to_ne_bytes());
        assert_eq!(&raw[2..4], &22u16.to_be_bytes());
        assert_eq!(
            &raw[8..24],
            &ip.to_string()
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
    }

    #[test]
    fn epoll_event_matches_kernel_layout() {
        assert_eq!(std::mem::size_of::<EpollEvent>(), 12);
    }

    #[test]
    fn scan_a_closed_port_is_fast() {
        // Le port 1 sur loopback est presque sûrement fermé ; le but est que le
        // scanner rende la main au lieu d'attendre le délai complet.
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let report = scan(ip, &[1], Duration::from_millis(300), 8, |_, _| {}).unwrap();
        assert!(report.open.is_empty());
        assert_eq!(report.filtered, 0);
    }
}
