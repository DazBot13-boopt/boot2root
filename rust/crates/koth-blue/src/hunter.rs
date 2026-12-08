//! Chasseur de backdoors : nouveaux processus depuis /proc et nouvelles
//! connexions sortantes.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::cli::Config;
use crate::{log, procfs, sys};

pub fn run(cfg: Arc<Config>) {
    let self_pid = std::process::id() as i32;
    let mut known: HashMap<i32, u64> = procfs::list_processes()
        .into_iter()
        .map(|p| (p.pid, p.starttime))
        .collect();
    let mut reported: HashMap<i32, String> = HashMap::new();
    let mut seen_conns: HashSet<u64> = procfs::inodes(&procfs::established(&cfg.allow_ports));

    log::info(format!(
        "chasseur : {} processus et {} sockets en référence",
        known.len(),
        seen_conns.len()
    ));

    while !sys::stop_requested() {
        let mut alive = HashSet::new();
        for proc in procfs::list_processes() {
            alive.insert(proc.pid);
            // starttime protège contre la réutilisation de pid.
            if known.get(&proc.pid) == Some(&proc.starttime) {
                continue;
            }
            known.insert(proc.pid, proc.starttime);
            let Some(verdict) = procfs::classify(&proc, self_pid) else {
                continue;
            };
            if reported.get(&proc.pid) == Some(&verdict.reason) {
                continue;
            }
            reported.insert(proc.pid, verdict.reason.clone());
            log::hit(format!(
                "pid {} {} — {}",
                proc.pid, proc.comm, verdict.reason
            ));
            if cfg.kill && verdict.killable {
                act_kill(&cfg, proc.pid);
            }
        }
        known.retain(|pid, _| alive.contains(pid));
        reported.retain(|pid, _| alive.contains(pid));

        for conn in procfs::established(&cfg.allow_ports) {
            if !seen_conns.insert(conn.inode) {
                continue;
            }
            let owner = procfs::pid_for_inode(conn.inode);
            log::hit(format!(
                "sortant {}:{} (inode {}, pid {})",
                conn.remote,
                conn.remote_port,
                conn.inode,
                owner.map(|p| p.to_string()).unwrap_or_else(|| "?".into())
            ));
            if cfg.kill_conns {
                if let Some(pid) = owner {
                    act_kill(&cfg, pid);
                }
            }
        }

        thread::sleep(Duration::from_millis(cfg.proc_interval_ms));
    }
}

/// Passe unique utilisée par `--once`.
pub fn once(cfg: &Config) -> usize {
    let self_pid = std::process::id() as i32;
    let mut hits = 0;
    for proc in procfs::list_processes() {
        if let Some(verdict) = procfs::classify(&proc, self_pid) {
            log::hit(format!(
                "pid {} {} — {}",
                proc.pid, proc.comm, verdict.reason
            ));
            hits += 1;
        }
    }
    for conn in procfs::established(&cfg.allow_ports) {
        log::info(format!(
            "sortant établi {}:{} inode {}",
            conn.remote, conn.remote_port, conn.inode
        ));
        hits += 1;
    }
    hits
}

fn act_kill(cfg: &Config, pid: i32) {
    if cfg.dry_run {
        log::warn(format!("simulation : tuerait le pid {pid}"));
        return;
    }
    match sys::kill_pid(pid) {
        Ok(()) => log::warn(format!("pid {pid} tué")),
        Err(err) => log::warn(format!("kill {pid} : {err}")),
    }
}
