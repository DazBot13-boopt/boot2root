//! Reconnaissance HTTP minimale : en-têtes, fichiers connus, énumération de
//! répertoires. HTTP est parlé nativement ; HTTPS est délégué à curl quand il
//! est présent, embarquer une pile TLS sans dépendance n'en vaut pas la peine.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

const STANDARD_FILES: &[&str] = &[
    "robots.txt",
    "sitemap.xml",
    ".git/HEAD",
    ".svn/entries",
    ".env",
    ".well-known/security.txt",
    "server-status",
    "phpinfo.php",
    "info.php",
    "backup.zip",
    ".DS_Store",
];

const WORDS: &[&str] = &[
    "admin",
    "administrator",
    "login",
    "wp-login.php",
    "wp-admin",
    "dashboard",
    "panel",
    "api",
    "api/v1",
    "swagger",
    "graphql",
    "backup",
    "backups",
    "old",
    "test",
    "dev",
    "staging",
    "config",
    "config.php",
    "database",
    "db",
    "dump.sql",
    "phpmyadmin",
    "pma",
    "console",
    "shell",
    "cmd",
    "upload",
    "uploads",
    "files",
    "static",
    "assets",
    "js",
    "css",
    "img",
    "images",
    "vendor",
    "cgi-bin",
    "manager",
    "html",
    "status",
    "health",
    "metrics",
    "actuator",
    "actuators",
    "server-info",
    "debug",
    "trace",
    "jolokia",
    "jenkins",
    "script",
    "gitlab",
    "user",
    "users",
    "accounts",
    "mail",
    "portal",
    "intranet",
    "private",
    "secret",
    "hidden",
    "temp",
    "tmp",
    "misc",
    "include",
    "includes",
    "inc",
    "lib",
    "composer.json",
    "package.json",
    "Dockerfile",
    "docker-compose.yml",
    "Makefile",
    "README.md",
    "CHANGELOG.txt",
];

pub struct Url {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub base_path: String,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn parse(input: &str) -> Result<Url, String> {
    let with_scheme = if input.contains("://") {
        input.to_string()
    } else {
        format!("http://{input}")
    };
    let (scheme, rest) = with_scheme
        .split_once("://")
        .ok_or_else(|| format!("url invalide '{input}'"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("schéma non géré '{scheme}' (http ou https)"));
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(format!("url invalide '{input}' : hôte manquant"));
    }

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (host, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("url ipv6 invalide '{input}'"))?;
        let port = tail
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|_| format!("port invalide dans '{input}'"))?
            .unwrap_or(default_port);
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() => (
                host.to_string(),
                port.parse::<u16>()
                    .map_err(|_| format!("port invalide dans '{input}'"))?,
            ),
            _ => (authority.to_string(), default_port),
        }
    };

    Ok(Url {
        scheme,
        host,
        port,
        base_path: path.trim_end_matches('/').to_string(),
    })
}

pub fn fetch(url: &Url, path: &str, timeout: Duration) -> Result<Response, String> {
    if url.scheme == "https" {
        return curl_fetch(url, path, timeout);
    }
    let addr = format!("{}:{}", url.host, url.port);
    let mut stream = TcpStream::connect(&addr).map_err(|e| format!("connexion {addr} : {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: koth-red\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.host, url.port
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > 1 << 20 {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == std::io::ErrorKind::TimedOut => break,
            Err(err) => return Err(err.to_string()),
        }
    }
    parse_response(&raw)
}

fn curl_fetch(url: &Url, path: &str, timeout: Duration) -> Result<Response, String> {
    let target = format!("{}://{}:{}{}", url.scheme, url.host, url.port, path);
    let output = Command::new("curl")
        .args(["-ks", "-i", "-m", &timeout.as_secs().to_string(), &target])
        .output()
        .map_err(|e| format!("https nécessite curl : {e}"))?;
    parse_response(&output.stdout)
}

pub fn parse_response(raw: &[u8]) -> Result<Response, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "réponse malformée : pas de fin d'en-têtes".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let body = raw[split + 4..].to_vec();

    let mut lines = head.lines();
    let status_line = lines.next().ok_or_else(|| "réponse vide".to_string())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("ligne de statut invalide '{status_line}'"))?;

    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();

    Ok(Response {
        status,
        headers,
        body,
    })
}

pub fn run(target: &str, wordlist: Option<&str>, timeout: Duration) -> Result<(), String> {
    let url = parse(target)?;
    println!("=== {}://{}:{} ===", url.scheme, url.host, url.port);

    println!("\n--- en-têtes");
    match fetch(&url, "/", timeout) {
        Ok(resp) => {
            println!("statut : {}", resp.status);
            for (name, value) in &resp.headers {
                println!("{name}: {value}");
            }
        }
        Err(err) => println!("erreur : {err}"),
    }

    println!("\n--- fichiers standards");
    for file in STANDARD_FILES {
        let path = format!("{}/{file}", url.base_path);
        match fetch(&url, &path, timeout) {
            Ok(resp) if resp.status != 404 => {
                println!("  {:5} {path}  ({} bytes)", resp.status, resp.body.len())
            }
            Ok(_) => {}
            Err(err) => println!("  erreur {path} : {err}"),
        }
    }

    println!("\n--- énumération de répertoires");
    let custom: Vec<String>;
    let words: Vec<&str> = match wordlist {
        Some(path) => {
            custom = std::fs::read_to_string(path)
                .map_err(|e| format!("liste de mots {path} : {e}"))?
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            custom.iter().map(|s| s.as_str()).collect()
        }
        None => WORDS.to_vec(),
    };

    let mut hits = 0;
    for word in &words {
        let path = format!("{}/{}", url.base_path, word.trim_start_matches('/'));
        if let Ok(resp) = fetch(&url, &path, timeout) {
            if matches!(resp.status, 200 | 204 | 301 | 302 | 307 | 401 | 403) {
                println!("  {:5} {path}", resp.status);
                hits += 1;
            }
        }
    }
    println!("\n{hits} résultats sur {} mots", words.len());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing() {
        let url = parse("10.10.10.5").unwrap();
        assert_eq!(url.scheme, "http");
        assert_eq!(url.host, "10.10.10.5");
        assert_eq!(url.port, 80);
        assert_eq!(url.base_path, "");

        let url = parse("http://example.com:8080/app/").unwrap();
        assert_eq!(url.host, "example.com");
        assert_eq!(url.port, 8080);
        assert_eq!(url.base_path, "/app");

        let url = parse("https://example.com").unwrap();
        assert_eq!(url.port, 443);

        let url = parse("http://[::1]:9000/x").unwrap();
        assert_eq!(url.host, "::1");
        assert_eq!(url.port, 9000);
        assert_eq!(url.base_path, "/x");
    }

    #[test]
    fn url_rejects_garbage() {
        assert!(parse("ftp://x").is_err());
        assert!(parse("http://").is_err());
        assert!(parse("http://host:notaport").is_err());
    }

    #[test]
    fn response_parsing() {
        let raw = b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 5\r\n\r\nhello";
        let resp = parse_response(raw).unwrap();
        assert_eq!(resp.status, 404);
        assert_eq!(resp.body, b"hello");
        assert_eq!(resp.headers[0], ("server".to_string(), "nginx".to_string()));
    }

    #[test]
    fn response_rejects_garbage() {
        assert!(parse_response(b"nonsense").is_err());
        assert!(parse_response(b"HTTP/1.1 OK\r\n\r\n").is_err());
    }
}
