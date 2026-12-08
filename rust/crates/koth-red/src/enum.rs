//! Indices par service : ce qu'est chaque port et quoi tenter en premier.

use std::net::IpAddr;
use std::time::Duration;

use crate::net;

pub fn hint(port: u16) -> &'static str {
    match port {
        21 | 2121 => "ftp : anonymous, dossier inscriptible, déposer un shell",
        22 | 2222 => "ssh : identifiants réutilisés, user=password, clés récupérées",
        23 | 2323 => "telnet : bannière, root/root admin/admin",
        25 | 465 | 587 => "smtp : énumération VRFY/EXPN, usurpation",
        53 => "dns : dig axfr @cible DOMAINE, version.bind chaos txt",
        67..=69 => "dhcp/tftp : tftp get, exfiltration de config",
        80..=81
        | 3000
        | 5000
        | 5601
        | 8000
        | 8008
        | 8080
        | 8081
        | 8086
        | 8088
        | 8090
        | 8888
        | 9000
        | 8009
        | 9001
        | 9090
        | 9999 => "http : koth-red web http://cible:port/",
        88 => "kerberos : kerbrute userenum, AS-REP roast",
        110 | 119 | 143 | 993 | 995 => {
            "mail/nntp : réutilisation d'identifiants, VRFY, groupes nntp"
        }
        111 => "rpcbind : showmount -e cible",
        123 => "ntp : requête mode 6, amplification",
        135 | 139 | 445 => "smb : smbclient -N -L //cible/, smbmap, enum4linux",
        137 | 138 => "netbios : nbtscan, empoisonnement de noms",
        161 => "snmp : snmpwalk -c public -v2c cible",
        162 | 199 | 646 => "piège snmp : infrastructure, faible intérêt",
        179 => "bgp : infrastructure uniquement",
        389 | 636 => "ldap : bind anonyme, ldapsearch -x",
        427 => "slp : découverte de services",
        443 | 8443 | 4443 => "https : koth-red web https://cible:port/ (nécessite curl)",
        500 => "isakmp : ike scan, empreinte vpn",
        512..=515 => "r-services/imprimante : rexec/rlogin/rsh, lpd",
        548 => "afp : accès invité, partage apple",
        554 => "rtsp : flux caméra, souvent sans authentification",
        623 => "ipmi : cipher zero, ipmitool, souvent root",
        631 => "ipp/cups : imprimante, fréquemment root",
        873 => "rsync : rsync --list-only rsync://cible/",
        990 => "ftps : ftp sur tls",
        1025 => "rpc : windows/nfs rpc",
        1080 => "socks : pivot vers le réseau interne",
        1194 => "openvpn : récupération de configuration",
        1433 => "mssql : brute force sa, xp_cmdshell",
        1521 | 2483 => "oracle : énumération de SID avec odat",
        1701 | 1723 => "vpn : l2tp/pptp, réutilisation d'identifiants",
        1755 => "mms : windows media services",
        1812 => "radius : brute force du secret partagé",
        1900 => "upnp : découverte ssdp, souvent exposé",
        2000 => "cisco sccp / divers : à identifier à la main",
        2049 => "nfs : showmount -e cible, no_root_squash = root immédiat",
        2181 => "zookeeper : echo srvr | nc cible 2181",
        2375 | 2376 => "docker api : docker -H tcp://cible:2375 run -v /:/mnt alpine chroot /mnt",
        3128 => "squid : test de proxy ouvert",
        3260 => "iscsi : LUN sans authentification",
        3306 => "mysql : mysql -h cible -u root, privesc par UDF",
        3389 => "rdp : xfreerdp, BlueKeep sur les vieilles machines",
        3690 => "svn : checkout anonyme, récupérer le code source",
        4369 => "epmd : brute force du cookie erlang",
        4505 => "saltstack : CVE-2020-11651",
        5060 | 5061 => "sip : énumération d'utilisateurs avec sipvicious",
        5432 => "postgres : psql -h cible -U postgres, COPY FROM PROGRAM",
        5555 => "adb/divers : à identifier à la main",
        5632 => "pcanywhere : contrôle à distance obsolète",
        5672 => "amqp : rabbitmq guest/guest",
        5900 | 5901 => "vnc : test sans authentification, hydra vnc",
        5984 => "couchdb : admin party, /_all_dbs",
        5985 | 5986 => "winrm : evil-winrm avec n'importe quel compte",
        6000 => "x11/divers : test x11 sans authentification",
        6379 => "redis : CONFIG SET dir + dbfilename = webshell ou clé ssh",
        6443 => "api kubernetes : test d'authentification anonyme",
        6667 => "irc : c2 de botnet",
        7001 | 7002 => "weblogic : CVE-2020-14882",
        7070 => "realserver : à identifier à la main",
        8161 => "admin activemq : admin/admin par défaut",
        9042 => "cassandra : sans authentification, cqlsh cible",
        9092 => "kafka : sans authentification, récupération de topics",
        9100 => "jetdirect : imprimante, accès fichiers PJL",
        9200 | 9300 => "elasticsearch : _cat/indices, vieux CVE de RCE",
        9418 => "git daemon : git clone git://cible/ et récupérer les sources",
        10000 => "webmin : vieux CVE de RCE, identifiants par défaut",
        11211 => "memcached : stats items, récupération de sessions",
        15672 => "mgmt rabbitmq : guest/guest",
        27017 | 27018 => "mongodb : souvent sans authentification, listDatabases",
        50000 => "db2/sap : à identifier à la main",
        50070 => "ui namenode hadoop : parcourir le système de fichiers",
        _ => "inconnu : bannière, puis searchsploit sur la version",
    }
}

pub fn run(ip: IpAddr, ports: &[u16], timeout: Duration) {
    for port in ports {
        let banner = net::banner(ip, *port, timeout);
        match banner {
            Some(text) => println!("{port:>5}/tcp  {text}"),
            None => println!("{port:>5}/tcp  (no banner)"),
        }
        println!("           -> {}", hint(*port));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_top_port_has_a_hint() {
        for port in crate::ports::TOP_PORTS {
            assert!(
                !hint(*port).starts_with("inconnu"),
                "le port {port} retombe sur l'indice inconnu"
            );
        }
    }

    #[test]
    fn known_services() {
        assert!(hint(6379).contains("redis"));
        assert!(hint(2049).contains("no_root_squash"));
        assert!(hint(2375).contains("docker"));
    }
}
