//! Analyse de la spécification de ports.

pub const TOP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 67, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139, 143, 161, 162,
    179, 389, 443, 445, 465, 500, 512, 513, 514, 515, 548, 554, 587, 623, 631, 636, 873, 990, 993,
    995, 1025, 1080, 1194, 1433, 1521, 1701, 1723, 1755, 1812, 1900, 2000, 2049, 2121, 2222, 2323,
    2375, 2376, 2483, 3000, 3128, 3260, 3306, 3389, 3690, 4369, 4443, 4505, 5000, 5060, 5432, 5555,
    5601, 5632, 5672, 5900, 5901, 5984, 5985, 5986, 6000, 6379, 6443, 6667, 7001, 7002, 7070, 8000,
    8008, 8009, 8080, 8081, 8086, 8088, 8090, 8161, 8443, 8888, 9000, 9001, 9042, 9090, 9092, 9100,
    9200, 9300, 9418, 9999, 10000, 11211, 15672, 27017, 27018, 50000, 50070,
];

/// Accepte `top`, `all`, `80`, `1-1024` et les mélanges séparés par des virgules.
pub fn parse(spec: &str) -> Result<Vec<u16>, String> {
    let spec = spec.trim();
    if spec.is_empty() || spec == "top" {
        return Ok(TOP_PORTS.to_vec());
    }
    if spec == "all" {
        return Ok((1..=65535).collect());
    }

    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('-') {
            Some((low, high)) => {
                let low: u16 = low.trim().parse().map_err(|_| bad(part))?;
                let high: u16 = high.trim().parse().map_err(|_| bad(part))?;
                if low == 0 || low > high {
                    return Err(bad(part));
                }
                ports.extend(low..=high);
            }
            None => {
                let port: u16 = part.parse().map_err(|_| bad(part))?;
                if port == 0 {
                    return Err(bad(part));
                }
                ports.push(port);
            }
        }
    }
    if ports.is_empty() {
        return Err("spécification de ports vide".to_string());
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

fn bad(part: &str) -> String {
    format!("port invalide '{part}' (attendu : 80, 1-1024, top ou all)")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_and_range() {
        assert_eq!(parse("80").unwrap(), vec![80]);
        assert_eq!(parse("1-3").unwrap(), vec![1, 2, 3]);
        assert_eq!(
            parse("22,80,1000-1002").unwrap(),
            vec![22, 80, 1000, 1001, 1002]
        );
    }

    #[test]
    fn duplicates_are_removed() {
        assert_eq!(parse("80,80,1-2").unwrap(), vec![1, 2, 80]);
    }

    #[test]
    fn keywords() {
        assert_eq!(parse("top").unwrap(), TOP_PORTS);
        assert_eq!(parse("all").unwrap().len(), 65535);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("abc").is_err());
        assert!(parse("0").is_err());
        assert!(parse("10-5").is_err());
        assert!(parse("65536").is_err());
        assert!(parse("-").is_err());
    }
}
