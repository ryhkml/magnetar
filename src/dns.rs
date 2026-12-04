use std::net::IpAddr;

pub fn parse_query_name(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 || packet[2] & 0x80 != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let (name, _) = read_name(packet, 12)?;
    Some(name)
}

pub fn parse_response(packet: &[u8]) -> Vec<(IpAddr, String)> {
    if packet.len() < 12 || packet[2] & 0x80 == 0 {
        return Vec::new();
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let mut offset = 12;
    let mut last_name = None;

    for _ in 0..qdcount {
        let Some((name, next)) = read_name(packet, offset) else {
            return Vec::new();
        };
        last_name = Some(name);
        offset = next.checked_add(4).unwrap_or(packet.len());
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let (name, next) = match read_name(packet, offset) {
            Some(value) => value,
            None => break,
        };
        offset = next;
        if offset + 10 > packet.len() {
            break;
        }

        let record_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let data_len = usize::from(u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]));
        offset += 10;
        if offset + data_len > packet.len() {
            break;
        }

        let host = if name.is_empty() {
            last_name.clone().unwrap_or_default()
        } else {
            name
        };

        match (record_type, data_len) {
            (1, 4) => answers.push((
                IpAddr::from([
                    packet[offset],
                    packet[offset + 1],
                    packet[offset + 2],
                    packet[offset + 3],
                ]),
                host,
            )),
            (28, 16) => {
                let mut addr = [0; 16];
                addr.copy_from_slice(&packet[offset..offset + 16]);
                answers.push((IpAddr::from(addr), host));
            }
            _ => {}
        }

        offset += data_len;
    }

    answers
}

pub(crate) fn validate_domain_labels(domain: &str) -> Result<(), &'static str> {
    if domain.is_empty() {
        return Err("is empty");
    }
    if !domain.is_ascii() {
        return Err("must be ASCII");
    }
    if domain.len() > 253 {
        return Err("exceeds 253 characters");
    }
    for label in domain.split('.') {
        if label.is_empty() {
            return Err("has an empty label");
        }
        if label.len() > 63 {
            return Err("has a label over 63 characters");
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err("has a label starting or ending with '-'");
        }
        if !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        {
            return Err("has an invalid character (allowed: alnum and '-')");
        }
    }
    Ok(())
}

fn read_name(packet: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut next = offset;

    for _ in 0..32 {
        let len = *packet.get(offset)?;
        if len & 0xc0 == 0xc0 {
            let second = *packet.get(offset + 1)?;
            let pointer = usize::from(u16::from_be_bytes([len & 0x3f, second]));
            if !jumped {
                next = offset + 2;
            }
            offset = pointer;
            jumped = true;
            continue;
        }

        if len == 0 {
            if !jumped {
                next = offset + 1;
            }
            return Some((labels.join("."), next));
        }

        offset += 1;
        let end = offset.checked_add(usize::from(len))?;
        let label = std::str::from_utf8(packet.get(offset..end)?).ok()?;
        labels.push(label.to_ascii_lowercase());
        offset = end;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::validate_domain_labels;

    #[test]
    fn accepts_valid_hostnames() {
        assert_eq!(validate_domain_labels("example.com"), Ok(()));
        assert_eq!(validate_domain_labels("a-1.b.co.id"), Ok(()));
    }

    #[test]
    fn rejects_invalid_hostnames() {
        let long_label = "a".repeat(64);
        let long_domain = format!("{}.com", vec!["a".repeat(60); 5].join("."));
        for input in [
            "",
            "-bad.com",
            "bad-.com",
            "a..b",
            "under_score.com",
            long_label.as_str(),
            long_domain.as_str(),
            "b\u{fc}cher.de",
        ] {
            assert!(validate_domain_labels(input).is_err(), "{input:?}");
        }
    }
}
