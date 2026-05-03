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
