//! QUIC Initial packet parsing for domain attribution.
//!
//! A client's TLS `ClientHello` travels inside QUIC Initial packets, protected with keys
//! derived from the destination connection ID, so a passive observer can read the `ClientHello`
//! without any session keys (RFC 9001 section 5.2).
//! This is the only place in QUIC where a hostname is visible; 1-RTT packets stay opaque.
//! Version 1 (RFC 9001) and version 2 (RFC 9369) are supported, since both derive their
//! Initial keys from the wire fields alone.

use aes_gcm::aead::{Aead, Nonce, Payload};
use aes_gcm::aes::Aes128;
use aes_gcm::aes::cipher::{Block, BlockCipherEncrypt};
use aes_gcm::{Aes128Gcm, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;

const VERSION_1: u32 = 0x0000_0001;
const VERSION_2: u32 = 0x6b33_43cf;

// RFC 9001 section 5.2 and RFC 9369 section 3.3.1.
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const PADDING_FRAME: u8 = 0x00;
const PING_FRAME: u8 = 0x01;
const CRYPTO_FRAME: u8 = 0x06;

const KEY_LEN: usize = 16;
const IV_LEN: usize = 12;
const HP_KEY_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;

/// The first CRYPTO frame carried by a client Initial packet.
///
/// `offset` is the position of `data` in the connection's TLS handshake stream, which lets
/// the caller reassemble a `ClientHello` that spans more than one Initial packet.
pub struct CryptoChunk {
    pub offset: u64,
    pub data: Vec<u8>,
}

/// Decrypt a client Initial packet and return its first CRYPTO frame.
///
/// Returns `None` for anything that is not a well-formed Initial packet of a supported
/// version, so callers can keep treating the datagram as an unattributable UDP flow.
#[must_use]
pub fn parse_initial_crypto(packet: &[u8]) -> Option<CryptoChunk> {
    let first = *packet.first()?;
    if first & 0x80 == 0 {
        return None;
    }

    let version = u32::from_be_bytes(packet.get(1..5)?.try_into().ok()?);
    let (salt, key_label, iv_label, hp_label, initial_type) = match version {
        VERSION_1 => (&SALT_V1, "quic key", "quic iv", "quic hp", 0b00),
        VERSION_2 => (&SALT_V2, "quicv2 key", "quicv2 iv", "quicv2 hp", 0b01),
        _ => return None,
    };
    if (first & 0x30) >> 4 != initial_type {
        return None;
    }

    let mut offset = 5;
    let dcid_len = usize::from(*packet.get(offset)?);
    offset = offset.checked_add(1)?;
    let dcid = packet.get(offset..offset.checked_add(dcid_len)?)?;
    offset = offset.checked_add(dcid_len)?;
    let scid_len = usize::from(*packet.get(offset)?);
    offset = offset.checked_add(1)?.checked_add(scid_len)?;
    let (token_len, token_len_size) = read_varint(packet, offset)?;
    offset = offset
        .checked_add(token_len_size)?
        .checked_add(usize::try_from(token_len).ok()?)?;
    let (payload_len, payload_len_size) = read_varint(packet, offset)?;
    offset = offset.checked_add(payload_len_size)?;
    let pn_offset = offset;
    let payload_end = pn_offset.checked_add(usize::try_from(payload_len).ok()?)?;
    if payload_end > packet.len() {
        return None;
    }

    // The header-protection sample starts four bytes into the packet number field
    // (RFC 9001 section 5.4.2).
    let sample_start = pn_offset.checked_add(4)?;
    let sample = packet.get(sample_start..sample_start.checked_add(SAMPLE_LEN)?)?;
    let hkdf = client_initial_hkdf(salt, dcid)?;
    let hp_key: [u8; HP_KEY_LEN] = expand_label(&hkdf, hp_label)?;
    let mask = block_mask(&hp_key, sample)?;

    let first_unmasked = first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first_unmasked & 0x03) + 1;
    let pn_end = pn_offset.checked_add(pn_len)?;
    if pn_end > payload_end {
        return None;
    }
    let mut header = Vec::with_capacity(pn_end);
    header.push(first_unmasked);
    header.extend_from_slice(packet.get(1..pn_offset)?);
    let mut packet_number = 0u64;
    for index in 0..pn_len {
        let byte = *packet.get(pn_offset.checked_add(index)?)? ^ mask[1 + index];
        header.push(byte);
        packet_number = (packet_number << 8) | u64::from(byte);
    }

    let key: [u8; KEY_LEN] = expand_label(&hkdf, key_label)?;
    let mut nonce: [u8; IV_LEN] = expand_label(&hkdf, iv_label)?;
    let number = packet_number.to_be_bytes();
    for (index, byte) in number.iter().enumerate() {
        nonce[IV_LEN - number.len() + index] ^= byte;
    }

    let ciphertext = packet.get(pn_end..payload_end)?;
    let cipher = Aes128Gcm::new_from_slice(&key).ok()?;
    let nonce = Nonce::<Aes128Gcm>::try_from(nonce.as_slice()).ok()?;
    let plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &header,
            },
        )
        .ok()?;

    first_crypto_chunk(&plaintext)
}

fn first_crypto_chunk(plaintext: &[u8]) -> Option<CryptoChunk> {
    let mut offset = 0;
    while offset < plaintext.len() {
        match plaintext[offset] {
            PADDING_FRAME | PING_FRAME => offset += 1,
            CRYPTO_FRAME => {
                let (crypto_offset, offset_len) = read_varint(plaintext, offset + 1)?;
                let (crypto_len, length_len) = read_varint(plaintext, offset + 1 + offset_len)?;
                let data_start = offset + 1 + offset_len + length_len;
                let data_end = data_start.checked_add(usize::try_from(crypto_len).ok()?)?;
                let data = plaintext.get(data_start..data_end)?;
                return Some(CryptoChunk {
                    offset: crypto_offset,
                    data: data.to_vec(),
                });
            }
            // Any other frame type has a variable-length body this parser does not model,
            // so stop rather than guess where the next frame starts.
            _ => return None,
        }
    }

    None
}

/// Read a QUIC variable-length integer (RFC 9000 section 16).
fn read_varint(buffer: &[u8], offset: usize) -> Option<(u64, usize)> {
    let first = *buffer.get(offset)?;
    let length = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for index in 1..length {
        value = (value << 8) | u64::from(*buffer.get(offset + index)?);
    }
    Some((value, length))
}

/// Derive a client Initial secret with HKDF-Expand-Label (RFC 8446 section 7.1).
fn client_initial_hkdf(salt: &[u8], dcid: &[u8]) -> Option<Hkdf<Sha256>> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let secret: [u8; 32] = expand_label(&hkdf, "client in")?;
    Hkdf::<Sha256>::from_prk(&secret).ok()
}

fn expand_label<const N: usize>(hkdf: &Hkdf<Sha256>, label: &str) -> Option<[u8; N]> {
    let mut output = [0u8; N];
    hkdf.expand(&hkdf_label(N, label)?, &mut output).ok()?;
    Some(output)
}

fn hkdf_label(length: usize, label: &str) -> Option<Vec<u8>> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1);
    info.extend_from_slice(&u16::try_from(length).ok()?.to_be_bytes());
    info.push(u8::try_from(label.len().checked_add(6)?).ok()?);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    Some(info)
}

/// Header protection mask: one AES block over the sample, first five bytes used.
fn block_mask(key: &[u8], sample: &[u8]) -> Option<[u8; SAMPLE_LEN]> {
    let cipher = Aes128::new_from_slice(key).ok()?;
    let mut block = Block::<Aes128>::default();
    block.copy_from_slice(sample);
    cipher.encrypt_block(&mut block);

    let mut mask = [0u8; SAMPLE_LEN];
    mask.copy_from_slice(&block);
    Some(mask)
}

#[cfg(test)]
pub(crate) fn protect_client_initial(
    version: u32,
    dcid: &[u8],
    crypto_offset: u64,
    handshake: &[u8],
) -> Vec<u8> {
    let (salt, key_label, iv_label, hp_label, packet_type) = match version {
        VERSION_1 => (&SALT_V1, "quic key", "quic iv", "quic hp", 0b00u8),
        VERSION_2 => (&SALT_V2, "quicv2 key", "quicv2 iv", "quicv2 hp", 0b01u8),
        _ => panic!("unsupported test version"),
    };

    let mut payload = vec![CRYPTO_FRAME];
    write_varint(&mut payload, crypto_offset);
    write_varint(&mut payload, u64::try_from(handshake.len()).unwrap());
    payload.extend_from_slice(handshake);
    while payload.len() < 32 {
        payload.push(PADDING_FRAME);
    }

    let packet_number: u64 = 2;
    let pn_len = 4usize;
    let hkdf = client_initial_hkdf(salt, dcid).unwrap();
    let key: [u8; KEY_LEN] = expand_label(&hkdf, key_label).unwrap();
    let mut nonce: [u8; IV_LEN] = expand_label(&hkdf, iv_label).unwrap();
    let hp: [u8; HP_KEY_LEN] = expand_label(&hkdf, hp_label).unwrap();

    for (index, byte) in packet_number.to_be_bytes().iter().enumerate() {
        nonce[IV_LEN - 8 + index] ^= byte;
    }

    let mut header = vec![0xc0 | (packet_type << 4) | (u8::try_from(pn_len).unwrap() - 1)];
    header.extend_from_slice(&version.to_be_bytes());
    header.push(u8::try_from(dcid.len()).unwrap());
    header.extend_from_slice(dcid);
    header.push(0);
    write_varint(&mut header, 0);
    // The payload length counts the packet number and the ciphertext.
    write_varint(
        &mut header,
        u64::try_from(pn_len + payload.len() + 16).unwrap(),
    );
    header.extend_from_slice(&packet_number.to_be_bytes()[4..]);

    let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
    let nonce = Nonce::<Aes128Gcm>::try_from(nonce.as_slice()).unwrap();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &payload,
                aad: &header,
            },
        )
        .unwrap();

    // The sample is the 16 bytes of ciphertext at the sample offset, which with a 4-byte
    // packet number field starts at the first ciphertext byte.
    let mask = block_mask(&hp, &ciphertext[..SAMPLE_LEN]).unwrap();
    header[0] ^= mask[0] & 0x0f;
    let pn_start = header.len() - pn_len;
    for index in 0..pn_len {
        header[pn_start + index] ^= mask[1 + index];
    }
    header.extend_from_slice(&ciphertext);
    header
}

#[cfg(test)]
fn write_varint(buffer: &mut Vec<u8>, value: u64) {
    if value < 64 {
        buffer.push(u8::try_from(value).unwrap());
    } else if value < 16_384 {
        buffer.extend_from_slice(&(u16::try_from(value).unwrap() | 0x4000).to_be_bytes());
    } else if value < 1_073_741_824 {
        buffer.extend_from_slice(&(u32::try_from(value).unwrap() | 0x8000_0000).to_be_bytes());
    } else {
        buffer.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9001 appendix A.1 for DCID 0x8394c8f03e515708.
    const RFC_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    const RFC_CLIENT_KEY: [u8; 16] = [
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2,
        0x2d,
    ];
    const RFC_CLIENT_IV: [u8; 12] = [
        0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c,
    ];
    const RFC_CLIENT_HP: [u8; 16] = [
        0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed,
        0xd2,
    ];

    #[test]
    fn derives_rfc9001_client_initial_keys() {
        let hkdf = client_initial_hkdf(&SALT_V1, &RFC_DCID).unwrap();
        assert_eq!(
            expand_label::<KEY_LEN>(&hkdf, "quic key").unwrap(),
            RFC_CLIENT_KEY
        );
        assert_eq!(
            expand_label::<IV_LEN>(&hkdf, "quic iv").unwrap(),
            RFC_CLIENT_IV
        );
        assert_eq!(
            expand_label::<HP_KEY_LEN>(&hkdf, "quic hp").unwrap(),
            RFC_CLIENT_HP
        );
    }

    #[test]
    fn rejects_huge_token_len_and_inverted_payload_len_without_panicking() {
        let mut huge_token = vec![0xc0, 0, 0, 0, 1, 0, 0];
        huge_token.extend_from_slice(&[0xbf, 0xff, 0xff, 0xff]);
        huge_token.extend_from_slice(&[0u8; 32]);
        assert!(parse_initial_crypto(&huge_token).is_none());

        let mut short_payload_with_trailing = vec![0xc3, 0, 0, 0, 1, 8];
        short_payload_with_trailing.extend_from_slice(&RFC_DCID);
        short_payload_with_trailing.push(0);
        short_payload_with_trailing.push(0);
        short_payload_with_trailing.push(1);
        short_payload_with_trailing.extend_from_slice(&[0u8; 32]);
        assert!(parse_initial_crypto(&short_payload_with_trailing).is_none());
    }

    #[test]
    fn decrypts_rfc9001_client_initial() {
        let chunk = parse_initial_crypto(&rfc9001_client_initial()).unwrap();

        assert_eq!(chunk.offset, 0);
        // The CRYPTO frame carries the handshake message without the TLS record layer.
        assert_eq!(chunk.data[0], 1, "ClientHello handshake type");
        assert_eq!(&chunk.data[1..4], &[0x00, 0x00, 0xed]);
        assert!(
            chunk
                .data
                .windows(11)
                .any(|window| window == b"example.com"),
            "the RFC sample ClientHello carries example.com as SNI"
        );
    }

    #[test]
    fn round_trips_a_version_2_client_initial() {
        let handshake = b"\x01\x00\x00\x05hello";
        let packet = protect_client_initial(VERSION_2, &RFC_DCID, 0, handshake);

        let chunk = parse_initial_crypto(&packet).unwrap();
        assert_eq!(chunk.offset, 0);
        assert_eq!(chunk.data, handshake);
    }

    #[test]
    fn reassembles_a_client_hello_split_across_packets() {
        let handshake = b"\x01\x00\x00\x0bhello world";
        let split = 8;
        let first = protect_client_initial(VERSION_1, &RFC_DCID, 0, &handshake[..split]);
        let second =
            protect_client_initial(VERSION_1, &RFC_DCID, split as u64, &handshake[split..]);

        let first_chunk = parse_initial_crypto(&first).unwrap();
        let second_chunk = parse_initial_crypto(&second).unwrap();

        let mut reassembled = first_chunk.data;
        assert_eq!(second_chunk.offset, reassembled.len() as u64);
        reassembled.extend_from_slice(&second_chunk.data);
        assert_eq!(reassembled, handshake);
    }

    #[test]
    fn rejects_malformed_and_foreign_packets() {
        assert!(parse_initial_crypto(&[]).is_none());
        assert!(
            parse_initial_crypto(&[0x40, 0, 0, 0, 1]).is_none(),
            "short header"
        );
        assert!(
            parse_initial_crypto(&[0xc0, 0xde, 0xad, 0xbe, 0xef, 0x00]).is_none(),
            "unknown version"
        );

        let mut truncated = protect_client_initial(VERSION_1, &RFC_DCID, 0, b"hello");
        truncated.truncate(20);
        assert!(parse_initial_crypto(&truncated).is_none());
    }

    /// RFC 9001 appendix A.2, the protected client Initial packet for `RFC_DCID`.
    fn rfc9001_client_initial() -> Vec<u8> {
        const HEX: &str = "\
            c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11\
            d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399\
            1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c\
            8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212\
            30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5\
            457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208\
            4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec\
            4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3\
            485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db\
            059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c\
            7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8\
            9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556\
            be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74\
            68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a\
            c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00\
            f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632\
            291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964\
            25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd\
            14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff\
            ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198\
            e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd\
            c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73\
            203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f\
            cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e\
            fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade\
            a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047\
            90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2\
            162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4\
            40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0\
            6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e\
            8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0\
            be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400\
            54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab\
            760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9\
            f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4\
            056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064\
            7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241\
            e221af44860018ab0856972e194cd934";

        (0..HEX.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&HEX[index..index + 2], 16).unwrap())
            .collect()
    }
}
