//! Reading the TLS ClientHello out of a QUIC Initial packet (RFC 9000/9001,
//! and QUIC v2, RFC 9369). Initial packets are encrypted, but with keys
//! anyone can derive from the packet itself (the destination connection ID
//! and a published salt), so a network in the middle can read them: that's
//! how routers and firewalls see which site a QUIC connection is for.
//!
//! Untrusted input: every read is bounds-checked, nothing panics.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, Payload};
use hkdf::Hkdf;
use sha2::Sha256;

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// What a client's Initial packet carries: the connection it starts (by
/// destination connection ID) and pieces of its TLS handshake, by offset.
#[derive(Debug, PartialEq, Eq)]
pub struct Initial {
    pub dcid: Vec<u8>,
    pub crypto: Vec<(u64, Vec<u8>)>,
}

/// Cheap check before doing any crypto: a long-header Initial packet.
pub fn looks_like_initial(d: &[u8]) -> bool {
    let Some((&b0, rest)) = d.split_first() else {
        return false;
    };
    let Some(v) = rest.get(..4) else { return false };
    let version = u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
    b0 & 0x80 != 0
        && d.len() >= 1200 // clients must pad their Initial datagrams to 1200 bytes
        && match version {
            V1 => (b0 >> 4) & 0x03 == 0,
            V2 => (b0 >> 4) & 0x03 == 1,
            _ => false,
        }
}

/// Decrypt the first packet of a client's Initial datagram.
pub fn parse_initial(d: &[u8]) -> Option<Initial> {
    if !looks_like_initial(d) {
        return None;
    }
    let version = u32::from_be_bytes(d.get(1..5)?.try_into().ok()?);
    let mut pos = 5;
    let dcid_len = *d.get(pos)? as usize;
    if dcid_len > 20 {
        return None;
    }
    let dcid = d.get(pos + 1..pos + 1 + dcid_len)?.to_vec();
    pos += 1 + dcid_len;
    let scid_len = *d.get(pos)? as usize;
    if scid_len > 20 {
        return None;
    }
    pos += 1 + scid_len;
    let (token_len, n) = varint(d.get(pos..)?)?;
    pos = pos
        .checked_add(n)?
        .checked_add(usize::try_from(token_len).ok()?)?;
    let (length, n) = varint(d.get(pos..)?)?;
    pos += n;
    let pn_offset = pos;
    let end = pn_offset.checked_add(usize::try_from(length).ok()?)?;
    if end > d.len() {
        return None;
    }

    let keys = Keys::client_initial(version, &dcid)?;
    // Header protection: a mask from AES over a sample of the ciphertext.
    let sample = d.get(pn_offset + 4..pn_offset + 20)?;
    let mask = keys.hp_mask(sample);
    let first = d[0] ^ (mask[0] & 0x0f);
    let pn_len = (first & 0x03) as usize + 1;
    let mut header = d.get(..pn_offset + pn_len)?.to_vec();
    header[0] = first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        header[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(header[pn_offset + i]);
    }
    let sealed = d.get(pn_offset + pn_len..end)?;
    let plain = keys.open(pn, &header, sealed)?;
    Some(Initial {
        dcid,
        crypto: crypto_frames(&plain),
    })
}

struct Keys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

impl Keys {
    fn client_initial(version: u32, dcid: &[u8]) -> Option<Self> {
        let (salt, prefix) = match version {
            V1 => (&SALT_V1, "quic"),
            V2 => (&SALT_V2, "quicv2"),
            _ => return None,
        };
        let (initial, _) = Hkdf::<Sha256>::extract(Some(salt), dcid);
        let mut client = [0u8; 32];
        expand_label(&initial, "client in", &mut client)?;
        let mut k = Keys {
            key: [0; 16],
            iv: [0; 12],
            hp: [0; 16],
        };
        expand_label(&client, &format!("{prefix} key"), &mut k.key)?;
        expand_label(&client, &format!("{prefix} iv"), &mut k.iv)?;
        expand_label(&client, &format!("{prefix} hp"), &mut k.hp)?;
        Some(k)
    }

    fn hp_mask(&self, sample: &[u8]) -> [u8; 16] {
        let aes = Aes128::new(GenericArray::from_slice(&self.hp));
        let mut block = GenericArray::clone_from_slice(sample);
        aes.encrypt_block(&mut block);
        block.into()
    }

    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (i, b) in pn.to_be_bytes().iter().enumerate() {
            nonce[4 + i] ^= b;
        }
        nonce
    }

    /// Decrypt and authenticate; None if it isn't a genuine Initial.
    fn open(&self, pn: u64, header: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let aead = Aes128Gcm::new(GenericArray::from_slice(&self.key));
        aead.decrypt(
            GenericArray::from_slice(&self.nonce(pn)),
            Payload {
                msg: sealed,
                aad: header,
            },
        )
        .ok()
    }

    #[cfg(test)]
    fn seal(&self, pn: u64, header: &[u8], plain: &[u8]) -> Vec<u8> {
        let aead = Aes128Gcm::new(GenericArray::from_slice(&self.key));
        aead.encrypt(
            GenericArray::from_slice(&self.nonce(pn)),
            Payload {
                msg: plain,
                aad: header,
            },
        )
        .expect("encrypt")
    }
}

/// TLS 1.3 HKDF-Expand-Label with an empty context.
fn expand_label(secret: &[u8], label: &str, out: &mut [u8]) -> Option<()> {
    let hk = Hkdf::<Sha256>::from_prk(secret).ok()?;
    let full = format!("tls13 {label}");
    let mut info = Vec::with_capacity(4 + full.len());
    info.extend_from_slice(&u16::try_from(out.len()).ok()?.to_be_bytes());
    info.push(u8::try_from(full.len()).ok()?);
    info.extend_from_slice(full.as_bytes());
    info.push(0);
    hk.expand(&info, out).ok()
}

/// QUIC variable-length integer: (value, bytes used).
pub fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1usize << (first >> 6);
    let bytes = b.get(..len)?;
    let mut v = u64::from(first & 0x3f);
    for &x in &bytes[1..] {
        v = (v << 8) | u64::from(x);
    }
    Some((v, len))
}

/// CRYPTO frames in a decrypted Initial payload (skipping padding, pings,
/// acks); stops at anything else.
fn crypto_frames(p: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    let next = |i: &mut usize| -> Option<u64> {
        let (v, n) = varint(p.get(*i..)?)?;
        *i += n;
        Some(v)
    };
    while i < p.len() {
        let Some(kind) = next(&mut i) else { break };
        match kind {
            0x00 | 0x01 => {} // padding, ping
            0x02 | 0x03 => {
                // ack: largest, delay, range count, first range, ranges, [ecn]
                let ok = (|| {
                    next(&mut i)?;
                    next(&mut i)?;
                    let ranges = next(&mut i)?;
                    next(&mut i)?;
                    for _ in 0..ranges.min(256) {
                        next(&mut i)?;
                        next(&mut i)?;
                    }
                    if kind == 0x03 {
                        for _ in 0..3 {
                            next(&mut i)?;
                        }
                    }
                    Some(())
                })();
                if ok.is_none() {
                    break;
                }
            }
            0x06 => {
                let (Some(offset), Some(len)) = (next(&mut i), next(&mut i)) else {
                    break;
                };
                let Some(data) = usize::try_from(len)
                    .ok()
                    .and_then(|len| p.get(i..i.checked_add(len)?))
                else {
                    break;
                };
                out.push((offset, data.to_vec()));
                i += data.len();
            }
            _ => break,
        }
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn keys_match_rfc_9001_appendix_a() {
        let k = Keys::client_initial(V1, &hex("8394c8f03e515708")).unwrap();
        assert_eq!(k.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(k.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(k.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn keys_match_rfc_9369_appendix_a() {
        let k = Keys::client_initial(V2, &hex("8394c8f03e515708")).unwrap();
        assert_eq!(k.key.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(k.iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(k.hp.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    #[test]
    fn varints() {
        assert_eq!(varint(&hex("25")), Some((37, 1)));
        assert_eq!(varint(&hex("7bbd")), Some((15293, 2)));
        assert_eq!(varint(&hex("9d7f3e7d")), Some((494878333, 4)));
        assert_eq!(
            varint(&hex("c2197c5eff14e88c")),
            Some((151288809941952652, 8))
        );
        assert_eq!(varint(&hex("7b")), None);
    }

    /// Build a protected client Initial (what a phone sends), for tests.
    pub fn build_initial(version: u32, dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
        let keys = Keys::client_initial(version, dcid).unwrap();
        let pn_len = 4;
        let mut payload = frames.to_vec();
        // pad so the datagram reaches 1200 bytes
        let fixed = 1 + 4 + 1 + dcid.len() + 1 + 1 + 2 + pn_len + 16;
        payload.resize(payload.len().max(1200 - fixed), 0);
        let length = pn_len + payload.len() + 16;
        let ty = if version == V2 { 1 } else { 0 };
        let mut h = vec![0xc0 | (ty << 4) | (pn_len as u8 - 1)];
        h.extend_from_slice(&version.to_be_bytes());
        h.push(dcid.len() as u8);
        h.extend_from_slice(dcid);
        h.push(0); // no source connection ID
        h.push(0); // no token
        h.extend_from_slice(&(0x4000u16 | length as u16).to_be_bytes());
        let pn_offset = h.len();
        h.extend_from_slice(&pn.to_be_bytes());
        let sealed = keys.seal(u64::from(pn), &h, &payload);
        let mut pkt = h.clone();
        pkt.extend_from_slice(&sealed);
        let mask = keys.hp_mask(&pkt[pn_offset + 4..pn_offset + 20]);
        pkt[0] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            pkt[pn_offset + i] ^= mask[1 + i];
        }
        pkt
    }

    pub fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
        let mut f = vec![0x06];
        f.extend_from_slice(&(0x8000_0000u32 | offset as u32).to_be_bytes());
        f.extend_from_slice(&(0x4000u16 | data.len() as u16).to_be_bytes());
        f.extend_from_slice(data);
        f
    }

    #[test]
    fn decrypts_initial_packets_v1_and_v2() {
        let mut frames = vec![0x01, 0x00, 0x00]; // ping, padding
        frames.extend(crypto_frame(5, b"world"));
        frames.extend([0x02, 0x01, 0x00, 0x00, 0x00]); // ack
        frames.extend(crypto_frame(0, b"hello"));
        for v in [V1, V2] {
            let pkt = build_initial(v, &hex("8394c8f03e515708"), 2, &frames);
            assert!(pkt.len() >= 1200);
            let init = parse_initial(&pkt).expect("decrypts");
            assert_eq!(init.dcid, hex("8394c8f03e515708"));
            assert_eq!(
                init.crypto,
                vec![(5, b"world".to_vec()), (0, b"hello".to_vec())]
            );
            // Tampering fails authentication instead of yielding garbage.
            let mut bad = pkt.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert_eq!(parse_initial(&bad), None);
        }
    }

    #[test]
    fn junk_never_panics() {
        let pkt = build_initial(V1, &hex("0011223344556677"), 0, &crypto_frame(0, b"x"));
        for cut in 0..pkt.len() {
            let _ = parse_initial(&pkt[..cut]);
        }
        let mut seed = 0x1234_5678u32;
        for _ in 0..2000 {
            let mut d = pkt.clone();
            for _ in 0..4 {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                let i = (seed as usize >> 4) % d.len();
                d[i] = (seed >> 24) as u8;
            }
            let _ = parse_initial(&d);
        }
        assert!(!looks_like_initial(&[0x40; 1300]), "short header");
        assert_eq!(crypto_frames(&[0x06, 0x00, 0x7f]), vec![]);
    }
}
