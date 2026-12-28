//! Volatile negative testing of relying-party signature decoders and verifiers.
use der::{Decode, Reader, SliceReader, asn1::UintRef};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FaultKind {
    #[default]
    Raw,
    Invalid,
    InvalidPq,
    InvalidClassical,
    Malformed,
    UpFalse,
    CompressedEcKey,
    AssertBe0Bs1,
    AssertBe1Bs0,
    AssertBe1Bs1,
    AssertBe0Bs0,
    RegBe1Bs0,
    RegBe1Bs1,
    RegBe0Bs1,
}

#[derive(Default)]
enum Mode {
    #[default]
    Der,
    Once(FaultKind, Option<[u8; 32]>, Instant),
    All(FaultKind),
}

#[derive(Default)]
pub struct SignatureTest(Mutex<Mode>);

fn valid_rp_id(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn parse_fault(s: &str) -> Option<FaultKind> {
    match s {
        "raw" => Some(FaultKind::Raw),
        "invalid" => Some(FaultKind::Invalid),
        "invalid_pq" => Some(FaultKind::InvalidPq),
        "invalid_classical" => Some(FaultKind::InvalidClassical),
        "malformed" => Some(FaultKind::Malformed),
        "up_false" => Some(FaultKind::UpFalse),
        "compressed_ec_key" => Some(FaultKind::CompressedEcKey),
        "assert_be0_bs1" | "be0_bs1" => Some(FaultKind::AssertBe0Bs1),
        "assert_be1_bs0" | "be1_bs0" => Some(FaultKind::AssertBe1Bs0),
        "assert_be1_bs1" | "be1_bs1" => Some(FaultKind::AssertBe1Bs1),
        "assert_be0_bs0" | "be0_bs0" => Some(FaultKind::AssertBe0Bs0),
        "reg_be1_bs0" => Some(FaultKind::RegBe1Bs0),
        "reg_be1_bs1" => Some(FaultKind::RegBe1Bs1),
        "reg_be0_bs1" => Some(FaultKind::RegBe0Bs1),
        _ => None,
    }
}

impl SignatureTest {
    fn current(&self) -> std::sync::MutexGuard<'_, Mode> {
        let mut mode = self.0.lock().unwrap();
        if matches!(*mode, Mode::Once(_, _, deadline) if Instant::now() >= deadline) {
            *mode = Mode::Der;
        }
        mode
    }

    pub fn status(&self) -> &'static str {
        match *self.current() {
            Mode::Der => "der",
            Mode::Once(FaultKind::Raw, ..) => "once",
            Mode::All(FaultKind::Raw) => "all",
            Mode::Once(FaultKind::Invalid, ..) => "invalid_once",
            Mode::All(FaultKind::Invalid) => "invalid_all",
            Mode::Once(FaultKind::InvalidPq, ..) => "invalid_pq_once",
            Mode::All(FaultKind::InvalidPq) => "invalid_pq_all",
            Mode::Once(FaultKind::InvalidClassical, ..) => "invalid_classical_once",
            Mode::All(FaultKind::InvalidClassical) => "invalid_classical_all",
            Mode::Once(FaultKind::Malformed, ..) => "malformed_once",
            Mode::All(FaultKind::Malformed) => "malformed_all",
            Mode::Once(FaultKind::UpFalse, ..) => "up_false_once",
            Mode::All(FaultKind::UpFalse) => "up_false_all",
            Mode::Once(FaultKind::CompressedEcKey, ..) => "compressed_ec_key_once",
            Mode::All(FaultKind::CompressedEcKey) => "compressed_ec_key_all",
            Mode::Once(FaultKind::AssertBe0Bs1, ..) => "assert_be0_bs1_once",
            Mode::All(FaultKind::AssertBe0Bs1) => "assert_be0_bs1_all",
            Mode::Once(FaultKind::AssertBe1Bs0, ..) => "assert_be1_bs0_once",
            Mode::All(FaultKind::AssertBe1Bs0) => "assert_be1_bs0_all",
            Mode::Once(FaultKind::AssertBe1Bs1, ..) => "assert_be1_bs1_once",
            Mode::All(FaultKind::AssertBe1Bs1) => "assert_be1_bs1_all",
            Mode::Once(FaultKind::AssertBe0Bs0, ..) => "assert_be0_bs0_once",
            Mode::All(FaultKind::AssertBe0Bs0) => "assert_be0_bs0_all",
            Mode::Once(FaultKind::RegBe1Bs0, ..) => "reg_be1_bs0_once",
            Mode::All(FaultKind::RegBe1Bs0) => "reg_be1_bs0_all",
            Mode::Once(FaultKind::RegBe1Bs1, ..) => "reg_be1_bs1_once",
            Mode::All(FaultKind::RegBe1Bs1) => "reg_be1_bs1_all",
            Mode::Once(FaultKind::RegBe0Bs1, ..) => "reg_be0_bs1_once",
            Mode::All(FaultKind::RegBe0Bs1) => "reg_be0_bs1_all",
        }
    }

    pub(crate) fn set(&self, target: &str, rp: Option<&str>) -> bool {
        let Some(query) = target.strip_prefix("/api/signature-test?") else {
            return false;
        };
        let mut mode_param: Option<&str> = None;
        let mut fault_param: Option<&str> = None;
        for part in query.split('&') {
            let Some((k, v)) = part.split_once('=') else {
                return false;
            };
            match k {
                "mode" if mode_param.is_none() => mode_param = Some(v),
                "fault" if fault_param.is_none() => fault_param = Some(v),
                _ => return false,
            }
        }
        let next = match (mode_param, fault_param, rp) {
            (Some("der" | "off"), None, None) => Mode::Der,
            (Some("all"), None, None) => Mode::All(FaultKind::Raw),
            (Some("all"), Some(f), None) => {
                let Some(fault) = parse_fault(f) else {
                    return false;
                };
                Mode::All(fault)
            }
            (Some("once"), None, Some(name)) if valid_rp_id(name) => Mode::Once(
                FaultKind::Raw,
                Some(Sha256::digest(name.to_ascii_lowercase()).into()),
                Instant::now() + Duration::from_secs(120),
            ),
            (Some("once"), Some(f), rp_opt) => {
                let Some(fault) = parse_fault(f) else {
                    return false;
                };
                let rp_hash = match (fault, rp_opt) {
                    (FaultKind::Raw, None) => return false,
                    (_, None) => None,
                    (_, Some(name)) if valid_rp_id(name) => {
                        Some(Sha256::digest(name.to_ascii_lowercase()).into())
                    }
                    _ => return false,
                };
                Mode::Once(fault, rp_hash, Instant::now() + Duration::from_secs(120))
            }
            _ => return false,
        };
        *self.current() = next;
        true
    }

    /// Adjusts `authData[32]` flags before signing for `UP = false` and stage-scoped
    /// `BE` (`0x08`) / `BS` (`0x10`) backup-flag transition tests while leaving signatures
    /// cryptographically valid. Wrong-stage calls leave `flags` unchanged and never consume `Once`.
    pub fn auth_data_flags(
        &self,
        is_assertion: bool,
        rp_id_hash: Option<&[u8]>,
        flags: u8,
    ) -> u8 {
        let mut mode = self.current();
        match &*mode {
            Mode::Once(fault, Some(hash), _) => {
                if rp_id_hash != Some(hash.as_slice()) {
                    return flags;
                }
                let Some(next) = apply_backup_flags(*fault, is_assertion, flags) else {
                    return flags;
                };
                *mode = Mode::Der;
                next
            }
            Mode::Once(fault, None, _) => {
                let Some(next) = apply_backup_flags(*fault, is_assertion, flags) else {
                    return flags;
                };
                *mode = Mode::Der;
                next
            }
            Mode::All(fault) => apply_backup_flags(*fault, is_assertion, flags).unwrap_or(flags),
            Mode::Der => flags,
        }
    }

    /// Returns `true` when `FaultKind::CompressedEcKey` is armed for this `MakeCredential`,
    /// causing EC2 (ECDSA) public keys to be encoded with RFC 9053 point compression (`-3: bool`).
    /// This intentionally violates WebAuthn §6.5.1.1 / CTAP2 for negative testing.
    pub fn compress_ec_public_key(&self, rp_id_hash: &[u8]) -> bool {
        let mut mode = self.current();
        match &*mode {
            Mode::Once(FaultKind::CompressedEcKey, Some(hash), _) => {
                if rp_id_hash != hash.as_slice() {
                    return false;
                }
                *mode = Mode::Der;
                true
            }
            Mode::Once(FaultKind::CompressedEcKey, None, _) => {
                *mode = Mode::Der;
                true
            }
            Mode::All(FaultKind::CompressedEcKey) => true,
            _ => false,
        }
    }

    pub fn encode(&self, alg: i64, assertion_rp: Option<&[u8]>, mut sig: Vec<u8>) -> Vec<u8> {
        let mut mode = self.current();
        let fault = match &*mode {
            Mode::Der => return sig,
            Mode::Once(fault, Some(hash), _) => {
                if assertion_rp != Some(hash.as_slice()) {
                    return sig;
                }
                *fault
            }
            Mode::Once(fault, None, _) => {
                if assertion_rp.is_none() {
                    return sig;
                }
                *fault
            }
            Mode::All(fault) => {
                // Non-Raw invalid-signature faults apply only to assertions, never attestation.
                if *fault != FaultKind::Raw && assertion_rp.is_none() {
                    return sig;
                }
                *fault
            }
        };
        let Some(out) = apply_fault(fault, alg, &sig) else {
            return sig;
        };
        sig = out;
        if matches!(*mode, Mode::Once(..)) {
            *mode = Mode::Der;
        }
        sig
    }
}

fn composite_pq_len(alg: i64) -> Option<usize> {
    match alg {
        -56 => Some(3309), // ML-DSA-65 + ES384
        -57 => Some(4627), // ML-DSA-87 + ES384
        _ => None,
    }
}

fn is_standalone_pq(alg: i64) -> bool {
    matches!(alg, -48 | -49 | -50 | -59 | -60)
}

fn is_ecdsa_der(alg: i64) -> bool {
    matches!(
        alg,
        -7 | -9
            | -35
            | -36
            | -47
            | -51
            | -52
            | -267
            | -268
            | -300
            | -301
            | -302
            | -70009
            | -65539
            | -65540
            | -65541
    )
}

fn flip_last_byte(bytes: &mut [u8]) -> bool {
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x01;
        true
    } else {
        false
    }
}

fn push_der_integer(out: &mut Vec<u8>, raw: &[u8]) {
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    let trimmed = if first_nz == raw.len() {
        &[0u8][..]
    } else {
        &raw[first_nz..]
    };
    let need_pad = (trimmed[0] & 0x80) != 0;
    let len = trimmed.len() + usize::from(need_pad);
    out.push(0x02);
    push_der_len(out, len);
    if need_pad {
        out.push(0x00);
    }
    out.extend_from_slice(trimmed);
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

/// Flips a bit in `s` while preserving canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` framing.
pub(crate) fn corrupt_der(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut reader = SliceReader::new(bytes).ok()?;
    let [r, s] = reader
        .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
        .ok()?;
    reader.finish().ok()?;
    let mut s_bytes = s.as_bytes().to_vec();
    if s_bytes.is_empty() {
        return None;
    }
    let last = s_bytes.last_mut().unwrap();
    *last ^= 0x01;
    if s_bytes.iter().all(|&b| b == 0) {
        *s_bytes.last_mut().unwrap() = 0x02;
    }
    let mut body = Vec::with_capacity(bytes.len() + 2);
    push_der_integer(&mut body, r.as_bytes());
    push_der_integer(&mut body, &s_bytes);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(0x30);
    push_der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    Some(out)
}

pub(crate) fn apply_fault(fault: FaultKind, alg: i64, bytes: &[u8]) -> Option<Vec<u8>> {
    match fault {
        FaultKind::Raw => raw(alg, bytes),
        FaultKind::Invalid => {
            if let Some(pq_len) = composite_pq_len(alg) {
                if bytes.len() <= pq_len {
                    return None;
                }
                let mut out = bytes[..pq_len].to_vec();
                flip_last_byte(&mut out);
                let bad_der = corrupt_der(&bytes[pq_len..])?;
                out.extend_from_slice(&bad_der);
                Some(out)
            } else if is_ecdsa_der(alg) {
                corrupt_der(bytes)
            } else {
                let mut out = bytes.to_vec();
                flip_last_byte(&mut out).then_some(out)
            }
        }
        FaultKind::InvalidPq => {
            if let Some(pq_len) = composite_pq_len(alg) {
                if bytes.len() <= pq_len {
                    return None;
                }
                let mut out = bytes.to_vec();
                out[pq_len - 1] ^= 0x01;
                Some(out)
            } else if is_standalone_pq(alg) {
                let mut out = bytes.to_vec();
                flip_last_byte(&mut out).then_some(out)
            } else {
                None
            }
        }
        FaultKind::InvalidClassical => {
            if let Some(pq_len) = composite_pq_len(alg) {
                if bytes.len() <= pq_len {
                    return None;
                }
                let mut out = bytes[..pq_len].to_vec();
                let bad_der = corrupt_der(&bytes[pq_len..])?;
                out.extend_from_slice(&bad_der);
                Some(out)
            } else if is_standalone_pq(alg) {
                None
            } else if is_ecdsa_der(alg) {
                corrupt_der(bytes)
            } else {
                let mut out = bytes.to_vec();
                flip_last_byte(&mut out).then_some(out)
            }
        }
        FaultKind::Malformed => {
            if bytes.len() >= 8 {
                Some(bytes[..bytes.len() - 4].to_vec())
            } else if bytes.len() > 1 {
                Some(bytes[..bytes.len() / 2].to_vec())
            } else {
                Some(vec![0x00])
            }
        }
        FaultKind::UpFalse
        | FaultKind::CompressedEcKey
        | FaultKind::AssertBe0Bs1
        | FaultKind::AssertBe1Bs0
        | FaultKind::AssertBe1Bs1
        | FaultKind::AssertBe0Bs0
        | FaultKind::RegBe1Bs0
        | FaultKind::RegBe1Bs1
        | FaultKind::RegBe0Bs1 => None,
    }
}

fn apply_backup_flags(fault: FaultKind, is_assertion: bool, flags: u8) -> Option<u8> {
    match fault {
        FaultKind::UpFalse => Some(flags & !0x01),
        FaultKind::AssertBe0Bs1 if is_assertion => Some((flags & !0x18) | 0x10),
        FaultKind::AssertBe1Bs0 if is_assertion => Some((flags & !0x18) | 0x08),
        FaultKind::AssertBe1Bs1 if is_assertion => Some((flags & !0x18) | 0x18),
        FaultKind::AssertBe0Bs0 if is_assertion => Some(flags & !0x18),
        FaultKind::RegBe1Bs0 if !is_assertion => Some((flags & !0x18) | 0x08),
        FaultKind::RegBe1Bs1 if !is_assertion => Some((flags & !0x18) | 0x18),
        FaultKind::RegBe0Bs1 if !is_assertion => Some((flags & !0x18) | 0x10),
        _ => None,
    }
}

pub(crate) fn raw(alg: i64, bytes: &[u8]) -> Option<Vec<u8>> {
    let mut sig = bytes.to_vec();
    // ML-DSA prefixes have fixed lengths. Only the trailing ES384 is DER.
    let (offset, width) = match alg {
        -7 | -9 | -47 | -300 | -70009 | -65539 => (0, 32),
        -35 | -51 | -267 | -301 | -65540 => (0, 48),
        -36 | -52 | -302 | -65541 => (0, 66),
        -268 => (0, 64),
        -56 => (3309, 48),
        -57 => (4627, 48),
        _ => return None,
    };
    let raw = p1363(sig.get(offset..)?, width)?;
    sig.truncate(offset);
    sig.extend(raw);
    Some(sig)
}

fn p1363(bytes: &[u8], width: usize) -> Option<Vec<u8>> {
    let mut reader = SliceReader::new(bytes).ok()?;
    let pair = reader
        .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
        .ok()?;
    reader.finish().ok()?;
    let mut out = vec![0; width * 2];
    for (part, value) in out.chunks_mut(width).zip(pair) {
        let n = value.as_bytes();
        if n.iter().all(|&b| b == 0) {
            return None;
        }
        part[width.checked_sub(n.len())?..].copy_from_slice(n);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DER: &[u8] = &[48, 7, 2, 2, 0, 128, 2, 1, 1];

    #[test]
    fn scoped_once() {
        let test = SignatureTest::default();
        let rp = Sha256::digest("example.org");
        let arm = "/api/signature-test?mode=once";
        for name in [None, Some(""), Some("https://example.org"), Some("a..b")] {
            assert!(!test.set(arm, name));
        }
        assert!(test.set(arm, Some("Example.org")));
        assert_eq!(test.encode(-7, None, DER.to_vec()), DER);
        assert_eq!(test.encode(-7, Some(&[1; 32]), DER.to_vec()), DER);
        assert_eq!(test.encode(-8, Some(&rp), DER.to_vec()), DER);
        assert_eq!(test.encode(-7, Some(&rp), vec![1]), vec![1]);
        std::thread::scope(|s| {
            let jobs: Vec<_> = (0..8)
                .map(|_| s.spawn(|| test.encode(-7, Some(&rp), DER.to_vec())))
                .collect();
            assert_eq!(
                jobs.into_iter()
                    .map(|j| j.join().unwrap())
                    .filter(|v| v.len() == 64)
                    .count(),
                1
            );
        });
        assert_eq!(test.status(), "der");
        *test.current() = Mode::Once(FaultKind::Raw, Some(rp.into()), Instant::now());
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
        assert_eq!(test.status(), "der");
    }

    #[test]
    fn continuous() {
        let test = SignatureTest::default();
        assert_eq!(test.encode(-7, None, DER.to_vec()), DER);
        assert!(test.set("/api/signature-test?mode=all", None));
        for (alg, width) in [
            (-7, 32),
            (-47, 32),
            (-35, 48),
            (-267, 48),
            (-268, 64),
            (-36, 66),
            (-302, 66),
        ] {
            let raw = test.encode(alg, None, DER.to_vec());
            assert_eq!(raw.len(), width * 2);
            assert_eq!(raw[width - 1], 128);
            assert_eq!(raw[width * 2 - 1], 1);
        }
        let mut comp = vec![7; 3309];
        comp.extend(DER);
        let raw = test.encode(-56, None, comp);
        assert_eq!(raw.len(), 3309 + 96);
        assert!(raw[..3309].iter().all(|&b| b == 7));
        assert!(test.set("/api/signature-test?mode=der", None));
        assert_eq!(test.status(), "der");
    }

    #[test]
    fn invalid_assertion_modes_preserve_attestation_and_framing() {
        let test = SignatureTest::default();
        let rp = Sha256::digest("rp.example");

        // 1. Cryptographically invalid (valid DER framing, assertions only, once)
        assert!(test.set("/api/signature-test?mode=once&fault=invalid", None));
        assert_eq!(test.status(), "invalid_once");
        // Attestation (assertion_rp = None) is untouched and does NOT consume once.
        assert_eq!(test.encode(-7, None, DER.to_vec()), DER);
        assert_eq!(test.status(), "invalid_once");
        // Assertion is corrupted while remaining valid ASN.1 DER (s changed from 1 -> 2).
        let bad = test.encode(-7, Some(&rp), DER.to_vec());
        assert_ne!(bad, DER);
        let mut reader = SliceReader::new(&bad).unwrap();
        let [r, s] = reader
            .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
            .unwrap();
        reader.finish().unwrap();
        assert_eq!(r.as_bytes(), &[128]);
        assert_eq!(s.as_bytes(), &[2]);
        assert_eq!(test.status(), "der");

        // 2. Composite PQ-only vs Classical-only corruption
        let mut comp = vec![0xaa; 3309];
        comp.extend(DER);
        assert!(test.set("/api/signature-test?mode=all&fault=invalid_pq", None));
        assert_eq!(test.status(), "invalid_pq_all");
        let pq_bad = test.encode(-56, Some(&rp), comp.clone());
        assert_eq!(pq_bad[3308], 0xab);
        assert_eq!(&pq_bad[3309..], DER); // classical half untouched
        // Classical standalone ES256 untouched in invalid_pq mode.
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);

        assert!(test.set(
            "/api/signature-test?mode=all&fault=invalid_classical",
            None
        ));
        assert_eq!(test.status(), "invalid_classical_all");
        let cl_bad = test.encode(-56, Some(&rp), comp.clone());
        assert_eq!(&cl_bad[..3309], &comp[..3309]); // PQ half untouched
        assert_ne!(&cl_bad[3309..], DER); // classical half corrupted
        assert!(SliceReader::new(&cl_bad[3309..]).is_ok());
        // Standalone ML-DSA-65 untouched in invalid_classical mode.
        let mldsa = vec![0x55; 3309];
        assert_eq!(test.encode(-49, Some(&rp), mldsa.clone()), mldsa);

        // 3. Malformed / truncated
        assert!(test.set("/api/signature-test?mode=once&fault=malformed", None));
        assert_eq!(test.status(), "malformed_once");
        let trunc = test.encode(-257, Some(&rp), vec![0x42; 256]);
        assert_eq!(trunc.len(), 252);
        assert_eq!(test.status(), "der");

        // 4. ML-DSA-44 (-48), ML-DSA-65 (-49), ML-DSA-87 (-50)
        for (alg, len) in [(-48, 2420usize), (-49, 3309), (-50, 4627)] {
            let sig = vec![0x5a; len];
            // invalid_classical leaves standalone ML-DSA untouched and does not consume once
            assert!(test.set("/api/signature-test?mode=once&fault=invalid_classical", None));
            assert_eq!(test.encode(alg, Some(&rp), sig.clone()), sig);
            assert_eq!(test.status(), "invalid_classical_once");

            // invalid & invalid_pq flip the last byte, preserving length
            for fault in ["invalid", "invalid_pq"] {
                assert!(test.set(&format!("/api/signature-test?mode=once&fault={fault}"), None));
                let bad = test.encode(alg, Some(&rp), sig.clone());
                assert_eq!(bad.len(), len);
                assert_eq!(bad[len - 1], 0x5b);
                assert_eq!(&bad[..len - 1], &sig[..len - 1]);
                assert_eq!(test.status(), "der");
            }

            // malformed truncates by 4 bytes
            assert!(test.set("/api/signature-test?mode=once&fault=malformed", None));
            let trunc = test.encode(alg, Some(&rp), sig);
            assert_eq!(trunc.len(), len - 4);
            assert_eq!(test.status(), "der");
        }

        // 5. P-384 (-35), P-521 (-36), Brainpool ESB384 (-267), ESB512 (-268)
        for alg in [-35, -36, -267, -268] {
            // invalid_pq leaves standalone classical curves untouched and does not consume once
            assert!(test.set("/api/signature-test?mode=once&fault=invalid_pq", None));
            assert_eq!(test.encode(alg, Some(&rp), DER.to_vec()), DER);
            assert_eq!(test.status(), "invalid_pq_once");

            // invalid & invalid_classical produce valid DER with flipped s
            for fault in ["invalid", "invalid_classical"] {
                assert!(test.set(&format!("/api/signature-test?mode=once&fault={fault}"), None));
                let bad = test.encode(alg, Some(&rp), DER.to_vec());
                assert_ne!(bad, DER);
                let mut reader = SliceReader::new(&bad).unwrap();
                let [r, s] = reader
                    .sequence(|r| -> der::Result<_> { Ok([UintRef::decode(r)?, UintRef::decode(r)?]) })
                    .unwrap();
                reader.finish().unwrap();
                assert_eq!(r.as_bytes(), &[128]);
                assert_eq!(s.as_bytes(), &[2]);
                assert_eq!(test.status(), "der");
            }

            // malformed truncates by 4 bytes
            assert!(test.set("/api/signature-test?mode=once&fault=malformed", None));
            let trunc = test.encode(alg, Some(&rp), DER.to_vec());
            assert_eq!(trunc.len(), DER.len() - 4);
            assert_eq!(test.status(), "der");
        }

        // 6. UP = false (clears bit 0x01 in authData[32] while keeping signature untouched)
        assert!(test.set("/api/signature-test?mode=once&fault=up_false", None));
        assert_eq!(test.status(), "up_false_once");
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x41), 0x40);
        assert_eq!(test.status(), "der");
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05);

        assert!(test.set("/api/signature-test?mode=all&fault=up_false", None));
        assert_eq!(test.status(), "up_false_all");
        assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x44);
        assert_eq!(test.auth_data_flags(true, Some(&rp), 0x01), 0x00);

        // 7. Compressed EC2 public key (WebAuthn violation negative test; signatures untouched)
        assert!(test.set("/api/signature-test?mode=once&fault=compressed_ec_key", None));
        assert_eq!(test.status(), "compressed_ec_key_once");
        assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
        assert!(test.compress_ec_public_key(&rp));
        assert_eq!(test.status(), "der");
        assert!(!test.compress_ec_public_key(&rp));

        assert!(test.set("/api/signature-test?mode=all&fault=compressed_ec_key", None));
        assert_eq!(test.status(), "compressed_ec_key_all");
        assert!(test.compress_ec_public_key(&rp));
        assert!(test.compress_ec_public_key(&rp));
        assert_eq!(test.status(), "compressed_ec_key_all");

        // 8. Assertion BE/BS backup-flag transitions (stage-scoped, signatures untouched)
        for (fault, alias, expected_bits) in [
            ("assert_be0_bs1", "be0_bs1", 0x10u8),
            ("assert_be1_bs0", "be1_bs0", 0x08),
            ("assert_be1_bs1", "be1_bs1", 0x18),
            ("assert_be0_bs0", "be0_bs0", 0x00),
        ] {
            for name in [fault, alias] {
                assert!(test.set(&format!("/api/signature-test?mode=once&fault={name}"), None));
                assert_eq!(test.status(), format!("{fault}_once"));
                assert_eq!(test.encode(-7, Some(&rp), DER.to_vec()), DER);
                // Registration stage must NOT mutate or consume assertion-only once mode
                assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x45);
                assert_eq!(test.status(), format!("{fault}_once"));
                // Assertion stage mutates only BE/BS (0x18), preserving UP/UV/AT/ED bits (0xC5)
                assert_eq!(
                    test.auth_data_flags(true, Some(&rp), 0xC5 | 0x08),
                    0xC5 | expected_bits
                );
                assert_eq!(test.status(), "der");
            }
            assert!(test.set(&format!("/api/signature-test?mode=all&fault={fault}"), None));
            assert_eq!(test.status(), format!("{fault}_all"));
            assert_eq!(test.auth_data_flags(false, Some(&rp), 0x41), 0x41);
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05 | expected_bits);
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x19), 0x01 | expected_bits);
            assert_eq!(test.status(), format!("{fault}_all"));
        }

        // 9. Registration BE/BS backup flags (stage-scoped to MakeCredential)
        for (fault, expected_bits) in [
            ("reg_be1_bs0", 0x08u8),
            ("reg_be1_bs1", 0x18),
            ("reg_be0_bs1", 0x10),
        ] {
            assert!(test.set(&format!("/api/signature-test?mode=once&fault={fault}"), None));
            assert_eq!(test.status(), format!("{fault}_once"));
            // Assertion stage must NOT mutate or consume registration-only once mode
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x05), 0x05);
            assert_eq!(test.status(), format!("{fault}_once"));
            assert_eq!(test.auth_data_flags(false, Some(&rp), 0x45), 0x45 | expected_bits);
            assert_eq!(test.status(), "der");

            assert!(test.set(&format!("/api/signature-test?mode=all&fault={fault}"), None));
            assert_eq!(test.status(), format!("{fault}_all"));
            assert_eq!(test.auth_data_flags(true, Some(&rp), 0x01), 0x01);
            assert_eq!(test.auth_data_flags(false, Some(&rp), 0x41), 0x41 | expected_bits);
            assert_eq!(test.status(), format!("{fault}_all"));
        }

        assert!(test.set("/api/signature-test?mode=der", None));
        assert_eq!(test.status(), "der");
    }
}
