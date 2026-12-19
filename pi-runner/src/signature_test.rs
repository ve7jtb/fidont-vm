//! Volatile negative testing of relying-party signature decoders.
use der::{Decode, Reader, SliceReader, asn1::UintRef};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Default)]
enum Mode {
    #[default]
    Der,
    Once([u8; 32], Instant),
    All,
}

#[derive(Default)]
pub struct SignatureTest(Mutex<Mode>);

impl SignatureTest {
    fn current(&self) -> std::sync::MutexGuard<'_, Mode> {
        let mut mode = self.0.lock().unwrap();
        if matches!(*mode, Mode::Once(_, deadline) if Instant::now() >= deadline) {
            *mode = Mode::Der;
        }
        mode
    }

    pub fn status(&self) -> &'static str {
        match *self.current() {
            Mode::Der => "der",
            Mode::Once(..) => "once",
            Mode::All => "all",
        }
    }

    pub(crate) fn set(&self, target: &str, rp: Option<&str>) -> bool {
        let next = match (target, rp) {
            ("/api/signature-test?mode=der", None) => Mode::Der,
            ("/api/signature-test?mode=all", None) => Mode::All,
            ("/api/signature-test?mode=once", Some(name))
                if name.len() <= 253
                    && name.split('.').all(|s| {
                        (1..=63).contains(&s.len())
                            && !s.starts_with('-')
                            && !s.ends_with('-')
                            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    }) =>
            {
                Mode::Once(
                    Sha256::digest(name.to_ascii_lowercase()).into(),
                    Instant::now() + Duration::from_secs(120),
                )
            }
            _ => return false,
        };
        *self.current() = next;
        true
    }

    pub fn encode(&self, alg: i64, assertion_rp: Option<&[u8]>, mut sig: Vec<u8>) -> Vec<u8> {
        let mut mode = self.current();
        match &*mode {
            Mode::Der => return sig,
            Mode::Once(hash, _) if assertion_rp != Some(hash.as_slice()) => return sig,
            _ => {}
        }
        let Some(out) = raw(alg, &sig) else {
            return sig;
        };
        sig = out;
        if matches!(*mode, Mode::Once(..)) {
            *mode = Mode::Der;
        }
        sig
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
        *test.current() = Mode::Once(rp.into(), Instant::now());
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
            let mut expected = vec![0; 2 * width];
            expected[width - 1] = 128;
            expected[2 * width - 1] = 1;
            assert_eq!(test.encode(alg, None, DER.to_vec()), expected);
        }
        for (alg, len) in [(-56, 3309), (-57, 4627)] {
            let sig = [vec![42; len], DER.to_vec()].concat();
            let raw = test.encode(alg, None, sig);
            assert_eq!(&raw[..len], vec![42; len]);
            assert_eq!(&raw[len..], test.encode(-35, None, DER.to_vec()));
        }
        for alg in [-8, -49, -50, -53, -59, -257] {
            assert_eq!(test.encode(alg, None, DER.to_vec()), DER);
        }
        assert_eq!(test.status(), "all");
        assert_eq!(SignatureTest::default().status(), "der");
        assert!(test.set("/api/signature-test?mode=der", None));
        assert_eq!(test.encode(-7, None, DER.to_vec()), DER);
    }
}
