//! Simulated HID only. Diagnostics contain counts and timing, never response bytes.
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct Stats {
    start: Instant,
    last: Instant,
    gap: Duration,
    expected: Option<usize>,
    received: usize,
    last_seq: Option<u8>,
    keepalives: usize,
}

impl Stats {
    fn new(start: Instant) -> Self {
        Self {
            start,
            last: start,
            gap: Duration::ZERO,
            expected: None,
            received: 0,
            last_seq: None,
            keepalives: 0,
        }
    }

    fn error(&self, reason: &str) -> String {
        format!(
            "HID {reason}: reports={} expected={:?} last_seq={:?} keepalives={} elapsed_ms={} max_gap_ms={} idle_ms={}",
            self.received,
            self.expected,
            self.last_seq,
            self.keepalives,
            self.start.elapsed().as_millis(),
            self.gap.as_millis(),
            self.last.elapsed().as_millis()
        )
    }

    fn read(&mut self, mut f: &File, end: Instant) -> Result<[u8; 64], String> {
        let mut p = libc::pollfd {
            fd: f.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(self.error("deadline"));
            }
            let ms = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32;
            // SAFETY: one valid pollfd, with the File borrowed throughout.
            let n = unsafe { libc::poll(&mut p, 1, ms) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(self.error(&format!("poll: {e}")));
            }
            if n == 0 {
                return Err(self.error("deadline"));
            }
            if p.revents & libc::POLLIN == 0 {
                return Err(self.error("disconnected"));
            }
            let mut r = [0; 64];
            match f.read(&mut r) {
                Ok(64) => {}
                Ok(_) => return Err(self.error("short report")),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(self.error(&format!("read: {e}"))),
            }
            let now = Instant::now();
            self.gap = self.gap.max(now - self.last);
            self.last = now;
            return Ok(r);
        }
    }
}

// A single reader owns this response until it is complete. Buffer every report
// allowed by the wire length, without blocking on downstream processing.
fn drain(
    f: &File,
    cid: &[u8],
    cmd: u8,
    start: Instant,
    timeout: Duration,
) -> Result<Vec<[u8; 64]>, String> {
    let mut stats = Stats::new(start);
    let end = start + timeout;
    let first = loop {
        let r = stats.read(f, end)?;
        if r[..4] != *cid {
            return Err(stats.error("wrong channel"));
        }
        if r[4] != 0xbb {
            break r;
        }
        if r[5..7] != [0, 1] || !matches!(r[7], 1 | 2) {
            return Err(stats.error("invalid keepalive"));
        }
        stats.keepalives += 1;
    };
    if first[4] != cmd {
        return Err(stats.error("unexpected command"));
    }
    let length = u16::from_be_bytes([first[5], first[6]]) as usize;
    let count = 1 + length.saturating_sub(57).div_ceil(59);
    stats.expected = Some(count);
    let mut queue = Vec::with_capacity(count);
    queue.push(first);
    stats.received = 1;
    for index in 0..count - 1 {
        let r = stats.read(f, end)?;
        if r[..4] != *cid {
            return Err(stats.error("wrong channel"));
        }
        if r[4] != (index & 127) as u8 {
            return Err(stats.error("continuation mismatch"));
        }
        stats.last_seq = Some(r[4]);
        stats.received += 1;
        queue.push(r);
    }
    Ok(queue)
}

fn assemble(queue: Vec<[u8; 64]>) -> Vec<u8> {
    let first = &queue[0];
    let length = u16::from_be_bytes([first[5], first[6]]) as usize;
    let mut result = Vec::with_capacity(length);
    result.extend_from_slice(&first[7..7 + length.min(57)]);
    for r in &queue[1..] {
        result.extend_from_slice(&r[5..5 + (length - result.len()).min(59)]);
    }
    result
}

pub(super) fn receive(f: &File, cid: &[u8], cmd: u8) -> Vec<u8> {
    let start = Instant::now();
    let frames = std::thread::scope(|s| {
        let reader = s.spawn(|| drain(f, cid, cmd, start, Duration::from_secs(45)));
        reader.join().expect("HID reader panicked")
    });
    assemble(frames.unwrap_or_else(|e| panic!("{e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    use std::thread;

    fn pair() -> (File, UnixStream) {
        let (r, w) = UnixStream::pair().unwrap();
        (File::from(OwnedFd::from(r)), w)
    }
    const CID: [u8; 4] = [3, 2, 1, 0];
    fn frames(bytes: &[u8]) -> Vec<[u8; 64]> {
        let mut first = [0; 64];
        first[..4].copy_from_slice(&CID);
        first[4] = 0x90;
        first[5..7].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
        let n = bytes.len().min(57);
        first[7..7 + n].copy_from_slice(&bytes[..n]);
        let mut v = vec![first];
        for (i, part) in bytes[n..].chunks(59).enumerate() {
            let mut packet = [0; 64];
            packet[..4].copy_from_slice(&CID);
            packet[4] = (i % 128) as u8;
            packet[5..5 + part.len()].copy_from_slice(part);
            v.push(packet);
        }
        v
    }
    #[test]
    fn delayed_consumer_preserves_enterprise_mtc_pq_and_wire_maximum() {
        for n in [0, 57, 58, 7976, 9301, 14566, 65535] {
            let bytes: Vec<_> = (0..n).map(|i| i as u8).collect();
            let (f, mut w) = pair();
            thread::scope(|s| {
                let reader =
                    s.spawn(|| drain(&f, &CID, 0x90, Instant::now(), Duration::from_secs(5)));
                for frame in frames(&bytes) {
                    w.write_all(&frame).unwrap()
                }
                if n > 63 * 59 {
                    thread::sleep(Duration::from_millis(90))
                }
                assert_eq!(assemble(reader.join().unwrap().unwrap()), bytes)
            });
        }
    }
    #[test]
    fn truncated_tail_reports_counts_and_never_resends() {
        let (f, mut w) = pair();
        for packet in frames(&[11; 9301]).iter().take(3) {
            w.write_all(packet).unwrap()
        }
        let err = drain(&f, &CID, 0x90, Instant::now(), Duration::from_millis(100)).unwrap_err();
        assert!(
            err.contains("deadline")
                && err.contains("reports=3 expected=Some(158)")
                && err.contains("last_seq=Some(1)")
                && err.contains("max_gap_ms="),
            "{err}"
        );
        w.set_nonblocking(true).unwrap();
        assert_eq!(
            w.read(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn missing_middle_report_is_not_a_timeout() {
        let (f, mut w) = pair();
        let packets = frames(&[7; 200]);
        for i in [0, 1, 3] {
            w.write_all(&packets[i]).unwrap()
        }
        let err = drain(&f, &CID, 0x90, Instant::now(), Duration::from_secs(1)).unwrap_err();
        assert!(err.contains("continuation mismatch") && err.contains("reports=2"));
    }
    #[test]
    fn keepalive_does_not_consume_payload_capacity() {
        let (f, mut w) = pair();
        let mut ka = frames(&[2])[0];
        ka[4] = 0xbb;
        w.write_all(&ka).unwrap();
        w.write_all(&frames(&[0])[0]).unwrap();
        assert_eq!(receive(&f, &CID, 0x90), [0]);
    }
    #[test]
    fn wrong_channel_short_read_and_disconnect_are_distinct() {
        for (n, why) in [
            (64, "wrong channel"),
            (10, "short report"),
            (0, "short report"),
        ] {
            let (f, mut w) = pair();
            w.write_all(&[0; 64][..n]).unwrap();
            drop(w);
            let e = drain(&f, &CID, 0x90, Instant::now(), Duration::from_secs(1)).unwrap_err();
            assert!(
                e.contains(why) || n == 0 && e.contains("disconnected"),
                "{e}"
            );
        }
    }
}
