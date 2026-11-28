//! 64-byte CTAPHID transport abstraction for Linux `/dev/hidg0` and in-memory tests.

use opensk::api::connection::{RecvStatus, UsbEndpoint};
use opensk::ctap::status_code::{Ctap2StatusCode, CtapResult};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub trait HidTransport: Send {
    fn send(&mut self, buf: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()>;
    fn recv(&mut self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus>;
    fn is_connected(&self) -> bool {
        true
    }
    fn reconnect(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
pub struct SharedHid {
    inner: Arc<Mutex<Box<dyn HidTransport>>>,
}

impl SharedHid {
    pub fn new(transport: impl HidTransport + 'static) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Box::new(transport))),
        }
    }

    pub fn send(&self, buf: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()> {
        self.inner.lock().unwrap().send(buf, endpoint)
    }

    pub fn recv(&self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        self.inner.lock().unwrap().recv(buf, timeout_ms)
    }

    pub fn is_connected(&self) -> bool {
        self.inner.lock().unwrap().is_connected()
    }

    pub fn reconnect(&self) -> io::Result<()> {
        self.inner.lock().unwrap().reconnect()
    }
}

/// Linux USB gadget HID device (`/dev/hidg0`) with non-blocking `poll(2)` reads.
pub struct LinuxHidGadget {
    path: PathBuf,
    file: Option<File>,
}

impl LinuxHidGadget {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = open_nonblock(&path).ok();
        Ok(Self { path, file })
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn open_nonblock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

impl HidTransport for LinuxHidGadget {
    fn is_connected(&self) -> bool {
        self.file.is_some()
    }

    fn reconnect(&mut self) -> io::Result<()> {
        self.file = None;
        let f = open_nonblock(&self.path)?;
        self.file = Some(f);
        Ok(())
    }

    fn send(&mut self, buf: &[u8; 64], _endpoint: UsbEndpoint) -> CtapResult<()> {
        let Some(file) = self.file.as_mut() else {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        };
        let fd = file.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // Wait up to 2000ms for the host to drain the IN endpoint.
        let rc = unsafe { libc::poll(&mut pfd, 1, 2000) };
        if rc <= 0 || (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            self.file = None;
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        }
        match file.write_all(buf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
            Err(_) => {
                self.file = None;
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
        }
    }

    fn recv(&mut self, buf: &mut [u8; 64], timeout_ms: usize) -> CtapResult<RecvStatus> {
        let Some(file) = self.file.as_mut() else {
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        };
        let fd = file.as_raw_fd();
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = timeout_ms.min(i32::MAX as usize) as libc::c_int;
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if rc == 0 {
            return Ok(RecvStatus::Timeout);
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(RecvStatus::Timeout);
            }
            self.file = None;
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        }
        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            self.file = None;
            return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE);
        }

        buf.fill(0);
        match file.read(buf) {
            Ok(0) => {
                self.file = None;
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
            Ok(_n) => Ok(RecvStatus::Received(UsbEndpoint::MainHid)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(RecvStatus::Timeout),
            Err(_) => {
                self.file = None;
                Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_HARDWARE_FAILURE)
            }
        }
    }
}

/// In-memory CTAPHID transport for unit & integration tests.
#[derive(Default)]
#[allow(dead_code)]
pub struct MemoryHidTransport {
    pub rx: VecDeque<[u8; 64]>,
    pub tx: Vec<[u8; 64]>,
}

impl HidTransport for MemoryHidTransport {
    fn send(&mut self, buf: &[u8; 64], _endpoint: UsbEndpoint) -> CtapResult<()> {
        self.tx.push(*buf);
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8; 64], _timeout_ms: usize) -> CtapResult<RecvStatus> {
        if let Some(pkt) = self.rx.pop_front() {
            *buf = pkt;
            Ok(RecvStatus::Received(UsbEndpoint::MainHid))
        } else {
            Ok(RecvStatus::Timeout)
        }
    }
}
