//! Pure-Rust Linux GPIO v2 character-device driver for Raspberry Pi 5 button & LED.
//!
//! Auto-detects the Raspberry Pi 5 RP1 GPIO controller (`pinctrl-rp1` on `/dev/gpiochip4` or
//! `/dev/gpiochip0` depending on kernel version) without any external C library dependencies.
//! On non-Linux hosts (e.g. macOS development/testing), compiles cleanly as a no-op stub.

use crate::control::ControlState;
use std::sync::Arc;
use std::thread;

#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct GpioConfig {
    pub chip: Option<String>,
    pub button_pin: Option<u32>,
    pub led_pin: Option<u32>,
    pub active_low: bool,
}

#[cfg(target_os = "linux")]
mod linux {
    use super::GpioConfig;
    use crate::control::ControlState;
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::io;
    use std::mem::size_of;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    // Linux <linux/gpio.h> v2 ABI constants
    const GPIO_GET_CHIPINFO_IOCTL: libc::c_ulong = 0x8044_B401;
    const GPIO_V2_GET_LINE_IOCTL: libc::c_ulong = 0xC250_B407;
    const GPIO_V2_LINE_SET_VALUES_IOCTL: libc::c_ulong = 0xC010_B40F;

    const GPIO_V2_LINE_FLAG_ACTIVE_LOW: u64 = 1 << 1;
    const GPIO_V2_LINE_FLAG_INPUT: u64 = 1 << 2;
    const GPIO_V2_LINE_FLAG_OUTPUT: u64 = 1 << 3;
    const GPIO_V2_LINE_FLAG_EDGE_RISING: u64 = 1 << 4;
    const GPIO_V2_LINE_FLAG_BIAS_PULL_UP: u64 = 1 << 8;
    const GPIO_V2_LINE_FLAG_BIAS_PULL_DOWN: u64 = 1 << 9;

    const GPIO_V2_LINE_ATTR_ID_DEBOUNCE: u32 = 3;
    const GPIO_V2_LINE_EVENT_RISING_EDGE: u32 = 1;

    #[repr(C)]
    struct GpioChipInfo {
        name: [u8; 32],
        label: [u8; 32],
        lines: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct GpioV2LineAttribute {
        id: u32,
        padding: u32,
        value: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct GpioV2LineConfigAttribute {
        attr: GpioV2LineAttribute,
        mask: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct GpioV2LineConfig {
        flags: u64,
        num_attrs: u32,
        padding: [u32; 5],
        attrs: [GpioV2LineConfigAttribute; 10],
    }

    impl Default for GpioV2LineConfig {
        fn default() -> Self {
            Self {
                flags: 0,
                num_attrs: 0,
                padding: [0; 5],
                attrs: [GpioV2LineConfigAttribute::default(); 10],
            }
        }
    }

    #[repr(C)]
    struct GpioV2LineRequest {
        offsets: [u32; 64],
        consumer: [u8; 32],
        config: GpioV2LineConfig,
        num_lines: u32,
        event_buffer_size: u32,
        padding: [u32; 5],
        fd: i32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct GpioV2LineEvent {
        timestamp_ns: u64,
        id: u32,
        offset: u32,
        seqno: u32,
        line_seqno: u32,
        padding: [u32; 6],
    }

    #[repr(C)]
    struct GpioV2LineValues {
        bits: u64,
        mask: u64,
    }

    const _: () = assert!(size_of::<GpioChipInfo>() == 68);
    const _: () = assert!(size_of::<GpioV2LineAttribute>() == 16);
    const _: () = assert!(size_of::<GpioV2LineConfigAttribute>() == 24);
    const _: () = assert!(size_of::<GpioV2LineConfig>() == 272);
    const _: () = assert!(size_of::<GpioV2LineRequest>() == 592);
    const _: () = assert!(size_of::<GpioV2LineEvent>() == 48);
    const _: () = assert!(size_of::<GpioV2LineValues>() == 16);

    fn cstr_bytes(bytes: &[u8]) -> String {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    }

    fn detect_pi5_gpiochip(override_chip: Option<&str>) -> io::Result<String> {
        if let Some(chip) = override_chip {
            return Ok(chip.to_string());
        }
        // Scan /dev/gpiochip0..15 for Raspberry Pi 5 RP1 controller ("pinctrl-rp1")
        // or Raspberry Pi 4/3 ("pinctrl-bcm2711" / "pinctrl-bcm2835").
        let mut fallback: Option<String> = None;
        for idx in 0..16 {
            let path = format!("/dev/gpiochip{idx}");
            let Ok(file) = OpenOptions::new().read(true).write(true).open(&path) else {
                continue;
            };
            let mut info = GpioChipInfo {
                name: [0; 32],
                label: [0; 32],
                lines: 0,
            };
            let rc = unsafe { libc::ioctl(file.as_raw_fd(), GPIO_GET_CHIPINFO_IOCTL as _, &mut info) };
            if rc == 0 {
                let label = cstr_bytes(&info.label);
                if label.contains("pinctrl-rp1") {
                    eprintln!("[gpio] Auto-detected Pi 5 RP1 GPIO chip: {path} (label={label}, lines={})", info.lines);
                    return Ok(path);
                }
                if fallback.is_none() && label.contains("pinctrl-bcm") {
                    fallback = Some(path);
                }
            }
        }
        if let Some(fb) = fallback {
            eprintln!("[gpio] Using detected BCM GPIO chip: {fb}");
            return Ok(fb);
        }
        for candidate in ["/dev/gpiochip4", "/dev/gpiochip0"] {
            if std::path::Path::new(candidate).exists() {
                return Ok(candidate.to_string());
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "No /dev/gpiochip* device found",
        ))
    }

    fn request_line(chip_path: &str, pin: u32, config: GpioV2LineConfig, consumer: &str) -> io::Result<OwnedFd> {
        let c_path = CString::new(chip_path)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid chip path"))?;
        let chip_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if chip_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let chip_fd = unsafe { OwnedFd::from_raw_fd(chip_fd) };

        let mut req = GpioV2LineRequest {
            offsets: [0; 64],
            consumer: [0; 32],
            config,
            num_lines: 1,
            event_buffer_size: 16,
            padding: [0; 5],
            fd: -1,
        };
        req.offsets[0] = pin;
        let c_bytes = consumer.as_bytes();
        let copy_len = c_bytes.len().min(31);
        req.consumer[..copy_len].copy_from_slice(&c_bytes[..copy_len]);

        let rc = unsafe { libc::ioctl(chip_fd.as_raw_fd(), GPIO_V2_GET_LINE_IOCTL as _, &mut req) };
        if rc < 0 || req.fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedFd::from_raw_fd(req.fd) })
    }

    fn set_led_value(fd: &OwnedFd, on: bool) {
        let mut vals = GpioV2LineValues {
            bits: u64::from(on),
            mask: 1,
        };
        let _ = unsafe { libc::ioctl(fd.as_raw_fd(), GPIO_V2_LINE_SET_VALUES_IOCTL as _, &mut vals) };
    }

    pub fn spawn_gpio_threads(cfg: GpioConfig, control: Arc<ControlState>) -> Vec<thread::JoinHandle<()>> {
        let mut handles = Vec::new();
        if cfg.button_pin.is_none() && cfg.led_pin.is_none() {
            return handles;
        }

        let chip_path = match detect_pi5_gpiochip(cfg.chip.as_deref()) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[gpio] GPIO disabled (could not open gpiochip: {e})");
                return handles;
            }
        };

        if let Some(pin) = cfg.button_pin {
            let chip = chip_path.clone();
            let ctrl = control.clone();
            let active_low = cfg.active_low;
            let mut line_cfg = GpioV2LineConfig::default();
            line_cfg.flags = GPIO_V2_LINE_FLAG_INPUT | GPIO_V2_LINE_FLAG_EDGE_RISING;
            if active_low {
                line_cfg.flags |= GPIO_V2_LINE_FLAG_ACTIVE_LOW | GPIO_V2_LINE_FLAG_BIAS_PULL_UP;
            } else {
                line_cfg.flags |= GPIO_V2_LINE_FLAG_BIAS_PULL_DOWN;
            }
            // 20 ms hardware/kernel debounce
            line_cfg.num_attrs = 1;
            line_cfg.attrs[0] = GpioV2LineConfigAttribute {
                attr: GpioV2LineAttribute {
                    id: GPIO_V2_LINE_ATTR_ID_DEBOUNCE,
                    padding: 0,
                    value: 20_000,
                },
                mask: 1,
            };

            match request_line(&chip, pin, line_cfg, "fidont-pi-button") {
                Ok(line_fd) => {
                    control.push_log(format!(
                        "[gpio] Button active on {chip} GPIO {pin} (active_low={active_low}, 20ms debounce)"
                    ));
                    ctrl.set_gpio_button_info(Some(format!("{chip}:GPIO{pin}")));
                    handles.push(thread::spawn(move || {
                        let mut last_press = Instant::now() - Duration::from_secs(1);
                        while !ctrl.shutdown.load(Ordering::Relaxed) {
                            let mut pfd = libc::pollfd {
                                fd: line_fd.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            let rc = unsafe { libc::poll(&mut pfd, 1, 250) };
                            if rc <= 0 {
                                continue;
                            }
                            let mut ev = GpioV2LineEvent::default();
                            let n = unsafe {
                                libc::read(
                                    line_fd.as_raw_fd(),
                                    &mut ev as *mut _ as *mut libc::c_void,
                                    size_of::<GpioV2LineEvent>(),
                                )
                            };
                            if n == size_of::<GpioV2LineEvent>() as isize
                                && ev.id == GPIO_V2_LINE_EVENT_RISING_EDGE
                                && last_press.elapsed() >= Duration::from_millis(250)
                            {
                                last_press = Instant::now();
                                ctrl.approve_up(&format!("GPIO{pin} button"));
                            }
                        }
                    }));
                }
                Err(e) => {
                    control.push_log(format!("[gpio] Warning: failed to claim button GPIO {pin} on {chip}: {e}"));
                }
            }
        }

        if let Some(pin) = cfg.led_pin {
            let chip = chip_path.clone();
            let ctrl = control.clone();
            let mut line_cfg = GpioV2LineConfig::default();
            line_cfg.flags = GPIO_V2_LINE_FLAG_OUTPUT;

            match request_line(&chip, pin, line_cfg, "fidont-pi-led") {
                Ok(line_fd) => {
                    eprintln!("[gpio] Status LED active on {chip} GPIO {pin}");
                    handles.push(thread::spawn(move || {
                        let mut phase = false;
                        while !ctrl.shutdown.load(Ordering::Relaxed) {
                            let waiting = ctrl.waiting_for_up.load(Ordering::Relaxed);
                            let winking = ctrl.winking.load(Ordering::Relaxed);
                            if waiting || winking {
                                phase = !phase;
                                set_led_value(&line_fd, phase);
                                thread::sleep(Duration::from_millis(if winking { 100 } else { 200 }));
                            } else {
                                if phase {
                                    phase = false;
                                    set_led_value(&line_fd, false);
                                }
                                thread::sleep(Duration::from_millis(100));
                            }
                        }
                        set_led_value(&line_fd, false);
                    }));
                }
                Err(e) => {
                    eprintln!("[gpio] Warning: failed to claim LED GPIO {pin} on {chip}: {e}");
                }
            }
        }

        handles
    }
}

#[cfg(not(target_os = "linux"))]
mod stub {
    use super::GpioConfig;
    use crate::control::ControlState;
    use std::sync::Arc;
    use std::thread;

    pub fn spawn_gpio_threads(cfg: GpioConfig, _control: Arc<ControlState>) -> Vec<thread::JoinHandle<()>> {
        if cfg.button_pin.is_some() || cfg.led_pin.is_some() {
            eprintln!("[gpio] Non-Linux host detected; GPIO pins ignored in local mode");
        }
        Vec::new()
    }
}

pub fn spawn_gpio_threads(cfg: GpioConfig, control: Arc<ControlState>) -> Vec<thread::JoinHandle<()>> {
    #[cfg(target_os = "linux")]
    {
        linux::spawn_gpio_threads(cfg, control)
    }
    #[cfg(not(target_os = "linux"))]
    {
        stub::spawn_gpio_threads(cfg, control)
    }
}
