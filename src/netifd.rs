use std::sync::atomic::{AtomicI32, Ordering};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use parking_lot::Mutex;

#[cfg(target_os = "linux")]
const NETIFD_UP_HELPER: &str = "/lib/netifd/tlsvpn-rs-up";
#[cfg(target_os = "linux")]
const NETIFD_DOWN_HELPER: &str = "/lib/netifd/tlsvpn-rs-down";
#[cfg(target_os = "linux")]
const NETIFD_HELPER_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetifdLinkState {
    pub up: bool,
    pub v4: String,
    pub v6: String,
    pub gw4: String,
    pub gw6: String,
}

impl NetifdLinkState {
    pub fn matches(&self, v4: &str, v6: &str, gw4: &str, gw6: &str) -> bool {
        self.up && self.v4 == v4 && self.v6 == v6 && self.gw4 == gw4 && self.gw6 == gw6
    }
}

pub type NetifdUpFn = Box<dyn Fn(&str, &str, &str, &str, &str, &str) -> Result<(), String> + Send + Sync>;
pub type NetifdDownFn = Box<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;

/// Serializes netifd helper invocations across multipath handshakes and prevents
/// stale DOWN notifications after a fast reconnect has already bumped live_conns.
/// Parity port of Go `netifd.go` / `netifd_linux.go` with RS-isolated helper paths.
pub struct NetifdManager {
    enabled: bool,
    interface: String,
    device: String,
    state: Mutex<NetifdLinkState>,
    up_fn: NetifdUpFn,
    down_fn: NetifdDownFn,
}

impl NetifdManager {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            interface: String::new(),
            device: String::new(),
            state: Mutex::new(NetifdLinkState::default()),
            up_fn: Box::new(|_, _, _, _, _, _| Ok(())),
            down_fn: Box::new(|_, _| Ok(())),
        }
    }

    pub fn new(interface: String, device: String) -> Self {
        Self {
            enabled: true,
            interface,
            device,
            state: Mutex::new(NetifdLinkState::default()),
            up_fn: Box::new(netifd_link_up),
            down_fn: Box::new(netifd_link_down),
        }
    }

    #[cfg(test)]
    pub fn with_fns(interface: String, device: String, up_fn: NetifdUpFn, down_fn: NetifdDownFn) -> Self {
        Self {
            enabled: true,
            interface,
            device,
            state: Mutex::new(NetifdLinkState::default()),
            up_fn,
            down_fn,
        }
    }

    #[inline]
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn notify_up(&self, v4: &str, v6: &str, gw4: &str, gw6: &str) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        if self.interface.trim().is_empty() {
            return Err("client.interface_manager=netifd requires TLSVPN_NETIFD_INTERFACE".into());
        }
        let mut st = self.state.lock();
        if st.matches(v4, v6, gw4, gw6) {
            return Ok(());
        }
        (self.up_fn)(&self.interface, &self.device, v4, v6, gw4, gw6)?;
        *st = NetifdLinkState {
            up: true,
            v4: v4.to_string(),
            v6: v6.to_string(),
            gw4: gw4.to_string(),
            gw6: gw6.to_string(),
        };
        Ok(())
    }

    pub fn notify_down(&self, live_conns: &AtomicI32) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let mut st = self.state.lock();
        if !st.up {
            return Ok(());
        }
        if live_conns.load(Ordering::Relaxed) != 0 {
            return Ok(());
        }
        (self.down_fn)(&self.interface, &self.device)?;
        *st = NetifdLinkState::default();
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn run_netifd_helper(path: &str, envs: &[(&str, &str)]) -> Result<(), String> {
    use std::process::{Command, Stdio};

    let mut cmd = Command::new(path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{path} failed to spawn: {e}"))?;
    let deadline = Instant::now() + NETIFD_HELPER_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                let mut err_text = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    use std::io::Read;
                    let _ = stderr.read_to_string(&mut err_text);
                }
                return Err(format!("{path} failed ({status}): {}", err_text.trim()));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{path} timed out"));
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(format!("{path} wait failed: {e}")),
        }
    }
}

#[cfg(target_os = "linux")]
fn netifd_link_up(
    iface: &str,
    device: &str,
    v4: &str,
    v6: &str,
    gw4: &str,
    gw6: &str,
) -> Result<(), String> {
    run_netifd_helper(
        NETIFD_UP_HELPER,
        &[
            ("TLSVPN_NETIFD_INTERFACE", iface),
            ("TLSVPN_DEVICE", device),
            ("TLSVPN_IPV4", v4),
            ("TLSVPN_IPV6", v6),
            ("TLSVPN_GW4", gw4),
            ("TLSVPN_GW6", gw6),
        ],
    )
}

#[cfg(target_os = "linux")]
fn netifd_link_down(iface: &str, device: &str) -> Result<(), String> {
    run_netifd_helper(
        NETIFD_DOWN_HELPER,
        &[
            ("TLSVPN_NETIFD_INTERFACE", iface),
            ("TLSVPN_DEVICE", device),
        ],
    )
}

#[cfg(not(target_os = "linux"))]
fn netifd_link_up(
    _iface: &str,
    _device: &str,
    _v4: &str,
    _v6: &str,
    _gw4: &str,
    _gw6: &str,
) -> Result<(), String> {
    Err("client.interface_manager=netifd is only supported on Linux/OpenWrt".into())
}

#[cfg(not(target_os = "linux"))]
fn netifd_link_down(_iface: &str, _device: &str) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    #[test]
    fn netifd_deduplicates_up_and_guards_stale_down() {
        let ups = Arc::new(AtomicUsize::new(0));
        let downs = Arc::new(AtomicUsize::new(0));
        let u2 = ups.clone();
        let d2 = downs.clone();
        let mgr = NetifdManager::with_fns(
            "vpn0".into(),
            "tvpnr-vpn0".into(),
            Box::new(move |iface, dev, v4, _v6, _gw4, _gw6| {
                assert_eq!(iface, "vpn0");
                assert_eq!(dev, "tvpnr-vpn0");
                assert_eq!(v4, "10.0.0.2/24");
                u2.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }),
            Box::new(move |iface, dev| {
                assert_eq!(iface, "vpn0");
                assert_eq!(dev, "tvpnr-vpn0");
                d2.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }),
        );

        let live = AtomicI32::new(1);
        mgr.notify_up("10.0.0.2/24", "", "10.0.0.1", "").unwrap();
        mgr.notify_up("10.0.0.2/24", "", "10.0.0.1", "").unwrap();
        assert_eq!(ups.load(Ordering::Relaxed), 1, "identical up must be deduplicated");

        // Stale DOWN while live_conns != 0 must be ignored.
        mgr.notify_down(&live).unwrap();
        assert_eq!(downs.load(Ordering::Relaxed), 0);

        live.store(0, Ordering::Relaxed);
        mgr.notify_down(&live).unwrap();
        assert_eq!(downs.load(Ordering::Relaxed), 1);

        // Duplicate DOWN is a no-op.
        mgr.notify_down(&live).unwrap();
        assert_eq!(downs.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn netifd_requires_interface_name() {
        let mgr = NetifdManager::new("   ".into(), "tvpnr-x".into());
        assert!(mgr.notify_up("10.0.0.2/24", "", "10.0.0.1", "").is_err());
    }
}
