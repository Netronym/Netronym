//! The systemd notification protocol (`sd_notify`): `READY=1`, `STOPPING=1`, `RELOADING=1` and
//! the watchdog ping, as datagrams on `$NOTIFY_SOCKET`. Nothing happens when the variable is
//! absent (a container, a terminal).

use std::io;
use std::time::Duration;

/// Sends `state` (`READY=1`, `WATCHDOG=1`, ...) to systemd; whether it was sent.
pub fn notify(state: &str) -> bool {
    notify_at(std::env::var("NOTIFY_SOCKET").ok().as_deref(), state)
}

fn notify_at(socket: Option<&str>, state: &str) -> bool {
    match socket.filter(|p| !p.is_empty()) {
        Some(path) => send_to(path, state).is_ok(),
        None => false,
    }
}

/// What a process says when it stops serving. Leaving for good is `STOPPING=1`. An in-place
/// restart (the same PID re-executed, which systemd cannot tell from a long shutdown) is a
/// reload to the service manager instead: `RELOADING=1` with the `MONOTONIC_USEC=` systemd 253
/// and later require, ended by the new process's `READY=1`. Saying `STOPPING=1` there would have
/// systemd wait for an exit that never comes and SIGKILL the unit after `TimeoutStopSec`.
pub fn shutdown_notice(restarting: bool) -> String {
    if restarting {
        format!("RELOADING=1\nMONOTONIC_USEC={}", monotonic_usec())
    } else {
        "STOPPING=1".to_string()
    }
}

/// `CLOCK_MONOTONIC` in microseconds, the clock systemd compares `MONOTONIC_USEC=` with.
fn monotonic_usec() -> u64 {
    #[cfg(unix)]
    {
        use nix::time::{ClockId, clock_gettime};
        if let Ok(t) = clock_gettime(ClockId::CLOCK_MONOTONIC) {
            return (t.tv_sec().max(0) as u64) * 1_000_000 + (t.tv_nsec().max(0) as u64) / 1_000;
        }
    }
    0
}

/// Sends `state` to the socket at `path` (`@name`: a Linux abstract address).
#[cfg(unix)]
fn send_to(path: &str, state: &str) -> io::Result<()> {
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let socket = UnixDatagram::unbound()?;
    let addr = match path.strip_prefix('@') {
        #[cfg(target_os = "linux")]
        Some(name) => {
            use std::os::linux::net::SocketAddrExt;
            SocketAddr::from_abstract_name(name.as_bytes())?
        }
        #[cfg(not(target_os = "linux"))]
        Some(_) => return Err(io::Error::other("abstract sockets need Linux")),
        None => SocketAddr::from_pathname(path)?,
    };
    socket.send_to_addr(state.as_bytes(), &addr)?;
    Ok(())
}

#[cfg(not(unix))]
fn send_to(_path: &str, _state: &str) -> io::Result<()> {
    Err(io::Error::other("no Unix sockets here"))
}

/// How often systemd wants a ping: `WATCHDOG_USEC`, when it is meant for process `me`
/// (`WATCHDOG_PID` absent or equal).
pub fn watchdog_interval_from(usec: Option<&str>, pid: Option<&str>, me: u32) -> Option<Duration> {
    let usec: u64 = usec?.trim().parse().ok().filter(|u| *u > 0)?;
    if let Some(p) = pid
        && p.trim().parse::<u32>().ok() != Some(me)
    {
        return None;
    }
    Some(Duration::from_micros(usec))
}

/// [`watchdog_interval_from`] on this process's environment.
pub fn watchdog_interval() -> Option<Duration> {
    watchdog_interval_from(
        std::env::var("WATCHDOG_USEC").ok().as_deref(),
        std::env::var("WATCHDOG_PID").ok().as_deref(),
        std::process::id(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interval_follows_the_environment_systemd_sets() {
        let me = 42;
        assert_eq!(
            watchdog_interval_from(Some("120000000"), None, me),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            watchdog_interval_from(Some("5000000"), Some("42"), me),
            Some(Duration::from_secs(5))
        );
        assert_eq!(watchdog_interval_from(Some("5000000"), Some("7"), me), None);
        assert_eq!(watchdog_interval_from(None, None, me), None);
        assert_eq!(watchdog_interval_from(Some("0"), None, me), None);
        assert_eq!(watchdog_interval_from(Some("soon"), None, me), None);
    }

    #[cfg(unix)]
    #[test]
    fn a_datagram_reaches_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let server = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        send_to(path.to_str().unwrap(), "READY=1").unwrap();
        let mut buf = [0u8; 64];
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"READY=1");
        assert!(send_to(dir.path().join("missing").to_str().unwrap(), "READY=1").is_err());
    }

    /// The datagrams `notify_at` delivers for `notices`, in order.
    #[cfg(unix)]
    fn deliver(notices: &[String]) -> Vec<String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let server = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for n in notices {
            assert!(notify_at(path.to_str(), n));
        }
        let mut seen = Vec::new();
        for _ in notices {
            let mut buf = [0u8; 128];
            let n = server.recv(&mut buf).unwrap();
            seen.push(String::from_utf8(buf[..n].to_vec()).unwrap());
        }
        seen
    }

    #[cfg(unix)]
    #[test]
    fn an_exit_says_stopping_and_an_in_place_restart_says_reloading() {
        assert_eq!(
            deliver(&["READY=1".into(), shutdown_notice(false)]),
            ["READY=1", "STOPPING=1"]
        );
        let before = monotonic_usec();
        let seen = deliver(&["READY=1".into(), shutdown_notice(true), "READY=1".into()]);
        let after = monotonic_usec();
        assert!(!seen.iter().any(|m| m.contains("STOPPING")));
        assert_eq!(seen[0], "READY=1");
        assert_eq!(seen[2], "READY=1");
        let usec: u64 = seen[1]
            .strip_prefix("RELOADING=1\nMONOTONIC_USEC=")
            .expect("RELOADING=1 then MONOTONIC_USEC")
            .parse()
            .unwrap();
        assert!(before > 0 && (before..=after).contains(&usec));
    }

    #[test]
    fn nothing_is_sent_without_a_socket() {
        assert!(!notify_at(None, "READY=1"));
        assert!(!notify_at(Some(""), "READY=1"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_abstract_address_works() {
        use std::os::linux::net::SocketAddrExt;
        let name = format!("netronym-test-{}", std::process::id());
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
        let server = std::os::unix::net::UnixDatagram::bind_addr(&addr).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        send_to(&format!("@{name}"), "WATCHDOG=1").unwrap();
        let mut buf = [0u8; 64];
        let n = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"WATCHDOG=1");
    }
}
