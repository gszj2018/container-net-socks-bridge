use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::str::FromStr;

use rustix::io::{FdFlags, fcntl_setfd};
use rustix::process::{Pid, Signal};

pub(crate) mod engine;

#[cfg(test)]
mod tests;

pub(super) const TUN_FD_ENV: &str = "CNET_SBR_WORKER_TUN_FD";
pub(super) const PARENT_PID_ENV: &str = "CNET_SBR_WORKER_PARENT_PID";
pub(super) const MAX_CONFIG_BYTES: usize = 16 * 1024;

/// Run only in the freshly exec'd worker, before starting any threads.
pub(crate) fn run() -> io::Result<()> {
    let tun = launch_value(std::env::var(TUN_FD_ENV))?;
    let parent = launch_value(std::env::var(PARENT_PID_ENV))?;
    let tun = adopt_tun(tun, parent)?;
    let yaml = read_config(io::stdin().lock())?;
    // hev does not close an external TUN FD. Keep its owner alive through all native cleanup paths.
    tun2socks::main_from_str(&yaml, tun.as_raw_fd())
        .map_err(|status| io::Error::other(format!("tunnel engine exited with status {status}")))
}

fn launch_value<T: FromStr>(value: Result<String, std::env::VarError>) -> io::Result<T> {
    value
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| invalid("missing or invalid worker launch environment"))
}

fn adopt_tun(tun_fd: i32, parent_pid: u32) -> io::Result<OwnedFd> {
    if tun_fd < 3 || parent_pid == 0 || parent_pid > i32::MAX as u32 {
        return Err(invalid("invalid worker launch metadata"));
    }
    if rustix::process::getppid() != Pid::from_raw(parent_pid as i32)
        || rustix::process::parent_process_death_signal()? != Some(Signal::KILL)
    {
        return Err(invalid("worker must be launched by its supervisor"));
    }
    let mut flags = check_fd(tun_fd)?;
    // SAFETY: F_GETFD established that this inherited FD is live. The fresh entry has no other
    // threads or handlers that can close it, and ownership is transferred exclusively here.
    let tun = unsafe { OwnedFd::from_raw_fd(tun_fd) };
    flags.insert(FdFlags::CLOEXEC);
    fcntl_setfd(&tun, flags)?;
    Ok(tun)
}

fn check_fd(raw: i32) -> io::Result<FdFlags> {
    loop {
        // SAFETY: F_GETFD accepts any raw integer and reports EBADF for an invalid descriptor.
        // Do not construct BorrowedFd/OwnedFd until this check succeeds.
        let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
        if flags != -1 {
            return Ok(FdFlags::from_bits_retain(flags as u32));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(super) fn validate_config(yaml: &str) -> io::Result<()> {
    if yaml.len() > MAX_CONFIG_BYTES || yaml.trim().is_empty() {
        return Err(invalid("worker configuration is empty or exceeds its size limit"));
    }
    Ok(())
}

fn read_config(reader: impl Read) -> io::Result<String> {
    let mut yaml = String::new();
    reader
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_string(&mut yaml)
        .map_err(|error| io::Error::new(error.kind(), "cannot read UTF-8 worker configuration from stdin"))?;
    validate_config(&yaml)?;
    Ok(yaml)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}
