use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::str::FromStr;

use rustix::fs::{FileType, OFlags, fcntl_getfl, fstat};
use rustix::io::{FdFlags, fcntl_setfd};

pub(crate) mod engine;
pub(crate) mod launch;

#[cfg(test)]
#[path = "../../unit_tests/sink/worker/mod_tests.rs"]
mod tests;

const TUN_FD_ENV: &str = "CNET_SBR_WORKER_TUN_FD";
const LIFELINE_FD_ENV: &str = "CNET_SBR_WORKER_LIFELINE_FD";
const MAX_CONFIG_BYTES: usize = 16 * 1024;

/// Adopt the inherited FDs in the fresh worker before starting any threads.
pub(crate) fn run() -> io::Result<()> {
    let tun = launch_value(std::env::var(TUN_FD_ENV))?;
    let lifeline = launch_value(std::env::var(LIFELINE_FD_ENV))?;
    let (tun, lifeline) = adopt_descriptors(tun, lifeline)?;
    std::thread::Builder::new()
        .name("worker-lifeline".into())
        .spawn(move || monitor_lifeline(File::from(lifeline)))?;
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

fn adopt_descriptors(tun: i32, lifeline: i32) -> io::Result<(OwnedFd, OwnedFd)> {
    if tun < 3 || lifeline < 3 || tun == lifeline {
        return Err(invalid("invalid or duplicate worker descriptors"));
    }
    let tun_flags = check_fd(tun)?;
    let lifeline_flags = check_fd(lifeline)?;
    // SAFETY: Both inherited FDs are live and distinct. The fresh entry is single-threaded and
    // owns the two descriptors exclusively.
    let (tun, lifeline) = unsafe { (OwnedFd::from_raw_fd(tun), OwnedFd::from_raw_fd(lifeline)) };
    fcntl_setfd(&tun, tun_flags | FdFlags::CLOEXEC)?;
    fcntl_setfd(&lifeline, lifeline_flags | FdFlags::CLOEXEC)?;
    let flags = fcntl_getfl(&lifeline)?;
    if FileType::from_raw_mode(fstat(&lifeline)?.st_mode) != FileType::Fifo
        || flags.intersects(OFlags::ACCMODE | OFlags::NONBLOCK | OFlags::PATH)
    {
        return Err(invalid("worker lifeline must be a blocking pipe read end"));
    }
    Ok((tun, lifeline))
}

fn monitor_lifeline(mut pipe: File) -> ! {
    let mut byte = [0_u8; 1];
    loop {
        match pipe.read(&mut byte) {
            Ok(0) => std::process::exit(0),
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => std::process::exit(1),
        }
    }
}

fn check_fd(raw: i32) -> io::Result<FdFlags> {
    // SAFETY: F_GETFD accepts any raw integer and reports EBADF for an invalid descriptor.
    // Do not construct BorrowedFd/OwnedFd until this check succeeds.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(FdFlags::from_bits_retain(flags as u32))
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
