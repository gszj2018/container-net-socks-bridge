use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};
use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_getfd, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use tokio::process::Child;

use super::{LIFELINE_FD_ENV, TUN_FD_ENV, validate_config};
use crate::common::error::Result;

#[cfg(test)]
#[path = "../../unit_tests/sink/worker/launch_tests.rs"]
mod tests;

fn config_stdin(yaml: &str) -> io::Result<File> {
    let fd = memfd_create("cnet-sbr-config", MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING)?;
    let mut file = File::from(fd);
    file.write_all(yaml.as_bytes())?;
    file.rewind()?;
    fcntl_add_seals(
        &file,
        SealFlags::WRITE | SealFlags::SHRINK | SealFlags::GROW | SealFlags::SEAL,
    )?;
    Ok(file)
}

fn above_stdio(fd: OwnedFd) -> io::Result<OwnedFd> {
    if fd.as_raw_fd() < 3 {
        fcntl_dupfd_cloexec(&fd, 3).map_err(Into::into)
    } else {
        Ok(fd)
    }
}

fn clear_cloexec(fd: &OwnedFd) -> io::Result<()> {
    let mut flags = fcntl_getfd(fd)?;
    flags.remove(FdFlags::CLOEXEC);
    fcntl_setfd(fd, flags).map_err(Into::into)
}

pub(crate) fn command(executable: &Path, tun: OwnedFd, yaml: &str) -> Result<(Command, OwnedFd)> {
    validate_config(yaml)?;
    let tun = above_stdio(tun)?;
    let (read, write) = pipe_with(PipeFlags::CLOEXEC)?;
    let read = above_stdio(read)?;
    let write = above_stdio(write)?;
    let mut command = Command::new(executable);
    command
        .arg("__worker")
        .env(TUN_FD_ENV, tun.as_raw_fd().to_string())
        .env(LIFELINE_FD_ENV, read.as_raw_fd().to_string())
        .stdin(Stdio::from(config_stdin(yaml)?))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // SAFETY: Only async-signal-safe fcntl and raw OS-error construction run after fork.
    // The command owns both inherited FDs; only the child's flags are changed.
    unsafe {
        command.pre_exec(move || {
            clear_cloexec(&tun)?;
            clear_cloexec(&read)
        });
    }
    Ok((command, write))
}

pub(crate) fn spawn(executable: &Path, tun: OwnedFd, yaml: &str) -> Result<(OwnedFd, Child)> {
    let (command, writer) = command(executable, tun, yaml)?;
    // The temporary command drops all parent-side inheritance FDs before we return.
    let child = tokio::process::Command::from(command).spawn()?;
    Ok((writer, child))
}
