//! Shared command construction and process inspection for isolated tests.

use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use rustix::io::Errno;
use rustix::process::{Signal, getpid, getppid, parent_process_death_signal, set_parent_process_death_signal};

#[cfg(feature = "sink")]
pub mod sink;
pub mod sync;

/// Register `SIGKILL` for the fixture child when the thread that spawned it exits.
///
/// The thread responsible for the child's lifetime must call `spawn()` directly and synchronously; do not delegate
/// spawning to a thread that can exit independently. Linux binds `PDEATHSIG` to the spawning thread. If that thread
/// exits before registration while the parent process remains alive, `getppid()` can still report the original PID.
/// Keep the parent's timeout and kill/wait cleanup.
fn kill_on_parent_death(command: &mut Command) {
    let parent = getpid();
    // SAFETY: only async-signal-safe prctl/getppid and raw OS-error construction run after fork.
    unsafe {
        command.pre_exec(move || {
            set_parent_process_death_signal(Some(Signal::KILL))?;
            if getppid() != Some(parent) {
                return Err(Errno::CANCELED.into());
            }
            Ok(())
        });
    }
}

pub(in crate::test_kit) fn verify_parent_death_guard() {
    assert_eq!(parent_process_death_signal().unwrap(), Some(Signal::KILL));
}

fn production_command(executable: &Path, launcher: Option<Command>) -> Command {
    match launcher {
        Some(mut launcher) => {
            launcher.arg(executable);
            launcher
        }
        None => Command::new(executable),
    }
}

pub fn isolated_launcher() -> Command {
    let mut command = Command::new("unshare");
    command.args(["--net", "--"]);
    command
}

pub fn role_command(executable: &Path, role: &str, directory: &Path, launcher: Option<Command>) -> Command {
    let mut command = production_command(executable, launcher);
    command
        .arg(role)
        .arg("--config")
        .arg(directory.join(format!("{role}.toml")))
        .env_remove("CNET_SBR_SESSION_NAME");
    command
}

pub fn test_command(executable: &Path, name: &str, launcher: Option<Command>) -> Command {
    let mut command = production_command(executable, launcher);
    command
        .arg("__test")
        .env("CNET_SBR_TEST_CASE", name)
        .env("CNET_SBR_TEST_PARENT_PID", std::process::id().to_string())
        .env_remove("CNET_SBR_TEST_SANDBOX")
        .env_remove("CNET_SBR_TEST_PARENT_NETNS")
        .env_remove("CNET_SBR_TEST_SINK_PID");
    command
}

pub fn isolated_test_command(executable: &Path, name: &str) -> Command {
    let mut command = test_command(executable, name, Some(isolated_launcher()));
    command.env("CNET_SBR_TEST_PARENT_NETNS", namespace(std::process::id()));
    command
}

pub(in crate::test_kit) fn namespace(pid: u32) -> String {
    let metadata = std::fs::metadata(format!("/proc/{pid}/ns/net")).expect("cannot inspect network namespace");
    format!("{}:{}", metadata.dev(), metadata.ino())
}

pub(in crate::test_kit) fn parent_pid(pid: u32) -> u32 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("cannot read process stat");
    stat.rsplit_once(')')
        .expect("invalid process stat")
        .1
        .split_whitespace()
        .nth(1)
        .expect("missing parent PID in process stat")
        .parse()
        .expect("invalid parent PID in process stat")
}
