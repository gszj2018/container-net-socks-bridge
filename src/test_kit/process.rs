//! Subprocess lifetime helpers for test fixtures.

use std::os::unix::process::CommandExt;
use std::process::Command;

use rustix::io::Errno;
use rustix::process::{Signal, getpid, getppid, parent_process_death_signal, set_parent_process_death_signal};

/// Register `SIGKILL` for the fixture child when the thread that spawned it exits.
///
/// The thread responsible for the child's lifetime must call `spawn()` directly and synchronously; do not delegate
/// spawning to a thread that can exit independently. Linux binds `PDEATHSIG` to the spawning thread. If that thread
/// exits before registration while the parent process remains alive, `getppid()` can still report the original PID.
/// Keep the parent's timeout and kill/wait cleanup.
pub fn kill_on_parent_death(command: &mut Command) {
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

pub(super) fn verify_parent_death_guard() {
    assert_eq!(parent_process_death_signal().unwrap(), Some(Signal::KILL));
}
