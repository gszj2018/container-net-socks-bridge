//! Process fixtures requiring the sink feature.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::{
    Pid, Signal, getpid, getppid, kill_process, parent_process_death_signal, set_parent_process_death_signal,
};
use tokio::process::Child;
use tokio::time::timeout;

use super::{namespace, parent_pid};
use crate::test_kit::support::{logs::event, time::POLL_INTERVAL};

fn assert_isolated_loopback(pid: u32) {
    assert_eq!(parent_pid(pid), std::process::id(), "expected a direct child");
    assert_ne!(namespace(pid), namespace(std::process::id()), "Sink is not isolated");
    let devices = std::fs::read_to_string(format!("/proc/{pid}/net/dev")).unwrap();
    let interfaces: Vec<_> = devices
        .lines()
        .skip(2)
        .map(|line| line.split_once(':').unwrap().0.trim())
        .collect();
    assert_eq!(interfaces, ["lo"], "Sink namespace must contain only lo");
}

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

pub(in crate::test_kit) fn verify_parent_death_guard() {
    assert_eq!(parent_process_death_signal().unwrap(), Some(Signal::KILL));
}

pub struct Role {
    child: Child,
    log: PathBuf,
}

impl Role {
    pub fn launch(mut command: Command, log: PathBuf) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create_new(&log).unwrap()));
        kill_on_parent_death(&mut command);
        let child = tokio::process::Command::from(command)
            .kill_on_drop(true)
            .spawn()
            .expect("cannot start fixture child");
        Self { child, log }
    }

    pub fn pid(&mut self) -> u32 {
        assert!(
            self.child.try_wait().unwrap().is_none(),
            "child exited unexpectedly: {}",
            self.log.display()
        );
        self.child.id().unwrap()
    }

    pub fn signal(&mut self, signal: Signal) {
        let pid = Pid::from_raw(self.pid().try_into().unwrap()).unwrap();
        // Only signal this unreaped direct child, never a PID obtained from a log or a process group.
        kill_process(pid, signal).unwrap();
    }

    pub(in crate::test_kit) fn log(&self) -> &Path {
        &self.log
    }

    pub(in crate::test_kit) async fn stop(&mut self, signal: Signal) {
        self.signal(signal);
        self.expect_code(0).await;
    }

    pub(in crate::test_kit) async fn kill(&mut self) {
        self.signal(Signal::KILL);
        self.expect_signal(Signal::KILL, Duration::from_secs(8)).await;
    }

    pub(in crate::test_kit) async fn expect_signal(&mut self, signal: Signal, limit: Duration) {
        use std::os::unix::process::ExitStatusExt;

        let status = timeout(limit, self.child.wait()).await.unwrap().unwrap();
        assert_eq!(status.signal(), Some(signal.as_raw()));
    }

    pub(in crate::test_kit) async fn expect_code(&mut self, code: i32) {
        self.expect_code_within(code, Duration::from_secs(8)).await;
    }

    pub async fn expect_code_within(&mut self, code: i32, limit: Duration) {
        let status = timeout(limit, self.child.wait()).await.unwrap().unwrap();
        assert_eq!(
            status.code(),
            Some(code),
            "unexpected child exit: {status}; {}",
            self.log.display()
        );
    }
}

impl Drop for Role {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.start_kill();
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            while matches!(self.child.try_wait(), Ok(None)) && std::time::Instant::now() < deadline {
                std::thread::sleep(POLL_INTERVAL);
            }
            if matches!(self.child.try_wait(), Ok(None)) {
                eprintln!("child was not reaped within the cleanup budget: {}", self.log.display());
            }
        }
    }
}

pub async fn wait_for_sink(sink: &mut Role, limit: Duration) {
    tokio::select! {
        biased;
        status = sink.child.wait() => panic!("Sink exited before listening: {}; {}", status.unwrap(), sink.log.display()),
        result = timeout(limit, event(&sink.log, "Sink listening", |_| true)) => {
            result.expect("Sink did not start listening");
        }
    }
    // The standard Sink and worker do not configure network interfaces in their own namespace.
    assert_isolated_loopback(sink.pid());
}
