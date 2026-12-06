//! Synchronous child process management for test fixtures.

use std::io;
use std::process::{Child, ChildStderr, Command};
use std::time::{Duration, Instant};

use rustix::io::Errno;

use super::kill_on_parent_death;

pub struct TestProcess(Child);

impl TestProcess {
    /// Spawn on the thread responsible for the child's lifetime, with parent-death protection.
    pub fn spawn(mut command: Command) -> io::Result<Self> {
        kill_on_parent_death(&mut command);
        command.spawn().map(Self)
    }

    pub fn assert_running(&mut self) {
        assert!(self.0.try_wait().unwrap().is_none(), "child exited unexpectedly");
    }

    pub fn take_stderr(&mut self) -> ChildStderr {
        self.0.stderr.take().expect("child stderr is not piped")
    }

    pub fn wait_for_exit(&mut self, expected_code: i32, limit: Duration) {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert_eq!(
                    status.code(),
                    Some(expected_code),
                    "isolated process test failed: {status}"
                );
                return;
            }
            assert!(Instant::now() < deadline, "isolated process test timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for TestProcess {
    fn drop(&mut self) {
        match self.0.try_wait() {
            Ok(Some(_)) => return,
            Err(error) if error.raw_os_error() == Some(Errno::CHILD.raw_os_error()) => return,
            _ => (),
        }
        let _ = self.0.kill();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        eprintln!("test child {} was not reaped within cleanup budget", self.0.id());
    }
}
