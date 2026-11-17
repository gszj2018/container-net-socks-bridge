#![cfg(feature = "sink")]

use std::io::{self, Read};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{Errno, FdFlags, fcntl_setfd};
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::Signal;

struct Worker(Child);

impl Worker {
    fn spawn(tun: OwnedFd, scenario: &str) -> Self {
        let parent = rustix::process::getpid();
        let mut command = Command::new(env!("CARGO_BIN_EXE_cnet-sbr"));
        command
            .arg("__worker")
            .env("CNET_SBR_WORKER_TUN_FD", tun.as_raw_fd().to_string())
            .env("CNET_SBR_WORKER_PARENT_PID", parent.as_raw_nonzero().get().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match scenario {
            "missing" => {
                command.env_remove("CNET_SBR_WORKER_PARENT_PID");
            }
            "malformed" => {
                command.env("CNET_SBR_WORKER_PARENT_PID", "not-a-pid");
            }
            "invalid-fd" => {
                command.env("CNET_SBR_WORKER_TUN_FD", i32::MAX.to_string());
            }
            _ => (),
        }
        // SAFETY: only async-signal-safe prctl/getppid/fcntl operations run after fork. The test's
        // descriptor remains owned through spawn; only the child's CLOEXEC flag is cleared.
        unsafe {
            command.pre_exec(move || {
                rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
                if rustix::process::getppid() != Some(parent) {
                    return Err(io::Error::from_raw_os_error(libc::ECHILD));
                }
                fcntl_setfd(&tun, FdFlags::empty())?;
                Ok(())
            });
        }
        Self(command.spawn().unwrap())
    }

    async fn input(&mut self, bytes: &[u8]) {
        let pipe = self.0.stdin.take().unwrap();
        fcntl_setfl(&pipe, fcntl_getfl(&pipe).unwrap() | OFlags::NONBLOCK).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut written = 0;
            while written < bytes.len() {
                match rustix::io::write(&pipe, &bytes[written..]) {
                    Ok(0) => panic!("cannot write test worker stdin"),
                    Ok(count) => written += count,
                    Err(Errno::PIPE) => break,
                    Err(Errno::AGAIN | Errno::INTR) => tokio::time::sleep(Duration::from_millis(1)).await,
                    Err(error) => panic!("cannot write test worker stdin: {error}"),
                }
            }
        })
        .await
        .unwrap();
        drop(pipe);
    }

    async fn finish(&mut self) -> (ExitStatus, String) {
        let status = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = self.0.try_wait().unwrap() {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let mut error = String::new();
        self.0.stderr.take().unwrap().read_to_string(&mut error).unwrap();
        (status, error)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        match self.0.try_wait() {
            Ok(Some(_)) => return,
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => return,
            _ => (),
        }
        let _ = self.0.kill();
        let deadline = Instant::now() + Duration::from_secs(1);
        while Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        eprintln!("test worker {} could not be reaped within cleanup budget", self.0.id());
    }
}

#[tokio::test]
async fn inherited_worker_rejects_bad_metadata_fds_or_stdin_before_entering_engine() {
    tokio::time::timeout(Duration::from_secs(15), async {
        for (scenario, input, expected) in [
            (
                "missing",
                Vec::new(),
                "missing or invalid worker launch environment".to_owned(),
            ),
            (
                "malformed",
                Vec::new(),
                "missing or invalid worker launch environment".to_owned(),
            ),
            (
                "invalid-fd",
                Vec::new(),
                format!("os error {}", Errno::BADF.raw_os_error()),
            ),
            ("empty", Vec::new(), "configuration is empty".to_owned()),
            ("utf8", vec![0xff], "cannot read UTF-8 worker configuration".to_owned()),
            ("large", vec![b'x'; 16 * 1024 + 1], "exceeds its size limit".to_owned()),
        ] {
            // A pipe, never a real TUN. Every case is rejected before the native engine is called.
            let (read, write) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
            let mut worker = Worker::spawn(read, scenario);
            worker.input(&input).await;
            let (status, error) = worker.finish().await;
            assert!(!status.success());
            assert!(error.contains(&expected), "{scenario}: {error}");
            assert_eq!(rustix::io::write(&write, b"released"), Err(Errno::PIPE));
        }
    })
    .await
    .unwrap();
}
