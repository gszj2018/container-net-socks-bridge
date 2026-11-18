use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::time::Duration;

use container_net_socks_bridge::test_kit::worker_command;

use support::process::TestProcess;

pub mod support;

#[tokio::test]
async fn inherited_worker_is_killed_when_its_creating_thread_exits() {
    let directory = tempfile::tempdir().unwrap();
    let executable = directory.path().join("worker");
    fs::write(&executable, "#!/bin/sh\nkill -STOP $$\nexit 0\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let (tun, _writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let creator = std::thread::spawn(move || {
            let child = TestProcess(worker_command(&executable, tun, "{}\n").unwrap().spawn().unwrap());
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let status = fs::read_to_string(format!("/proc/{}/status", child.0.id())).unwrap();
                if status.lines().any(|line| line.starts_with("State:\tT")) {
                    break;
                }
                assert!(std::time::Instant::now() < deadline, "test child did not stop");
                std::thread::sleep(Duration::from_millis(1));
            }
            child
        });
        while !creator.is_finished() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let mut child = creator.join().unwrap();
        loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                assert_eq!(status.signal(), Some(libc::SIGKILL));
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}
