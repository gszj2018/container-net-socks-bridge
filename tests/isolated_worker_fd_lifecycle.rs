use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use container_net_socks_bridge::common::error::ErrorKind;
use container_net_socks_bridge::test_kit::{spawn_worker, worker_command};
use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};

use support::process::TestProcess;

pub mod support;

fn blocked_worker() -> (TestProcess, std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    let executable = Path::new(env!("CARGO_BIN_EXE_cnet-sbr"));
    let (tun, _tun_writer) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (input, input_writer) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let (mut command, lifeline) = worker_command(executable, tun, "{}\n").unwrap();
    // Keep the worker's main thread in its stdin read; only the lifeline can stop it normally.
    command.stdin(Stdio::from(input));
    (TestProcess(command.spawn().unwrap()), lifeline, input_writer)
}

#[tokio::test]
async fn worker_lifelines_are_independent_and_failed_spawn_releases_the_tun() {
    let (mut first, first_lifeline, _first_input) = blocked_worker();
    let (mut second, second_lifeline, _second_input) = blocked_worker();
    drop(first_lifeline);
    first.wait_for_exit(0, Duration::from_secs(5));
    assert!(second.0.try_wait().unwrap().is_none());
    drop(second_lifeline);
    second.wait_for_exit(0, Duration::from_secs(5));

    let directory = tempfile::tempdir().unwrap();
    let (tun, writer) = pipe_with(PipeFlags::CLOEXEC).unwrap();
    let error = spawn_worker(&directory.path().join("missing-worker"), tun, "{}\n").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceNotFound);
    assert_eq!(rustix::io::write(&writer, b"released"), Err(Errno::PIPE));
}
