use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use container_net_socks_bridge::test_kit::worker_command;
use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};

use support::process::TestProcess;

pub mod support;

#[test]
fn inherited_worker_rejects_bad_metadata_fds_or_stdin_before_entering_engine() {
    let executable = Path::new(env!("CARGO_BIN_EXE_cnet-sbr"));
    let deadline = Instant::now() + Duration::from_secs(15);
    for (scenario, expected) in [
        ("missing", "missing or invalid worker launch environment".to_owned()),
        ("malformed", "missing or invalid worker launch environment".to_owned()),
        ("invalid-fd", format!("os error {}", Errno::BADF.raw_os_error())),
        (
            "no-parent-death-signal",
            "worker requires SIGKILL as its parent-death signal".to_owned(),
        ),
        ("empty", "configuration is empty".to_owned()),
        ("utf8", "cannot read UTF-8 worker configuration".to_owned()),
        ("large", "exceeds its size limit".to_owned()),
    ] {
        assert!(
            Instant::now() < deadline,
            "worker process test timed out before {scenario}"
        );
        // A pipe stands in for the inherited TUN; the test does not configure any network devices.
        let (tun, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        let mut child = {
            let yaml = if scenario == "large" {
                "x".repeat(16 * 1024 + 1)
            } else {
                String::new()
            };
            let mut command = worker_command(executable, tun, &yaml).unwrap();
            command.stderr(Stdio::piped());
            match scenario {
                "missing" => {
                    command.env_remove("CNET_SBR_WORKER_TUN_FD");
                }
                "malformed" => {
                    command.env("CNET_SBR_WORKER_TUN_FD", "not-a-fd");
                }
                "invalid-fd" => {
                    command.env("CNET_SBR_WORKER_TUN_FD", i32::MAX.to_string());
                }
                "no-parent-death-signal" => {
                    // SAFETY: this hook only calls prctl, after the production hook sets the signal.
                    unsafe {
                        command.pre_exec(|| rustix::process::set_parent_process_death_signal(None).map_err(Into::into));
                    }
                }
                "utf8" => {
                    // The production command takes UTF-8; only this case needs a different stdin.
                    let input = {
                        let (input, write) = pipe_with(PipeFlags::CLOEXEC).unwrap();
                        assert_eq!(rustix::io::write(&write, &[0xff]).unwrap(), 1);
                        input
                    };
                    command.stdin(Stdio::from(input));
                }
                _ => (),
            }
            TestProcess(command.spawn().unwrap())
        };
        let limit = Duration::from_secs(5).min(deadline.saturating_duration_since(Instant::now()));
        child.wait_for_exit(1, limit);
        let mut error = String::new();
        child.0.stderr.take().unwrap().read_to_string(&mut error).unwrap();
        assert!(error.contains(&expected), "{scenario}: {error}");
        assert_eq!(rustix::io::write(&writer, b"released"), Err(Errno::PIPE));
    }
}
