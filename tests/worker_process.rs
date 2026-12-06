use std::io::{Read, Seek, Write};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use container_net_socks_bridge::sink::worker::launch;
use container_net_socks_bridge::test_kit::support::process::sync::TestProcess;
use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};

#[test]
fn inherited_worker_rejects_bad_metadata_fds_or_stdin_before_entering_engine() {
    let executable = Path::new(env!("CARGO_BIN_EXE_cnet-sbr"));
    let deadline = Instant::now() + Duration::from_secs(15);
    let bad_fd = format!("os error {}", Errno::BADF.raw_os_error());
    for (scenario, expected) in [
        ("missing", "missing or invalid worker launch environment"),
        ("malformed", "missing or invalid worker launch environment"),
        ("invalid-fd", &bad_fd),
        ("empty", "configuration is empty"),
        ("utf8", "cannot read UTF-8 worker configuration"),
        ("large", "exceeds its size limit"),
    ] {
        assert!(
            Instant::now() < deadline,
            "worker process test timed out before {scenario}"
        );
        // A pipe stands in for the inherited TUN; the test does not configure any network devices.
        let (tun, writer) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).unwrap();
        let (mut child, _lifeline) = {
            let (mut command, lifeline) = launch::command(executable, tun, "{}\n").unwrap();
            command.stderr(Stdio::piped());
            match scenario {
                "missing" => {
                    command.env_remove("CNET_SBR_WORKER_LIFELINE_FD");
                }
                "malformed" => {
                    command.env("CNET_SBR_WORKER_TUN_FD", "not-a-fd");
                }
                "invalid-fd" => {
                    command.env("CNET_SBR_WORKER_LIFELINE_FD", i32::MAX.to_string());
                }
                _ => {
                    let bytes = match scenario {
                        "empty" => Vec::new(),
                        "utf8" => vec![0xff],
                        "large" => vec![b'x'; 16 * 1024 + 1],
                        _ => unreachable!(),
                    };
                    let mut input = tempfile::tempfile().unwrap();
                    input.write_all(&bytes).unwrap();
                    input.rewind().unwrap();
                    command.stdin(Stdio::from(input));
                }
            }
            (TestProcess::spawn(command).unwrap(), lifeline)
        };
        let limit = Duration::from_secs(5).min(deadline.saturating_duration_since(Instant::now()));
        child.wait_for_exit(1, limit);
        let mut error = String::new();
        child.take_stderr().read_to_string(&mut error).unwrap();
        assert!(error.contains(expected), "{scenario}: {error}");
        assert_eq!(rustix::io::write(&writer, b"released"), Err(Errno::PIPE));
    }
}
