use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use container_net_socks_bridge::test_kit::support::config::role_configs;
use container_net_socks_bridge::test_kit::support::process::sink::{Role, kill_on_parent_death, wait_for_sink};
use container_net_socks_bridge::test_kit::support::process::{isolated_launcher, isolated_test_command, role_command};
use rustix::process::Signal;

use super::process::TestProcess;

pub fn run_isolated_case(case: &str) {
    let limit = if case == "e2e_recovery" {
        Duration::from_secs(260)
    } else {
        Duration::from_secs(100)
    };
    let sandbox = Sandbox(tempfile::Builder::new().prefix("csbr-").tempdir().unwrap());
    let mut driver = TestProcess(
        isolated_command(case, sandbox.0.path())
            .spawn()
            .expect("cannot start isolated Source driver; unshare is required and there is no fallback"),
    );
    driver.wait_for_exit(0, limit);
}

pub struct E2eFixture {
    sink: Role,
    sandbox: Sandbox,
    deadline: Instant,
}

impl E2eFixture {
    pub async fn start() -> Self {
        let deadline = Instant::now() + Duration::from_secs(50);
        let sandbox = Sandbox::new();
        let directory = sandbox.0.path();
        let command = role_command(
            Path::new(env!("CARGO_BIN_EXE_cnet-sbr")),
            "sink",
            directory,
            Some(isolated_launcher()),
        );
        let mut sink = Role::launch(command, directory.join("sink.log"));
        wait_for_sink(
            &mut sink,
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(10)),
        )
        .await;
        Self {
            sink,
            sandbox,
            deadline,
        }
    }

    pub fn run_source_case(&mut self, case: &str) {
        let mut driver = TestProcess(
            isolated_command(case, self.sandbox.0.path())
                .env("CNET_SBR_TEST_SINK_PID", self.sink.pid().to_string())
                .spawn()
                .expect("cannot start isolated Source driver; unshare is required and there is no fallback"),
        );
        driver.wait_for_exit(0, Duration::from_secs(40).min(self.remaining()));
    }

    pub async fn stop_sink(&mut self) {
        self.sink.signal(Signal::TERM);
        self.sink.expect_code_within(0, self.remaining()).await;
    }

    pub fn control_socket(&self) -> PathBuf {
        self.sandbox.0.path().join("control.sock")
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

struct Sandbox(tempfile::TempDir);

impl Sandbox {
    fn new() -> Self {
        let temp = tempfile::Builder::new().prefix("csbr-").tempdir().unwrap();
        let directory = temp.path();
        let resolver = directory.join("map-resolv.conf");
        File::create_new(&resolver).unwrap();
        let (source, sink) = role_configs(directory, &directory.join("control.sock"), &resolver);
        write!(File::create_new(directory.join("source.toml")).unwrap(), "{source}").unwrap();
        write!(File::create_new(directory.join("sink.toml")).unwrap(), "{sink}").unwrap();
        Self(temp)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if std::thread::panicking() {
            print_logs(self.0.path());
            if let Ok(entries) = std::fs::read_dir(self.0.path()) {
                for entry in entries
                    .flatten()
                    .filter(|entry| entry.file_type().is_ok_and(|ty| ty.is_dir()))
                {
                    print_logs(&entry.path());
                }
            }
        }
    }
}

fn print_logs(directory: &Path) {
    if let Ok(entries) = std::fs::read_dir(directory) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|extension| extension == "log")
                && entry.file_type().is_ok_and(|ty| ty.is_file())
                && let Ok(log) = std::fs::read(&path)
            {
                eprintln!("--- {} ---\n{}", path.display(), String::from_utf8_lossy(&log));
            }
        }
    }
}

fn isolated_command(case: &str, directory: &Path) -> Command {
    let mut command = isolated_test_command(Path::new(env!("CARGO_BIN_EXE_cnet-sbr")), case);
    command.env("CNET_SBR_TEST_SANDBOX", directory).stdin(Stdio::null());
    kill_on_parent_death(&mut command);
    command
}
