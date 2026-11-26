use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use container_net_socks_bridge::test_kit::kill_on_parent_death;
use rustix::process::{Pid, Signal, kill_process};

use super::process::{TestProcess, test_command};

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
    sink: TestProcess,
    sandbox: Sandbox,
    deadline: Instant,
}

impl E2eFixture {
    pub fn start() -> Self {
        let deadline = Instant::now() + Duration::from_secs(50);
        let sandbox = Sandbox::new();
        let directory = sandbox.0.path();
        let sink = TestProcess(
            isolated_command("e2e_sink", directory)
                .stdout(Stdio::null())
                .stderr(Stdio::from(File::create_new(directory.join("sink.log")).unwrap()))
                .spawn()
                .expect("cannot start isolated Sink; unshare is required and there is no fallback"),
        );
        Self {
            sink,
            sandbox,
            deadline,
        }
    }

    pub fn run_source_case(&self, case: &str) {
        let mut driver = TestProcess(
            isolated_command(case, self.sandbox.0.path())
                .env("CNET_SBR_TEST_SINK_PID", self.sink.0.id().to_string())
                .spawn()
                .expect("cannot start isolated Source driver; unshare is required and there is no fallback"),
        );
        driver.wait_for_exit(0, Duration::from_secs(40).min(self.remaining()));
    }

    pub fn stop_sink(&mut self) {
        assert!(self.sink.0.try_wait().unwrap().is_none(), "Sink exited before shutdown");
        let pid = Pid::from_raw(self.sink.0.id().try_into().unwrap()).unwrap();
        kill_process(pid, Signal::TERM).unwrap();
        self.sink.wait_for_exit(0, self.remaining());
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
        let path = |name| toml::Value::String(directory.join(name).to_str().expect("invalid sandbox path").into());
        File::create_new(directory.join("map-resolv.conf")).unwrap();
        let mut source: toml::Table = include_str!("../../configs/source.toml").parse().unwrap();
        source["control"]["socket_path"] = path("control.sock");
        source["logging"]["format"] = "json".into();
        write!(File::create_new(directory.join("source.toml")).unwrap(), "{source}").unwrap();

        let mut sink: toml::Table = include_str!("../../configs/sink.toml").parse().unwrap();
        sink["control"]["socket_path"] = path("control.sock");
        sink["instance"]["lock_path"] = path("instance.lock");
        sink["mapdns"]["auto_resolv_conf_path"] = path("map-resolv.conf");
        sink["logging"]["format"] = "json".into();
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
    let metadata = std::fs::metadata("/proc/self/ns/net").unwrap();
    let mut launcher = Command::new("unshare");
    launcher.args(["--net", "--"]);
    let mut command = test_command(case, Some(launcher));
    command
        .env("CNET_SBR_TEST_SANDBOX", directory)
        .env(
            "CNET_SBR_TEST_PARENT_NETNS",
            format!("{}:{}", metadata.dev(), metadata.ino()),
        )
        .env_remove("CNET_SBR_TEST_SINK_PID")
        .stdin(Stdio::null());
    kill_on_parent_death(&mut command);
    command
}
