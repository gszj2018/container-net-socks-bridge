use std::time::Duration;

pub struct TestProcess(pub std::process::Child);

impl Drop for TestProcess {
    fn drop(&mut self) {
        match self.0.try_wait() {
            Ok(Some(_)) => return,
            Err(error) if error.raw_os_error() == Some(libc::ECHILD) => return,
            _ => (),
        }
        let _ = self.0.kill();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while std::time::Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        eprintln!("test child {} was not reaped within cleanup budget", self.0.id());
    }
}

impl TestProcess {
    pub fn wait_for_exit(&mut self, expected_code: i32, limit: Duration) {
        let deadline = std::time::Instant::now() + limit;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert_eq!(
                    status.code(),
                    Some(expected_code),
                    "isolated process test failed: {status}"
                );
                return;
            }
            assert!(std::time::Instant::now() < deadline, "isolated process test timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

pub fn test_command(name: &str) -> std::process::Command {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_cnet-sbr"));
    command
        .arg("__test")
        .env("CNET_SBR_TEST_CASE", name)
        .env("CNET_SBR_TEST_PARENT_PID", std::process::id().to_string())
        .env_remove("CNET_SBR_TEST_SANDBOX")
        .env_remove("CNET_SBR_TEST_PARENT_NETNS");
    command
}

pub fn isolated_exit_test(name: &str) -> tempfile::TempDir {
    let sandbox = tempfile::tempdir().unwrap();
    let mut child = TestProcess(
        test_command(name)
            .env("CNET_SBR_TEST_SANDBOX", sandbox.path())
            .spawn()
            .unwrap(),
    );
    child.wait_for_exit(1, Duration::from_secs(20));
    sandbox
}
