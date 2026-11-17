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

pub fn isolated_exit_test(name: &str, exercise: impl std::future::Future<Output = ()>) -> Option<tempfile::TempDir> {
    const CASE: &str = "CNET_SBR_SUPERVISOR_TEST_CASE";
    const PARENT: &str = "CNET_SBR_SUPERVISOR_TEST_PARENT";
    if let Ok(case) = std::env::var(CASE) {
        assert_eq!(case, name);
        assert_eq!(
            std::env::var(PARENT).unwrap(),
            rustix::process::getppid().unwrap().as_raw_nonzero().get().to_string()
        );
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(15), exercise).await.unwrap();
            });
        return None;
    }
    // The exercise, including process exit, is only polled in the exec-created child.
    drop(exercise);
    let sandbox = tempfile::tempdir().unwrap();
    let mut child = TestProcess(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CASE, name)
            .env(PARENT, std::process::id().to_string())
            .env("TMPDIR", sandbox.path())
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert_eq!(status.code(), Some(1), "isolated process test failed: {status}");
            return Some(sandbox);
        }
        assert!(std::time::Instant::now() < deadline, "isolated process test timed out");
        std::thread::sleep(Duration::from_millis(10));
    }
}
