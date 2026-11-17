//! Opt-in test. All mutations run in an exec-created network namespace, never the test runner's namespace.

use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn namespace() -> String {
    let metadata = std::fs::metadata("/proc/self/ns/net").unwrap();
    format!("{}:{}", metadata.dev(), metadata.ino())
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires unshare --net, /dev/net/tun and CAP_NET_ADMIN; mutates only a verified child netns"]
fn linux_network_in_isolated_namespace() {
    let mut child = ChildGuard(
        Command::new("unshare")
            .args(["--net", "--"])
            .arg(env!("CARGO_BIN_EXE_cnet-sbr"))
            .arg("__test")
            .env("CNET_SBR_TEST_CASE", "linux_network_in_isolated_namespace")
            .env("CNET_SBR_TEST_PARENT_PID", std::process::id().to_string())
            .env("CNET_SBR_TEST_PARENT_NETNS", namespace())
            .env_remove("CNET_SBR_TEST_SANDBOX")
            .spawn()
            .expect("unshare is required; no fallback is allowed"),
    );
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert_eq!(status.code(), Some(0), "isolated Linux test failed: {status}");
            break;
        }
        assert!(Instant::now() < deadline, "isolated Linux test exceeded its deadline");
        std::thread::sleep(Duration::from_millis(20));
    }
}
