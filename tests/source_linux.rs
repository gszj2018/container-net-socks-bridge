//! Opt-in test. All mutations run in an exec-created network namespace, never the test runner's namespace.

use std::os::unix::fs::MetadataExt;
use std::process::{Child, Command};
use std::time::Duration;

use support::process::{test_command, wait_for_exit};

pub mod support;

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
    let mut launcher = Command::new("unshare");
    launcher.args(["--net", "--"]);
    let mut child = ChildGuard(
        test_command("linux_network_in_isolated_namespace", Some(launcher))
            .env("CNET_SBR_TEST_PARENT_NETNS", namespace())
            .spawn()
            .expect("unshare is required; no fallback is allowed"),
    );
    wait_for_exit(&mut child.0, 0, Duration::from_secs(40));
}
