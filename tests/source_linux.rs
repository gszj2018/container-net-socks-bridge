//! Opt-in test. All mutations run in an exec-created network namespace, never the test runner's namespace.

use std::process::Child;
use std::time::Duration;

use container_net_socks_bridge::test_kit::support::process::isolated_test_command;

use support::process::wait_for_exit;

pub mod support;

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
        isolated_test_command(
            std::path::Path::new(env!("CARGO_BIN_EXE_cnet-sbr")),
            "linux_network_in_isolated_namespace",
        )
        .spawn()
        .expect("unshare is required; no fallback is allowed"),
    );
    wait_for_exit(&mut child.0, 0, Duration::from_secs(40));
}
