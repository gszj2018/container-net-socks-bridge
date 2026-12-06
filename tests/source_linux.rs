//! Opt-in test. All mutations run in an exec-created network namespace, never the test runner's namespace.

use std::time::Duration;

use container_net_socks_bridge::test_kit::support::process::isolated_test_command;
use container_net_socks_bridge::test_kit::support::process::sync::TestProcess;

#[test]
#[ignore = "requires unshare --net, /dev/net/tun and CAP_NET_ADMIN; mutates only a verified child netns"]
fn linux_network_in_isolated_namespace() {
    let mut child = TestProcess::spawn(isolated_test_command(
        std::path::Path::new(env!("CARGO_BIN_EXE_cnet-sbr")),
        "linux_network_in_isolated_namespace",
    ))
    .expect("unshare is required; no fallback is allowed");
    child.wait_for_exit(0, Duration::from_secs(40));
}
