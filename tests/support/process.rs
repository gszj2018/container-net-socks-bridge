use std::time::Duration;

use container_net_socks_bridge::test_kit::support::process::{sync::TestProcess, test_command};

pub fn isolated_exit_test(name: &str) -> tempfile::TempDir {
    let sandbox = tempfile::tempdir().unwrap();
    let mut command = test_command(std::path::Path::new(env!("CARGO_BIN_EXE_cnet-sbr")), name, None);
    command.env("CNET_SBR_TEST_SANDBOX", sandbox.path());
    let mut child = TestProcess::spawn(command).unwrap();
    child.wait_for_exit(1, Duration::from_secs(20));
    sandbox
}
