//! Opt-in Source/Sink/worker end-to-end test in two verified network namespaces.

use std::io::ErrorKind;

use support::e2e::E2eFixture;

pub mod support;

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires unshare --net, /dev/net/tun and CAP_NET_ADMIN in verified child netns"]
async fn source_sink_handoff() {
    let mut fixture = E2eFixture::start().await;
    fixture.run_source_case("e2e_source_sink_handoff");
    fixture.stop_sink().await;
    assert_eq!(
        std::fs::symlink_metadata(fixture.control_socket()).unwrap_err().kind(),
        ErrorKind::NotFound
    );
}
