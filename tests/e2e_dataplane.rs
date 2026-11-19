pub mod support;

#[test]
#[ignore = "requires unshare --net, /dev/net/tun and CAP_NET_ADMIN in verified child netns"]
fn dataplane() {
    support::e2e::run_isolated_case("e2e_dataplane");
}
