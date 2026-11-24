use rtnetlink::LinkUnspec;
use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage};

use super::contains_token;

fn link(index: u32, name: &str, token: Option<&str>, up: bool) -> LinkMessage {
    let mut builder = LinkUnspec::new_with_index(index).name(name);
    if let Some(token) = token {
        builder = builder.alias(token);
    }
    if up {
        builder.up().build()
    } else {
        builder.down().build()
    }
}

#[test]
fn token_lookup_scans_all_interfaces_including_a_renamed_down_link() {
    let token = "current-session";
    let mut links = vec![
        link(1, "lo", None, true),
        link(12, "tun0", Some("other-session"), true),
        link(99, "renamed0", Some(token), false),
    ];
    assert!(contains_token(&links, token));
    links[2]
        .attributes
        .retain(|attribute| !matches!(attribute, LinkAttribute::IfAlias(_)));
    assert!(!contains_token(&links, token));
    // Any interface bearing the token counts, even if it is not named like the created TUN.
    links[0].attributes.push(LinkAttribute::IfAlias(token.into()));
    assert!(contains_token(&links, token));
}

#[test]
fn token_lookup_requires_an_exact_current_session_match_without_a_prior_observation() {
    let token = "current-session";
    let links = [
        link(12, "tun0", Some("old-session"), true),
        link(13, "other0", Some(&format!("{token}-suffix")), true),
    ];
    assert!(!contains_token(&links, token));
    assert!(!contains_token(&[], token));
    assert!(contains_token(&[link(100, "new0", Some(token), true)], token));
}
