//! Read interface attributes directly from rtnetlink messages without a separate interface model.

use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage};

#[cfg(test)]
#[path = "../../unit_tests/source/network/links_tests.rs"]
mod tests;

pub(super) fn name(link: &LinkMessage) -> Option<&str> {
    link.attributes.iter().find_map(|attribute| match attribute {
        LinkAttribute::IfName(name) => Some(name.as_str()),
        _ => None,
    })
}

pub(super) fn token(link: &LinkMessage) -> Option<&str> {
    link.attributes.iter().find_map(|attribute| match attribute {
        LinkAttribute::IfAlias(token) => Some(token.as_str()),
        _ => None,
    })
}

/// Call after a successful query; an explicitly returned query error must not become an empty list.
pub(super) fn contains_token(links: &[LinkMessage], expected: &str) -> bool {
    links.iter().any(|link| token(link) == Some(expected))
}
