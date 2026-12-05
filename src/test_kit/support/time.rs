//! Shared timing parameters for isolated test fixtures.

use std::time::Duration;

pub(in crate::test_kit) const POLL_INTERVAL: Duration = Duration::from_millis(20);
