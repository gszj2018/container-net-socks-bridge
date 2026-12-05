//! Shared fixtures for subprocess tests and integration test drivers.

#[cfg(feature = "sink")]
pub mod config;
#[cfg(feature = "sink")]
pub(super) mod logs;
pub mod process;

#[cfg(feature = "sink")]
pub(super) mod time;
