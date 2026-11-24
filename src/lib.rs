#[cfg(not(target_os = "linux"))]
compile_error!("container-net-socks-bridge supports only Linux targets");

pub mod app;
pub mod common;
#[cfg(feature = "sink")]
pub mod sink;
pub mod source;
#[cfg(feature = "test-kit")]
pub mod test_kit;
#[cfg(test)]
mod unit_test_kit;
