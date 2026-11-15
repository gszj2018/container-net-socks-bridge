pub mod config;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod mapdns;
pub mod protocol;
pub(crate) mod time;
pub mod unix;

#[cfg(test)]
mod tests;
