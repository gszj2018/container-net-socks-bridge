//! Source-only Linux operations and the injectable boundary used by lifecycle tests.

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

use rtnetlink::LinkUnspec;
use rustix::net::netdevice;
use tokio_util::task::AbortOnDropHandle;

use crate::common::error::{Error, ErrorKind, Result};
use crate::common::linux::tun;
use crate::common::protocol::message::Offer;
use crate::source::config::SourceConfig;

mod links;
mod query;
mod routes;
mod topology;

#[cfg(test)]
#[path = "../../unit_tests/source/network/mod_tests.rs"]
mod tests;

/// Preserve kernel errno values so callers can distinguish conflicts from permission failures.
fn netlink_error(error: rtnetlink::Error) -> Error {
    if let rtnetlink::Error::NetlinkError(message) = &error {
        let io_error = message.to_io();
        if let Some(errno) = io_error.raw_os_error().filter(|&errno| errno != 0) {
            return Error::with_source(ErrorKind::from_io(&io_error), io_error.to_string(), error)
                .with_raw_os_error(Some(errno));
        }
    }
    Error::from_source(ErrorKind::Netlink, error)
}

pub struct Generation {
    pub name: String,
    pub index: u32,
    pub token: String,
    fd: Option<OwnedFd>,
}

impl Generation {
    pub fn new(name: String, index: u32, token: String, fd: OwnedFd) -> Self {
        Self {
            name,
            index,
            token,
            fd: Some(fd),
        }
    }

    pub fn borrow_fd(&self) -> Option<BorrowedFd<'_>> {
        self.fd.as_ref().map(AsFd::as_fd)
    }

    pub fn close_local(&mut self) {
        self.fd.take();
    }
}

/// Injectable Source network boundary. `create` synchronously creates the TUN before awaiting its configuration.
/// Callers must bound creation and configuration together; synchronous kernel calls cannot be preempted.
/// Failed or cancelled creation closes local ownership. Callers retain the token independently for recovery queries.
#[allow(async_fn_in_trait)]
pub trait Network {
    async fn create(&mut self, config: &SourceConfig, offer: &Offer, token: String) -> Result<Generation>;
    /// Query all interfaces after control ends. A successful high-level query without a matching ifalias means absence.
    async fn exists(&mut self, token: &str) -> Result<bool>;
    async fn diagnose(&mut self);
}

pub struct LinuxNetwork {
    lock: UnixDatagram,
}

impl LinuxNetwork {
    /// Acquire the netns lock synchronously; no Tokio runtime is needed to construct `LinuxNetwork`.
    /// The async network methods require a Tokio runtime with its I/O driver enabled.
    /// Each configuration uses one netlink connection; each recovery query uses its own connection.
    /// Neither subscribes to link notifications.
    pub fn new() -> io::Result<Self> {
        let addr = SocketAddr::from_abstract_name(b"cnet-sbr.source.v1")?;
        let lock = UnixDatagram::bind_addr(&addr)?;
        Ok(Self { lock })
    }
}

impl Network for LinuxNetwork {
    async fn create(&mut self, config: &SourceConfig, offer: &Offer, token: String) -> Result<Generation> {
        config
            .validate()
            .map_err(Error::map_source(ErrorKind::InvalidConfiguration))?;
        let (fd, name) = tun::create(&config.tun.name)?;
        // Linux SIOCGIFINDEX works on any socket in the target network namespace.
        let index = netdevice::name_to_index(&self.lock, &name)?;
        let generation = Generation::new(name, index, token, fd);
        tracing::info!(interface = %generation.name, ifindex = generation.index, token = %generation.token,
            "nonpersistent TUN created");
        let routes = routes::plan(index, offer)?;
        let local: Ipv4Addr = config
            .tun
            .ipv4_cidr
            .split_once('/')
            .ok_or_else(|| Error::new(ErrorKind::InternalState, "invalid local CIDR"))?
            .0
            .parse::<Ipv4Addr>()
            .map_err(Error::map_source(ErrorKind::InternalState))?;
        let (connection, handle, _) = rtnetlink::new_connection()?;
        // Scope the driver to this configuration. Dropping the guard aborts it, including on cancellation.
        let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
        let link = LinkUnspec::new_with_index(index)
            .alias(&generation.token)
            .mtu(config.tun.mtu)
            .up()
            .build();
        handle.link().change(link).execute().await.map_err(netlink_error)?;
        handle
            .address()
            .add(index, local.into(), 32)
            .execute()
            .await
            .map_err(netlink_error)?;
        for route in routes {
            handle.route().add(route).execute().await.map_err(netlink_error)?;
        }
        Ok(generation)
    }

    async fn exists(&mut self, token: &str) -> Result<bool> {
        Ok(links::contains_token(&query::links().await?, token))
    }

    async fn diagnose(&mut self) {
        if let Err(error) = topology::diagnose().await {
            tracing::warn!(%error, "topology check incomplete; continuing");
        }
    }
}
