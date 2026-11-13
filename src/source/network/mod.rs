//! Source-only Linux operations and the injectable boundary used by lifecycle tests.

pub mod links;
mod query;
pub mod routes;
mod topology;

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;

use rtnetlink::LinkUnspec;
use rustix::net::{self, AddressFamily as SocketFamily, SocketFlags, SocketType};
use tokio::task::JoinSet;

use crate::common::linux::tun;
use crate::common::protocol::message::Offer;
use crate::source::config::SourceConfig;

/// Preserve kernel errno values so callers can distinguish conflicts from permission failures.
pub fn netlink_error(error: rtnetlink::Error) -> io::Error {
    match error {
        rtnetlink::Error::NetlinkError(error) => error.to_io(),
        other => io::Error::other(other),
    }
}

/// Preserve the original synchronous TUN creation error for lifecycle failure classification.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct TunCreationError(#[source] pub io::Error);

pub struct Generation {
    pub name: String,
    pub index: u32,
    pub token: String,
    pub fd: Option<OwnedFd>,
}

impl Generation {
    pub fn close_local(&mut self) {
        drop(self.fd.take());
    }
}

/// Injectable Source network boundary. `create` synchronously creates the TUN before awaiting its configuration.
/// Callers must bound creation and configuration together; synchronous kernel calls cannot be preempted.
/// Failed or cancelled creation closes local ownership. Callers retain the token independently for recovery queries.
/// Wrap synchronous creation errors in `TunCreationError`; leave configuration errors unchanged.
#[allow(async_fn_in_trait)]
pub trait Network {
    async fn create(&mut self, config: &SourceConfig, offer: &Offer, token: String) -> io::Result<Generation>;
    /// Query all interfaces after control ends. A successful high-level query without a matching ifalias means absence.
    async fn exists(&mut self, token: &str) -> io::Result<bool>;
    async fn diagnose(&mut self);
}

pub struct LinuxNetwork {
    _lock: OwnedFd,
}

impl LinuxNetwork {
    /// Acquire the netns lock. Async operations require a Tokio runtime with its I/O driver enabled.
    /// Each configuration uses one netlink connection; recovery queries own independent connections.
    /// None subscribe to link notifications.
    pub fn new() -> io::Result<Self> {
        let lock = net::socket_with(SocketFamily::UNIX, SocketType::SEQPACKET, SocketFlags::CLOEXEC, None)?;
        net::bind(&lock, &net::SocketAddrUnix::new_abstract_name(b"cnet-sbr.source.v1")?)?;
        Ok(Self { _lock: lock })
    }
}

impl Network for LinuxNetwork {
    async fn create(&mut self, config: &SourceConfig, offer: &Offer, token: String) -> io::Result<Generation> {
        let generation = (|| -> io::Result<Generation> {
            config
                .validate()
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
            let query = net::socket_with(SocketFamily::INET, SocketType::DGRAM, SocketFlags::CLOEXEC, None)?;
            let (fd, name) = tun::create(&config.tun.name)?;
            let index = net::netdevice::name_to_index(&query, &name)?;
            Ok(Generation {
                name,
                index,
                token,
                fd: Some(fd),
            })
        })()
        .map_err(|error| io::Error::new(error.kind(), TunCreationError(error)))?;
        tracing::info!(interface = %generation.name, ifindex = generation.index, token = %generation.token,
            "nonpersistent TUN created");
        let index = generation.index;
        let routes = routes::plan(index, offer)?;
        let local: Ipv4Addr = config
            .tun
            .ipv4_cidr
            .split_once('/')
            .ok_or_else(|| io::Error::other("invalid local CIDR"))?
            .0
            .parse()
            .map_err(io::Error::other)?;
        let (connection, handle, _) = rtnetlink::new_connection()?;
        // Scope the driver to this configuration. Dropping the set aborts it, including on cancellation.
        let mut driver = JoinSet::new();
        driver.spawn(connection);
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

    async fn exists(&mut self, token: &str) -> io::Result<bool> {
        Ok(links::contains_token(&query::links().await?, token))
    }

    async fn diagnose(&mut self) {
        if let Err(error) = topology::diagnose().await {
            tracing::warn!(%error, "topology check incomplete; continuing without a topology guarantee");
        }
    }
}
