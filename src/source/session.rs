//! Process-local generation bookkeeping and connection-bound policy.

use std::io;

use crate::common::protocol::message::{MapDnsOffer, Offer, SessionKey};

#[derive(Default)]
pub struct AttachSequence(Option<u64>);

impl AttachSequence {
    /// Call exactly once after each successful connect and before its first HELLO.
    pub fn connected(&mut self) -> io::Result<u64> {
        let next = match self.0 {
            None => 0,
            Some(value) => value
                .checked_add(1)
                .ok_or_else(|| io::Error::other("attach_seq exhausted"))?,
        };
        self.0 = Some(next);
        Ok(next)
    }

    pub fn from_last(last: u64) -> Self {
        Self(Some(last))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Policy {
    address: String,
    port: u16,
    pool: String,
    prefix: u8,
    cache: u32,
}

impl From<&MapDnsOffer> for Policy {
    fn from(value: &MapDnsOffer) -> Self {
        Self {
            address: value.address.clone(),
            port: value.port,
            pool: value.pool_cidr.clone(),
            prefix: value.subnet_prefix_len,
            cache: value.cache_size,
        }
    }
}

#[derive(Default)]
pub struct PolicyBinding(Option<Policy>);

impl PolicyBinding {
    /// The caller must validate the OFFER before binding its first policy.
    pub fn accept(&mut self, offer: &Offer) -> io::Result<()> {
        let policy = Policy::from(&offer.mapdns);
        if self.0.as_ref().is_some_and(|current| *current != policy) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mapdns policy changed; restart Source coherently",
            ));
        }
        self.0 = Some(policy);
        Ok(())
    }
}

pub fn interface_token(session: &SessionKey) -> String {
    let epoch: String = session.sink_epoch.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("cnet-sbr:{epoch}:{:016x}", session.session_id)
}
