//! IPv4 pool validation and deterministic mapped-DNS subnet selection.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

#[cfg(test)]
#[path = "../unit_tests/common/mapdns_tests.rs"]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrError {
    InvalidCidr,
    InvalidPrefix,
    HostBitsSet,
    SubnetOutsidePool,
}

impl fmt::Display for CidrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidCidr => "invalid IPv4 CIDR",
            Self::InvalidPrefix => "invalid IPv4 prefix length",
            Self::HostBitsSet => "IPv4 CIDR has host bits set",
            Self::SubnetOutsidePool => "subnet prefix is shorter than the pool prefix",
        })
    }
}

impl std::error::Error for CidrError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Cidr {
    pub fn new(network: Ipv4Addr, prefix: u8) -> Result<Self, CidrError> {
        if prefix > 32 {
            return Err(CidrError::InvalidPrefix);
        }
        let mask = Self::mask_for(prefix);
        if u32::from(network) & !mask != 0 {
            return Err(CidrError::HostBitsSet);
        }
        Ok(Self { network, prefix })
    }

    fn mask_for(prefix: u8) -> u32 {
        u32::MAX.checked_shl(u32::from(32 - prefix)).unwrap_or(0)
    }

    pub fn network(self) -> Ipv4Addr {
        self.network
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    pub fn netmask(self) -> Ipv4Addr {
        Self::mask_for(self.prefix).into()
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & Self::mask_for(self.prefix) == u32::from(self.network)
    }

    /// Selects a subnet using the Source's process-local attach sequence.
    pub fn select_subnet(self, subnet_prefix: u8, attach_seq: u64) -> Result<SubnetSelection, CidrError> {
        if subnet_prefix > 32 {
            return Err(CidrError::InvalidPrefix);
        }
        if subnet_prefix < self.prefix {
            return Err(CidrError::SubnetOutsidePool);
        }

        // IPv4 has at most 2^32 subnets and 2^32 addresses; u64 holds both.
        let count = 1_u64 << (subnet_prefix - self.prefix);
        let size = 1_u64 << (32 - subnet_prefix);
        let slot = attach_seq % count;
        let base = u64::from(u32::from(self.network)) + slot * size;
        // A normalized pool and a prefix within that pool keep the base within IPv4.
        let network = Ipv4Addr::from(u32::try_from(base).map_err(|_| CidrError::InvalidCidr)?);
        Ok(SubnetSelection {
            slot,
            count,
            subnet: Self::new(network, subnet_prefix)?,
        })
    }
}

impl FromStr for Ipv4Cidr {
    type Err = CidrError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value.split_once('/').ok_or(CidrError::InvalidCidr)?;
        let address = address.parse().map_err(|_| CidrError::InvalidCidr)?;
        let prefix = prefix.parse().map_err(|_| CidrError::InvalidPrefix)?;
        Self::new(address, prefix)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubnetSelection {
    pub slot: u64,
    pub count: u64,
    pub subnet: Ipv4Cidr,
}
