use std::net::Ipv4Addr;

use container_net_socks_bridge::common::mapdns::{CidrError, Ipv4Cidr};

#[test]
fn default_pool_rotates_and_wraps() {
    let pool: Ipv4Cidr = "100.64.0.0/10".parse().unwrap();
    for (generation, expected) in [
        (0, "100.64.0.0/14"),
        (1, "100.68.0.0/14"),
        (2, "100.72.0.0/14"),
        (15, "100.124.0.0/14"),
        (16, "100.64.0.0/14"),
    ] {
        let selection = pool.select_subnet(14, generation).unwrap();
        assert_eq!(selection.count, 16);
        assert_eq!(selection.slot, generation % 16);
        assert_eq!(selection.subnet.to_string(), expected);
    }
}

#[test]
fn subnets_partition_custom_pool() {
    let pool: Ipv4Cidr = "10.16.0.0/12".parse().unwrap();
    for slot in 0..16 {
        let selected = pool.select_subnet(16, slot).unwrap().subnet;
        assert!(pool.contains(selected.network()));
        assert_eq!(selected.netmask(), Ipv4Addr::new(255, 255, 0, 0));
        for other in 0..slot {
            assert_ne!(selected, pool.select_subnet(16, other).unwrap().subnet);
        }
    }
    assert!(!pool.contains(Ipv4Addr::new(10, 32, 0, 0)));
}

#[test]
fn equal_prefix_and_extreme_prefixes_are_supported() {
    let pool: Ipv4Cidr = "192.0.2.0/24".parse().unwrap();
    assert_eq!(pool.select_subnet(24, u64::MAX).unwrap().subnet, pool);
    let all: Ipv4Cidr = "0.0.0.0/0".parse().unwrap();
    let selected = all.select_subnet(32, u64::MAX).unwrap();
    assert_eq!(selected.count, 1_u64 << 32);
    assert_eq!(selected.subnet.to_string(), "255.255.255.255/32");
    assert_eq!(all.select_subnet(0, 1).unwrap().subnet, all);
}

#[test]
fn rejects_invalid_pools_and_subnet_prefixes() {
    assert_eq!("10.0.0.1/8".parse::<Ipv4Cidr>(), Err(CidrError::HostBitsSet));
    assert_eq!("10.0.0.0/33".parse::<Ipv4Cidr>(), Err(CidrError::InvalidPrefix));
    assert_eq!("10.0.0.0".parse::<Ipv4Cidr>(), Err(CidrError::InvalidCidr));
    let pool: Ipv4Cidr = "10.0.0.0/8".parse().unwrap();
    assert_eq!(pool.select_subnet(7, 0), Err(CidrError::SubnetOutsidePool));
    assert_eq!(pool.select_subnet(33, 0), Err(CidrError::InvalidPrefix));
}
