//! Row `dhcp6.ports`: RFC 9915 sections 7.1 and 7.2. The values are data; there is no input to truncate.

use dhcpkit::v6::opts::ports::{
    ALL_DHCP_RELAY_AGENTS_AND_SERVERS, ALL_DHCP_SERVERS, CLIENT_PORT, SERVER_PORT,
};

#[test]
fn udp_ports() {
    assert_eq!((CLIENT_PORT, SERVER_PORT), (546, 547));
}

#[test]
fn multicast_addresses() {
    assert_eq!(
        ALL_DHCP_RELAY_AGENTS_AND_SERVERS,
        "ff02::1:2".parse::<std::net::Ipv6Addr>().unwrap()
    );
    assert_eq!(
        ALL_DHCP_SERVERS,
        "ff05::1:3".parse::<std::net::Ipv6Addr>().unwrap()
    );
    // The scope octet: link (2) and site (5).
    assert_eq!(ALL_DHCP_RELAY_AGENTS_AND_SERVERS.octets()[1], 2);
    assert_eq!(ALL_DHCP_SERVERS.octets()[1], 5);
}
