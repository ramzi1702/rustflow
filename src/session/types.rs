//! Session data types.
//!
//! This module defines the structures used to represent network sessions.
//!
//! A session is a bidirectional group of packets that belong to the same
//! communication flow. For example, the following two packets belong to the
//! same TCP session:
//!
//! ```text
//! 145.254.160.237:3372 -> 65.208.228.223:80
//! 65.208.228.223:80 -> 145.254.160.237:3372
//! ```
//!
//! The session builder normalizes endpoints so that both directions map to the
//! same [`SessionKey`].
use std::{net::IpAddr, path::PathBuf, time::Duration};
/// Protocol used to group packets into sessions.
///
/// TCP and UDP sessions are grouped using IP addresses and ports.
/// ICMP sessions are grouped using IP addresses only.
/// ARP sessions are grouped using MAC addresses.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SessionProtocol {
    /// TCP session.
    Tcp,

    /// UDP session.
    Udp,

    /// ICMPv4 exchange.
    Icmpv4,

    /// ICMPv6 exchange.
    Icmpv6,

    /// ARP exchange.
    Arp,

    /// Other protocol identified by its numeric value.
    #[allow(dead_code)]
    Other(u8),
}

/// Layer 2 endpoint identified by a MAC address.
///
/// This is mainly used for ARP sessions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Layer2 {
    /// MAC address as six raw bytes.
    pub mac: [u8; 6],
}

/// Layer 3 endpoint identified by an IP address.
///
/// This is used for protocols that do not expose transport ports, such as ICMP.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Layer3 {
    /// IP address of the endpoint.
    pub ip: IpAddr,
}

/// Layer 4 endpoint identified by an IP address and a port.
///
/// This is used for TCP and UDP sessions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Layer4 {
    /// IP address of the endpoint.
    pub ip: IpAddr,

    /// Transport-layer port.
    pub port: u16,
}

/// One endpoint of a network session.
///
/// The endpoint variant depends on the protocol:
/// - [`Endpoint::Layer2`] for ARP-like traffic;
/// - [`Endpoint::Layer3`] for IP traffic without ports;
/// - [`Endpoint::Layer4`] for TCP/UDP traffic.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Endpoint {
    /// Layer 2 endpoint.
    Layer2(Layer2),

    /// Layer 3 endpoint.
    Layer3(Layer3),

    /// Layer 4 endpoint.
    Layer4(Layer4),
}

/// Unique key used to identify a bidirectional network session.
///
/// The session builder stores endpoints in a normalized order so that packets
/// going from A to B and packets going from B to A share the same key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    /// Protocol used by the session.
    pub protocol: SessionProtocol,

    /// First normalized endpoint.
    pub endpoint_a: Endpoint,

    /// Second normalized endpoint.
    pub endpoint_b: Endpoint,
}

/// Direction of a packet inside a normalized session.
///
/// Once a session key has normalized endpoints `A` and `B`, each packet can be
/// classified as going either from `A` to `B` or from `B` to `A`.
#[derive(Debug)]
pub enum PacketDirection {
    /// Packet sent from endpoint A to endpoint B.
    AToB,

    /// Packet sent from endpoint B to endpoint A.
    BToA,
}

/// Lightweight reference to a packet stored inside a session.
///
/// This type stores only the information needed for session statistics and
/// display. It avoids copying the full decoded packet metadata.
#[derive(Debug)]
pub struct SessionPacket {
    /// Source capture file.
    #[allow(dead_code)]
    pub source_file: PathBuf,

    /// Packet index inside the source capture file.
    #[allow(dead_code)]
    pub packet_index: usize,

    /// Packet timestamp relative to the first packet of the capture file.
    pub timestamp: Duration,

    /// Captured packet length in bytes.
    pub captured_len: usize,

    /// Packet direction inside the normalized session.
    pub direction: PacketDirection,
}

/// Group of packets belonging to the same network session.
///
/// A `NetworkSession` contains a normalized [`SessionKey`], the source file
/// where the session was first seen, and the packets grouped into this session.
#[derive(Debug)]
pub struct NetworkSession {
    /// Unique normalized key of the session.
    pub key: SessionKey,

    /// Capture file where the session was first seen.
    pub source_file: PathBuf,

    /// Packets that belong to this session.
    pub packets: Vec<SessionPacket>,
}
