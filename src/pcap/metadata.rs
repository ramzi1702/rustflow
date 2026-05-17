//! Decoded packet metadata.
//!
//! This module defines the structures created after decoding raw packet bytes.
//!
//! These types are used by the display layer and by the session builder.
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    time::Duration,
};

/// Ethernet MAC address.
///
/// Stored internally as six raw bytes and displayed in the usual
/// `aa:bb:cc:dd:ee:ff` format.
#[derive(Debug)]
pub struct MacAddr(pub [u8; 6]);

impl std::fmt::Display for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

/// Ethernet layer metadata.
#[derive(Debug)]
pub struct EthernetMetadata {
    /// Source MAC address.
    pub src_mac: MacAddr,

    /// Destination MAC address.
    pub dst_mac: MacAddr,

    /// Ethernet type field.
    ///
    /// For example, `0x0800` usually represents IPv4.
    pub ether_type: u16,
}

/// Network layer metadata extracted from a packet.
#[derive(Debug)]
pub enum NetworkMetadata {
    /// IPv4 packet metadata.
    Ipv4 {
        /// Source IPv4 address.
        src: Ipv4Addr,

        /// Destination IPv4 address.
        dst: Ipv4Addr,

        /// IPv4 protocol number.
        ///
        /// Common examples:
        /// - `6` for TCP
        /// - `17` for UDP
        /// - `1` for ICMPv4
        protocol: u8,
    },

    /// IPv6 packet metadata.
    Ipv6 {
        /// Source IPv6 address.
        src: Ipv6Addr,

        /// Destination IPv6 address.
        dst: Ipv6Addr,

        /// IPv6 next header value.
        next_header: u8,
    },

    /// ARP packet.
    ///
    /// ARP does not use IP-level source and destination addresses in the same
    /// way as IPv4 or IPv6 packets.
    Arp,
}

/// Transport layer metadata extracted from a packet.
#[derive(Debug)]
pub enum TransportMetadata {
    /// TCP segment metadata.
    Tcp {
        /// Source TCP port.
        src_port: u16,

        /// Destination TCP port.
        dst_port: u16,

        /// TCP SYN flag.
        syn: bool,

        /// TCP ACK flag.
        ack: bool,

        /// TCP FIN flag.
        fin: bool,

        /// TCP RST flag.
        rst: bool,
    },

    /// UDP datagram metadata.
    Udp {
        /// Source UDP port.
        src_port: u16,

        /// Destination UDP port.
        dst_port: u16,

        /// UDP payload length, excluding the UDP header.
        #[allow(dead_code)]
        payload_len: u16,
    },

    /// ICMPv4 packet.
    Icmpv4,

    /// ICMPv6 packet.
    Icmpv6,
}

/// Decoded representation of one packet.
///
/// This structure keeps the original packet location and timing information
/// while adding decoded metadata for the Ethernet, network, and transport
/// layers.
#[derive(Debug)]
pub struct DecodedPacket {
    /// Source capture file.
    pub source_file: PathBuf,

    /// Packet index inside the source file.
    pub index: usize,

    /// Timestamp relative to the first packet of the source file.
    pub timestamp: Duration,

    /// Captured packet length in bytes.
    pub captured_len: usize,

    /// Ethernet metadata, if available.
    pub ethernet: Option<EthernetMetadata>,

    /// Network metadata, if available.
    pub network: Option<NetworkMetadata>,

    /// Transport metadata, if available.
    pub transport: Option<TransportMetadata>,
}

/// Decoded representation of one capture file.
#[derive(Debug)]
pub struct DecodedFile {
    /// Source capture file path.
    pub source_file: PathBuf,

    /// Decoded packets extracted from the file.
    pub packets: Vec<DecodedPacket>,
}
