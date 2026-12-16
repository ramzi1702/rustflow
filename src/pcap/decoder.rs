//! Packet decoder.
//!
//! This module converts raw packet bytes into structured network metadata.
//!
//! It uses `etherparse` to decode Ethernet-based packets and extract link,
//! network, and transport layer information.
use crate::pcap::{
    metadata::{
        DecodedFile, DecodedPacket, EthernetMetadata, MacAddr, NetworkMetadata, TransportMetadata,
    },
    types::{CaptureFile, RawPacket},
};
use etherparse::{InternetSlice, LinkSlice, SlicedPacket, TransportSlice};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Decodes one raw packet into network metadata.
///
/// The decoder currently assumes that packet data starts with an Ethernet frame.
/// If decoding fails, the function returns a [`DecodedPacket`] with empty
/// metadata fields instead of panicking.
///
/// Extracted metadata can include:
/// - Ethernet source/destination MAC addresses
/// - EtherType
/// - IPv4 or IPv6 addresses
/// - TCP or UDP ports
/// - TCP flags
/// - ICMPv4 or ICMPv6 markers
pub fn decode_packet(packet: &RawPacket) -> DecodedPacket {
    let sliced = SlicedPacket::from_ethernet(&packet.data);

    let Ok(sliced) = sliced else {
        return DecodedPacket {
            source_file: packet.source_file.clone(),
            index: packet.index,
            timestamp: packet.timestamp,
            captured_len: packet.captured_len,
            ethernet: None,
            network: None,
            transport: None,
        };
    };

    // --- Link layer ---
    let ethernet = sliced.link.as_ref().and_then(|link| {
        if let LinkSlice::Ethernet2(eth) = link {
            let header = eth.to_header();
            Some(EthernetMetadata {
                src_mac: MacAddr(header.source),
                dst_mac: MacAddr(header.destination),
                ether_type: header.ether_type.0,
            })
        } else {
            None
        }
    });

    // --- Network layer ---
    let network = sliced.net.as_ref().map(|net| match net {
        InternetSlice::Ipv4(ipv4) => {
            let h = ipv4.header();
            NetworkMetadata::Ipv4 {
                src: Ipv4Addr::from(h.source()),
                dst: Ipv4Addr::from(h.destination()),
                protocol: h.protocol().0,
            }
        }
        InternetSlice::Ipv6(ipv6) => {
            let h = ipv6.header();
            NetworkMetadata::Ipv6 {
                src: Ipv6Addr::from(h.source()),
                dst: Ipv6Addr::from(h.destination()),
                next_header: h.next_header().0,
            }
        }
        InternetSlice::Arp(_) => NetworkMetadata::Arp,
    });

    // --- Transport layer ---
    let transport = sliced.transport.as_ref().map(|t| match t {
        TransportSlice::Tcp(tcp) => {
            let h = tcp.to_header();
            TransportMetadata::Tcp {
                src_port: h.source_port,
                dst_port: h.destination_port,
                syn: h.syn,
                ack: h.ack,
                fin: h.fin,
                rst: h.rst,
            }
        }
        TransportSlice::Udp(udp) => {
            let h = udp.to_header();
            TransportMetadata::Udp {
                src_port: h.source_port,
                dst_port: h.destination_port,
                payload_len: h.length.saturating_sub(8), // UDP header is 8 bytes
            }
        }
        TransportSlice::Icmpv4(_) => TransportMetadata::Icmpv4,
        TransportSlice::Icmpv6(_) => TransportMetadata::Icmpv6,
    });

    DecodedPacket {
        source_file: packet.source_file.clone(),
        index: packet.index,
        timestamp: packet.timestamp,
        captured_len: packet.captured_len,
        ethernet,
        network,
        transport,
    }
}
/// Decodes all packets from multiple capture files.
///
/// This function preserves the file-level structure by returning one
/// [`DecodedFile`] per input [`CaptureFile`].
///
/// # Returns
///
/// A vector of decoded files, each containing decoded packet metadata.
pub fn decode_capture_files(capture_files: &[CaptureFile]) -> Vec<DecodedFile> {
    capture_files
        .iter()
        .map(|cf| DecodedFile {
            source_file: cf.path.clone(),
            packets: cf.packets.iter().map(decode_packet).collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::{
        metadata::{NetworkMetadata, TransportMetadata},
        parser::read_capture_files,
    };
    use std::path::PathBuf;

    #[test]
    fn decodes_ethernet_ipv4_and_tcp_flags() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("samples/http.pcap");
        let captures = read_capture_files(vec![path]).unwrap();
        let decoded = decode_capture_files(&captures);
        let packets = &decoded[0].packets;

        assert_eq!(packets.len(), 9);
        let syn = &packets[0];
        assert_eq!(syn.captured_len, 54);
        assert_eq!(syn.ethernet.as_ref().unwrap().ether_type, 0x0800);
        assert!(matches!(
            syn.network,
            Some(NetworkMetadata::Ipv4 { protocol: 6, .. })
        ));
        assert!(matches!(
            syn.transport,
            Some(TransportMetadata::Tcp {
                src_port: 51000,
                dst_port: 80,
                syn: true,
                ack: false,
                fin: false,
                rst: false,
            })
        ));
        assert!(matches!(
            packets[1].transport,
            Some(TransportMetadata::Tcp {
                syn: true,
                ack: true,
                ..
            })
        ));
    }

    #[test]
    fn decodes_arp_and_udp() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("samples/mixed.pcapng");
        let captures = read_capture_files(vec![path]).unwrap();
        let packets = &decode_capture_files(&captures)[0].packets;

        assert!(matches!(packets[0].network, Some(NetworkMetadata::Arp)));
        assert!(matches!(
            packets[4].transport,
            Some(TransportMetadata::Udp { dst_port: 53, .. })
        ));
    }
}
