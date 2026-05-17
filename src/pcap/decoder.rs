use crate::pcap::{
    metadata::{
        DecodedFile, DecodedPacket, EthernetMetadata, MacAddr, NetworkMetadata, TransportMetadata,
    },
    types::{CaptureFile, RawPacket},
};
use etherparse::{InternetSlice, LinkSlice, SlicedPacket, TransportSlice};
use std::net::{Ipv4Addr, Ipv6Addr};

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

pub fn decode_capture_files(capture_files: &[CaptureFile]) -> Vec<DecodedFile> {
    capture_files
        .iter()
        .map(|cf| DecodedFile {
            source_file: cf.path.clone(),
            packets: cf.packets.iter().map(decode_packet).collect(),
        })
        .collect()
}
