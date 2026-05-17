// src/session/builder.rs
use indexmap::IndexMap; // ← was std::collections::HashMap
use std::net::IpAddr;

use crate::pcap::metadata::{DecodedFile, DecodedPacket, NetworkMetadata, TransportMetadata};
use crate::session::types::{
    Endpoint, Layer2, Layer3, Layer4, NetworkSession, PacketDirection, SessionKey, SessionPacket,
    SessionProtocol,
};

pub fn build_sessions(decoded_files: &[DecodedFile]) -> Vec<NetworkSession> {
    let mut map: IndexMap<SessionKey, NetworkSession> = IndexMap::new(); // ← was HashMap

    for file in decoded_files {
        for packet in &file.packets {
            let Some((key, direction)) = session_key_from_packet(packet) else {
                continue;
            };
            let session_pkt = session_packet_from_decoded(packet, direction);
            map.entry(key.clone())
                .or_insert_with(|| NetworkSession {
                    key: key.clone(),
                    source_file: packet.source_file.clone(),
                    packets: Vec::new(),
                })
                .packets
                .push(session_pkt);
        }
    }

    map.into_values().collect() // order preserved: first-seen session comes first
}

/// Top-level: extract a canonical SessionKey and direction from a decoded packet.
fn session_key_from_packet(packet: &DecodedPacket) -> Option<(SessionKey, PacketDirection)> {
    let (src, dst, protocol) = endpoints_from_packet(packet)?;
    Some(normalize_session_key(protocol, src, dst))
}

/// Extract raw (src, dst, protocol) endpoints from the decoded metadata.
/// Returns None if there is not enough info to group the packet.
fn endpoints_from_packet(packet: &DecodedPacket) -> Option<(Endpoint, Endpoint, SessionProtocol)> {
    match (&packet.network, &packet.transport) {
        // ── TCP ────────────────────────────────────────────────────────────
        (
            Some(NetworkMetadata::Ipv4 { src, dst, .. }),
            Some(TransportMetadata::Tcp {
                src_port, dst_port, ..
            }),
        ) => Some((
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V4(*src),
                port: *src_port,
            }),
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V4(*dst),
                port: *dst_port,
            }),
            SessionProtocol::Tcp,
        )),
        (
            Some(NetworkMetadata::Ipv6 { src, dst, .. }),
            Some(TransportMetadata::Tcp {
                src_port, dst_port, ..
            }),
        ) => Some((
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V6(*src),
                port: *src_port,
            }),
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V6(*dst),
                port: *dst_port,
            }),
            SessionProtocol::Tcp,
        )),

        // ── UDP ────────────────────────────────────────────────────────────
        (
            Some(NetworkMetadata::Ipv4 { src, dst, .. }),
            Some(TransportMetadata::Udp {
                src_port, dst_port, ..
            }),
        ) => Some((
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V4(*src),
                port: *src_port,
            }),
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V4(*dst),
                port: *dst_port,
            }),
            SessionProtocol::Udp,
        )),
        (
            Some(NetworkMetadata::Ipv6 { src, dst, .. }),
            Some(TransportMetadata::Udp {
                src_port, dst_port, ..
            }),
        ) => Some((
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V6(*src),
                port: *src_port,
            }),
            Endpoint::Layer4(Layer4 {
                ip: IpAddr::V6(*dst),
                port: *dst_port,
            }),
            SessionProtocol::Udp,
        )),

        // ── ICMPv4 ─────────────────────────────────────────────────────────
        // Normal case: transport layer was decoded as Icmpv4
        (Some(NetworkMetadata::Ipv4 { src, dst, .. }), Some(TransportMetadata::Icmpv4)) => Some((
            Endpoint::Layer3(Layer3 {
                ip: IpAddr::V4(*src),
            }),
            Endpoint::Layer3(Layer3 {
                ip: IpAddr::V4(*dst),
            }),
            SessionProtocol::Icmpv4,
        )),
        // Fragmented ICMP: transport not decoded but protocol field = 1
        (
            Some(NetworkMetadata::Ipv4 {
                src,
                dst,
                protocol: 1,
            }),
            None,
        ) => Some((
            Endpoint::Layer3(Layer3 {
                ip: IpAddr::V4(*src),
            }),
            Endpoint::Layer3(Layer3 {
                ip: IpAddr::V4(*dst),
            }),
            SessionProtocol::Icmpv4,
        )),

        // ── ICMPv6 ─────────────────────────────────────────────────────────
        (Some(NetworkMetadata::Ipv6 { src, dst, .. }), Some(TransportMetadata::Icmpv6)) => Some((
            Endpoint::Layer3(Layer3 {
                ip: IpAddr::V6(*src),
            }),
            Endpoint::Layer3(Layer3 {
                ip: IpAddr::V6(*dst),
            }),
            SessionProtocol::Icmpv6,
        )),

        // ── ARP ────────────────────────────────────────────────────────────
        (Some(NetworkMetadata::Arp), _) => {
            let eth = packet.ethernet.as_ref()?;
            Some((
                Endpoint::Layer2(Layer2 { mac: eth.src_mac.0 }),
                Endpoint::Layer2(Layer2 { mac: eth.dst_mac.0 }),
                SessionProtocol::Arp,
            ))
        }

        // Not enough metadata → ignored
        _ => None,
    }
}

/// Canonicalize the key so A→B and B→A produce the same SessionKey.
/// The smaller endpoint is always stored as endpoint_a.
fn normalize_session_key(
    protocol: SessionProtocol,
    src: Endpoint,
    dst: Endpoint,
) -> (SessionKey, PacketDirection) {
    if src <= dst {
        (
            SessionKey {
                protocol,
                endpoint_a: src,
                endpoint_b: dst,
            },
            PacketDirection::AToB,
        )
    } else {
        (
            SessionKey {
                protocol,
                endpoint_a: dst,
                endpoint_b: src,
            },
            PacketDirection::BToA,
        )
    }
}

/// Wrap a decoded packet reference into a lightweight SessionPacket.
fn session_packet_from_decoded(
    packet: &DecodedPacket,
    direction: PacketDirection,
) -> SessionPacket {
    SessionPacket {
        source_file: packet.source_file.clone(),
        packet_index: packet.index,
        timestamp: packet.timestamp,
        captured_len: packet.captured_len,
        direction,
    }
}
