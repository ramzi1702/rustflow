//! Session builder.
//!
//! This module groups decoded packets into bidirectional network sessions.
//!
//! `IndexMap` is used instead of `HashMap` so that sessions keep the order in
//! which they first appear in the capture files.
//!
//! The input is a slice of [`DecodedFile`] values produced by the packet
//! decoder. The output is a list of [`NetworkSession`] values.
//!
//! Session grouping is based on:
//! - TCP: source/destination IP addresses and ports;
//! - UDP: source/destination IP addresses and ports;
//! - ICMPv4 / ICMPv6: source/destination IP addresses;
//! - ARP: source/destination MAC addresses.
//!
//! Sessions are normalized so that packets in both directions are grouped
//! under the same [`SessionKey`].
use indexmap::IndexMap; // ← was std::collections::HashMap
use std::net::IpAddr;

use crate::{
    pcap::metadata::{DecodedFile, DecodedPacket, NetworkMetadata, TransportMetadata},
    session::types::{
        Endpoint, Layer2, Layer3, Layer4, NetworkSession, PacketDirection, SessionKey,
        SessionPacket, SessionProtocol,
    },
};

/// Builds bidirectional network sessions from decoded capture files.
///
/// The function iterates over every decoded packet, extracts a session key,
/// normalizes the endpoints, and groups packets that belong to the same
/// communication flow.
///
/// The returned sessions preserve first-seen order thanks to `IndexMap`.
///
/// Packets that do not contain enough metadata to build a session key are
/// ignored.
///
/// # Parameters
///
/// - `decoded_files`: decoded packet metadata grouped by source file.
///
/// # Returns
///
/// A vector of [`NetworkSession`] values.
///
/// Each session contains:
/// - a normalized [`SessionKey`];
/// - the source file where the session was first seen;
/// - lightweight packet references used for statistics and display.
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

/// Extracts a normalized session key and packet direction from one decoded packet.
///
/// This function converts a [`DecodedPacket`] into a [`SessionKey`] and a
/// [`PacketDirection`].
///
/// It returns `None` when the packet does not contain enough metadata to be
/// grouped into a session.
fn session_key_from_packet(packet: &DecodedPacket) -> Option<(SessionKey, PacketDirection)> {
    let (src, dst, protocol) = endpoints_from_packet(packet)?;
    Some(normalize_session_key(protocol, src, dst))
}

/// Extracts source and destination endpoints from decoded packet metadata.
///
/// This function reads the packet's network and transport metadata and maps it
/// to the endpoint type required for session grouping:
///
/// - TCP and UDP packets produce [`Endpoint::Layer4`] endpoints;
/// - ICMP packets produce [`Endpoint::Layer3`] endpoints;
/// - ARP packets produce [`Endpoint::Layer2`] endpoints.
///
/// Some fragmented ICMPv4 packets may not have decoded transport metadata.
/// In that case, packets with IPv4 protocol number `1` are still grouped as
/// ICMPv4 sessions.
///
/// # Returns
///
/// Returns the source endpoint, destination endpoint, and session protocol.
///
/// Returns `None` when the packet is unsupported or does not contain enough
/// metadata.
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

/// Normalizes a session key so both packet directions map to the same session.
///
/// The smaller endpoint is always stored as `endpoint_a`, and the larger
/// endpoint is stored as `endpoint_b`.
///
/// This means that:
///
/// ```text
/// A -> B
/// B -> A
/// ```
///
/// both produce the same [`SessionKey`].
///
/// The returned [`PacketDirection`] indicates whether the original packet was
/// going from `A` to `B` or from `B` to `A` after normalization.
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

/// Converts a decoded packet into a lightweight session packet.
///
/// The session layer does not need to store the full decoded packet metadata.
/// It only keeps the source file, packet index, timestamp, captured length, and
/// direction inside the normalized session.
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
