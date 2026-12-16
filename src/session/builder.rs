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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        pcap::{decoder::decode_capture_files, parser::read_capture_files},
        session::stats::compute_session_stats,
    };
    use std::{path::PathBuf, time::Duration};

    fn sessions_of(sample: &str) -> Vec<NetworkSession> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("samples")
            .join(sample);
        let captures = read_capture_files(vec![path]).expect("sample capture is readable");
        build_sessions(&decode_capture_files(&captures))
    }

    #[test]
    fn both_directions_of_a_tcp_connection_form_one_session() {
        let sessions = sessions_of("http.pcap");

        assert_eq!(sessions.len(), 1);
        let session = &sessions[0];
        assert_eq!(session.key.protocol, SessionProtocol::Tcp);
        assert_eq!(session.packets.len(), 9);
        assert_eq!(
            session.key.endpoint_a,
            Endpoint::Layer4(Layer4 {
                ip: "192.168.1.10".parse().unwrap(),
                port: 51000,
            })
        );
        assert_eq!(
            session.key.endpoint_b,
            Endpoint::Layer4(Layer4 {
                ip: "203.0.113.80".parse().unwrap(),
                port: 80,
            })
        );
    }

    #[test]
    fn tcp_session_statistics() {
        let sessions = sessions_of("http.pcap");
        let stats = compute_session_stats(&sessions[0]);

        assert_eq!(stats.packet_count, 9);
        assert_eq!(stats.total_bytes, 644);
        assert_eq!(stats.packets_a_to_b, 5);
        assert_eq!(stats.bytes_a_to_b, 336);
        assert_eq!(stats.packets_b_to_a, 4);
        assert_eq!(stats.bytes_b_to_a, 308);
        assert_eq!(stats.duration, Some(Duration::from_millis(96)));
    }

    #[test]
    fn arp_icmp_and_udp_sessions_from_pcapng() {
        let sessions = sessions_of("mixed.pcapng");
        let protocols: Vec<_> = sessions.iter().map(|s| s.key.protocol.clone()).collect();

        // The ARP request goes to the broadcast MAC and the reply to the client
        // MAC: two different layer-2 sessions.
        assert_eq!(
            protocols,
            [
                SessionProtocol::Arp,
                SessionProtocol::Arp,
                SessionProtocol::Icmpv4,
                SessionProtocol::Udp,
            ]
        );
        assert_eq!(sessions[2].packets.len(), 2);
        assert_eq!(sessions[3].packets.len(), 2);
    }

    #[test]
    fn pcapng_durations_use_the_interface_resolution() {
        let sessions = sessions_of("mixed.pcapng");
        let icmp = compute_session_stats(&sessions[2]);

        // Echo request and reply are 50 ms apart in the capture.
        assert_eq!(icmp.duration, Some(Duration::from_millis(50)));
    }

    #[test]
    fn session_key_does_not_depend_on_packet_direction() {
        let client = Endpoint::Layer3(Layer3 {
            ip: "10.0.0.1".parse().unwrap(),
        });
        let server = Endpoint::Layer3(Layer3 {
            ip: "10.0.0.2".parse().unwrap(),
        });

        let (forward, dir_f) =
            normalize_session_key(SessionProtocol::Icmpv4, client.clone(), server.clone());
        let (backward, dir_b) = normalize_session_key(SessionProtocol::Icmpv4, server, client);

        assert_eq!(forward, backward);
        assert!(matches!(dir_f, PacketDirection::AToB));
        assert!(matches!(dir_b, PacketDirection::BToA));
    }
}
