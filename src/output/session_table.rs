//! Session table output.
//!
//! This module converts grouped network sessions into terminal tables.
//!
//! It displays one row per session, including endpoints, packet counts,
//! byte counts, duration, directional traffic, and average packet size.
use crate::session::{
    stats::compute_session_stats,
    types::{Endpoint, NetworkSession, SessionProtocol},
};
use tabled::{Table, Tabled};

/// Human-readable representation of one network session.
///
/// This structure is used only for terminal display. It combines the session
/// key with computed session statistics.
#[derive(Tabled)]
pub struct SessionTableRow {
    /// Session protocol.
    #[tabled(rename = "Protocol")]
    pub protocol: String,

    /// First normalized endpoint.
    #[tabled(rename = "Endpoint A")]
    pub endpoint_a: String,

    /// Second normalized endpoint.
    #[tabled(rename = "Endpoint B")]
    pub endpoint_b: String,

    /// Number of packets in the session.
    #[tabled(rename = "Pkts")]
    pub packet_count: usize,

    /// Total captured bytes in the session.
    #[tabled(rename = "Bytes")]
    pub total_bytes: usize,

    /// Session duration in seconds.
    #[tabled(rename = "Duration (s)")]
    pub duration: String,

    /// Number of packets sent from endpoint A to endpoint B.
    #[tabled(rename = "A→B Pkts")]
    pub packets_a_to_b: usize,

    /// Captured bytes sent from endpoint A to endpoint B.
    #[tabled(rename = "A→B Bytes")]
    pub bytes_a_to_b: usize,

    /// Number of packets sent from endpoint B to endpoint A.
    #[tabled(rename = "B→A Pkts")]
    pub packets_b_to_a: usize,

    /// Captured bytes sent from endpoint B to endpoint A.
    #[tabled(rename = "B→A Bytes")]
    pub bytes_b_to_a: usize,

    /// Average captured packet size in bytes.
    #[tabled(rename = "Avg Pkt Size")]
    pub average_packet_size: String,
}

/// Formats a session protocol for terminal display.
fn format_protocol(protocol: &SessionProtocol) -> String {
    match protocol {
        SessionProtocol::Tcp => "TCP".into(),
        SessionProtocol::Udp => "UDP".into(),
        SessionProtocol::Icmpv4 => "ICMPv4".into(),
        SessionProtocol::Icmpv6 => "ICMPv6".into(),
        SessionProtocol::Arp => "ARP".into(),
        SessionProtocol::Other(n) => format!("Other({})", n),
    }
}

/// Formats a session endpoint for terminal display.
///
/// Layer 4 endpoints are displayed as `ip:port`.
/// Layer 3 endpoints are displayed as IP addresses.
/// Layer 2 endpoints are displayed as MAC addresses.
fn format_endpoint(endpoint: &Endpoint) -> String {
    match endpoint {
        Endpoint::Layer4(e) => format!("{}:{}", e.ip, e.port),
        Endpoint::Layer3(e) => e.ip.to_string(),
        Endpoint::Layer2(e) => {
            let m = e.mac;
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                m[0], m[1], m[2], m[3], m[4], m[5]
            )
        }
    }
}

/// Converts a network session into a display row.
///
/// The function computes session statistics and formats the session key and
/// statistics into strings suitable for terminal output.
pub fn session_to_table_row(session: &NetworkSession) -> SessionTableRow {
    let stats = compute_session_stats(session);
    SessionTableRow {
        protocol: format_protocol(&session.key.protocol),
        endpoint_a: format_endpoint(&session.key.endpoint_a),
        endpoint_b: format_endpoint(&session.key.endpoint_b),
        packet_count: stats.packet_count,
        total_bytes: stats.total_bytes,
        duration: stats
            .duration
            .map(|d| format!("{:.6}", d.as_secs_f64()))
            .unwrap_or("-".into()),
        packets_a_to_b: stats.packets_a_to_b,
        bytes_a_to_b: stats.bytes_a_to_b,
        packets_b_to_a: stats.packets_b_to_a,
        bytes_b_to_a: stats.bytes_b_to_a,
        average_packet_size: format!("{:.1}", stats.average_packet_size),
    }
}

/// Displays all sessions associated with one source file.
///
/// If no session is found for the file, the function prints `No sessions.`
pub fn display_sessions_for_file(sessions: &[NetworkSession], source_file: &std::path::PathBuf) {
    let rows: Vec<SessionTableRow> = sessions
        .iter()
        .filter(|s| &s.source_file == source_file)
        .map(session_to_table_row)
        .collect();

    if rows.is_empty() {
        println!("  No sessions.");
        return;
    }
    println!("{}", Table::new(rows));
}
