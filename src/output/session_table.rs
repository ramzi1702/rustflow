use crate::session::{
    stats::compute_session_stats,
    types::{Endpoint, NetworkSession, SessionProtocol},
};
use tabled::{Table, Tabled};

#[derive(Tabled)]
pub struct SessionTableRow {
    #[tabled(rename = "Protocol")]
    pub protocol: String,
    #[tabled(rename = "Endpoint A")]
    pub endpoint_a: String,
    #[tabled(rename = "Endpoint B")]
    pub endpoint_b: String,
    #[tabled(rename = "Pkts")]
    pub packet_count: usize,
    #[tabled(rename = "Bytes")]
    pub total_bytes: usize,
    #[tabled(rename = "Duration (s)")]
    pub duration: String,
    #[tabled(rename = "A→B Pkts")]
    pub packets_a_to_b: usize,
    #[tabled(rename = "A→B Bytes")]
    pub bytes_a_to_b: usize,
    #[tabled(rename = "B→A Pkts")]
    pub packets_b_to_a: usize,
    #[tabled(rename = "B→A Bytes")]
    pub bytes_b_to_a: usize,
    #[tabled(rename = "Avg Pkt Size")]
    pub average_packet_size: String,
}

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
