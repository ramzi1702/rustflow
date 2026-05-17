use crate::session::stats::{GlobalSummary, compute_session_stats};
use crate::session::types::{NetworkSession, SessionProtocol};

pub fn display_global_summary(global: &GlobalSummary) {
    for file_summary in &global.per_file {
        println!("\n{}", file_summary.source_file.display());
        println!(
            "  sessions         : {}",
            file_summary.summary.session_count
        );
        println!(
            "  packets          : {}",
            file_summary.summary.total_packets
        );
        println!("  bytes            : {}", file_summary.summary.total_bytes);
        println!(
            "  avg pkt/session  : {:.1}",
            file_summary.summary.average_packets_per_session
        );
        println!(
            "  avg B/session    : {:.1}",
            file_summary.summary.average_bytes_per_session
        );
    }

    println!("\n── Global ──────────────────────────────");
    println!("  files            : {}", global.file_count);
    println!("  sessions         : {}", global.total.session_count);
    println!("  packets          : {}", global.total.total_packets);
    println!("  bytes            : {}", global.total.total_bytes);
    println!(
        "  avg pkt/session  : {:.1}",
        global.total.average_packets_per_session
    );
    println!(
        "  avg B/session    : {:.1}",
        global.total.average_bytes_per_session
    );
}

pub fn display_session_detail(sessions: &[NetworkSession]) {
    for session in sessions {
        let stats = compute_session_stats(session);
        let proto = match &session.key.protocol {
            SessionProtocol::Tcp => "TCP",
            SessionProtocol::Udp => "UDP",
            SessionProtocol::Icmpv4 => "ICMPv4",
            SessionProtocol::Icmpv6 => "ICMPv6",
            SessionProtocol::Arp => "ARP",
            SessionProtocol::Other(_) => "Other",
        };
        println!(
            "[{}] {:?} ↔ {:?}  pkts={} bytes={} duration={:.6}s  A→B: {}/{} B→A: {}/{}",
            proto,
            session.key.endpoint_a,
            session.key.endpoint_b,
            stats.packet_count,
            stats.total_bytes,
            stats.duration.map(|d| d.as_secs_f64()).unwrap_or(0.0),
            stats.packets_a_to_b,
            stats.bytes_a_to_b,
            stats.packets_b_to_a,
            stats.bytes_b_to_a,
        );
    }
}
