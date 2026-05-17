//! Session statistics.
//!
//! This module computes statistics from grouped network sessions.
//!
//! Statistics are computed at two levels:
//! - per session, using [`SessionStats`];
//! - per file and globally, using [`GlobalSummary`].
use crate::session::types::{NetworkSession, PacketDirection};

use std::{path::PathBuf, time::Duration};
/// Statistics computed for one network session.
#[allow(dead_code)]
#[derive(Debug)]
pub struct SessionStats {
    /// Number of packets in the session.
    pub packet_count: usize,

    /// Total captured bytes in the session.
    pub total_bytes: usize,

    /// Timestamp of the first packet in the session.
    pub first_seen: Option<Duration>,

    /// Timestamp of the last packet in the session.
    pub last_seen: Option<Duration>,

    /// Duration between the first and last packet.
    pub duration: Option<Duration>,

    /// Average captured packet size in bytes.
    pub average_packet_size: f64,

    /// Number of packets sent from endpoint A to endpoint B.
    pub packets_a_to_b: usize,

    /// Number of packets sent from endpoint B to endpoint A.
    pub packets_b_to_a: usize,

    /// Captured bytes sent from endpoint A to endpoint B.
    pub bytes_a_to_b: usize,

    /// Captured bytes sent from endpoint B to endpoint A.
    pub bytes_b_to_a: usize,
}

/// Aggregated session summary.
///
/// This structure is used for both per-file summaries and the global summary.
#[allow(dead_code)]
#[derive(Debug)]
pub struct SessionSummary {
    /// Number of sessions.
    pub session_count: usize,

    /// Total number of packets across the sessions.
    pub total_packets: usize,

    /// Total captured bytes across the sessions.
    pub total_bytes: usize,

    /// Average number of packets per session.
    pub average_packets_per_session: f64,

    /// Average number of captured bytes per session.
    pub average_bytes_per_session: f64,
}

/// Session summary for one capture file.
#[allow(dead_code)]
#[derive(Debug)]
pub struct FileSummary {
    /// Source capture file.
    pub source_file: PathBuf,

    /// Aggregated session summary for this file.
    pub summary: SessionSummary,
}

/// Global session summary for all analyzed files.
#[allow(dead_code)]
#[derive(Debug)]
pub struct GlobalSummary {
    /// Number of capture files included in the analysis.
    pub file_count: usize,

    /// Per-file session summaries.
    pub per_file: Vec<FileSummary>,

    /// Aggregated summary across all files.
    pub total: SessionSummary,
}

/// Computes detailed statistics for one network session.
///
/// The function counts packets, bytes, packet directions, and computes the
/// session duration and average packet size.
pub fn compute_session_stats(session: &NetworkSession) -> SessionStats {
    let mut total_bytes = 0;
    let mut packets_a_to_b = 0;
    let mut packets_b_to_a = 0;
    let mut bytes_a_to_b = 0;
    let mut bytes_b_to_a = 0;
    let mut first_seen: Option<Duration> = None;
    let mut last_seen: Option<Duration> = None;

    for pkt in &session.packets {
        total_bytes += pkt.captured_len;
        match pkt.direction {
            PacketDirection::AToB => {
                packets_a_to_b += 1;
                bytes_a_to_b += pkt.captured_len;
            }
            PacketDirection::BToA => {
                packets_b_to_a += 1;
                bytes_b_to_a += pkt.captured_len;
            }
        }
        first_seen = Some(first_seen.map_or(pkt.timestamp, |p| p.min(pkt.timestamp)));
        last_seen = Some(last_seen.map_or(pkt.timestamp, |p| p.max(pkt.timestamp)));
    }

    let packet_count = session.packets.len();
    let duration = match (first_seen, last_seen) {
        (Some(first), Some(last)) => last.checked_sub(first),
        _ => None,
    };

    SessionStats {
        packet_count,
        total_bytes,
        first_seen,
        last_seen,
        duration,
        average_packet_size: if packet_count == 0 {
            0.0
        } else {
            total_bytes as f64 / packet_count as f64
        },
        packets_a_to_b,
        packets_b_to_a,
        bytes_a_to_b,
        bytes_b_to_a,
    }
}

/// Computes an aggregated summary from a slice of sessions.
///
/// This helper is used internally for both per-file summaries and the global
/// summary.
fn summarize(sessions: &[&NetworkSession]) -> SessionSummary {
    let session_count = sessions.len();
    let total_packets: usize = sessions.iter().map(|s| s.packets.len()).sum();
    let total_bytes: usize = sessions
        .iter()
        .flat_map(|s| s.packets.iter())
        .map(|p| p.captured_len)
        .sum();

    SessionSummary {
        session_count,
        total_packets,
        total_bytes,
        average_packets_per_session: if session_count == 0 {
            0.0
        } else {
            total_packets as f64 / session_count as f64
        },
        average_bytes_per_session: if session_count == 0 {
            0.0
        } else {
            total_bytes as f64 / session_count as f64
        },
    }
}

/// Computes one summary per capture file and one global summary.
///
/// The function receives all sessions and the list of source files. It groups
/// sessions by their source file, computes a per-file summary, then computes a
/// global summary across all sessions.
///
/// # Parameters
///
/// - `sessions`: all network sessions built from decoded packets.
/// - `source_files`: capture files included in the analysis.
///
/// # Returns
///
/// A [`GlobalSummary`] containing per-file and global statistics.
pub fn compute_global_summary(
    sessions: &[NetworkSession],
    source_files: &[PathBuf],
) -> GlobalSummary {
    let per_file = source_files
        .iter()
        .map(|file| {
            let file_sessions: Vec<&NetworkSession> =
                sessions.iter().filter(|s| &s.source_file == file).collect();
            FileSummary {
                source_file: file.clone(),
                summary: summarize(&file_sessions),
            }
        })
        .collect();

    let all: Vec<&NetworkSession> = sessions.iter().collect();
    GlobalSummary {
        file_count: source_files.len(),
        per_file,
        total: summarize(&all),
    }
}
