// src/session/stats.rs
use crate::session::types::{NetworkSession, PacketDirection};
use std::path::PathBuf;
use std::time::Duration;

#[allow(dead_code)]
#[derive(Debug)]
pub struct SessionStats {
    pub packet_count: usize,
    pub total_bytes: usize,
    pub first_seen: Option<Duration>,
    pub last_seen: Option<Duration>,
    pub duration: Option<Duration>,
    pub average_packet_size: f64,
    pub packets_a_to_b: usize,
    pub packets_b_to_a: usize,
    pub bytes_a_to_b: usize,
    pub bytes_b_to_a: usize,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct SessionSummary {
    pub session_count: usize,
    pub total_packets: usize,
    pub total_bytes: usize,
    pub average_packets_per_session: f64,
    pub average_bytes_per_session: f64,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct FileSummary {
    pub source_file: PathBuf,
    pub summary: SessionSummary,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct GlobalSummary {
    pub file_count: usize,
    pub per_file: Vec<FileSummary>,
    pub total: SessionSummary,
}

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

/// Summarize a slice of sessions (can be all sessions or a per-file subset).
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

/// One summary per file + one global summary across everything.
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
