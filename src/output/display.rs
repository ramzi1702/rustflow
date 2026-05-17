//! High-level display orchestration.
//!
//! This module coordinates all terminal output.
//!
//! It decides, based on [`DisplayOptions`], whether to display session tables,
//! packet tables, packet ranges, per-file summaries, and the global summary.
use crate::{
    output::{
        packet_tables::{display_all_for_file, display_range_for_file},
        session_table::display_sessions_for_file,
    },
    pcap::metadata::DecodedFile,
    session::{stats::GlobalSummary, types::NetworkSession},
};

/// User-selected display options.
///
/// This structure is built from CLI arguments and controls which output
/// sections are printed.
pub struct DisplayOptions {
    /// Whether to display the session table.
    pub sessions: bool,

    /// Whether to display the packet table.
    pub packets: bool,

    /// Optional inclusive packet index range.
    ///
    /// When present, packet display is restricted to this range.
    pub range: Option<(usize, usize)>,
}

/// Displays all selected output sections for all analyzed files.
///
/// For each decoded file, this function can display:
/// - the session table;
/// - the packet table;
/// - the per-file summary.
///
/// At the end, it always displays the global summary.
///
/// # Parameters
///
/// - `decoded_files`: decoded packet metadata grouped by file.
/// - `network_sessions`: sessions built from decoded packets.
/// - `global`: per-file and global session summary.
/// - `opts`: user-selected display options.
pub fn display_all_files(
    decoded_files: &[DecodedFile],
    network_sessions: &[NetworkSession],
    global: &GlobalSummary,
    opts: &DisplayOptions,
) {
    for df in decoded_files {
        println!("\n── {} ──", df.source_file.display());

        if opts.sessions {
            println!();
            display_sessions_for_file(network_sessions, &df.source_file);
        }

        if opts.packets {
            println!();
            match opts.range {
                Some((from, to)) => {
                    display_range_for_file(decoded_files, &df.source_file, from, to)
                }
                None => display_all_for_file(decoded_files, &df.source_file),
            }
        }

        if let Some(fs) = global
            .per_file
            .iter()
            .find(|fs| fs.source_file == df.source_file)
        {
            println!();
            println!("  sessions        : {}", fs.summary.session_count);
            println!("  packets         : {}", fs.summary.total_packets);
            println!("  bytes           : {}", fs.summary.total_bytes);
            println!(
                "  avg pkt/session : {:.1}",
                fs.summary.average_packets_per_session
            );
            println!(
                "  avg B/session   : {:.1}",
                fs.summary.average_bytes_per_session
            );
        }
    }

    println!("\n── Global ──────────────────────────────");
    println!("  files           : {}", global.file_count);
    println!("  sessions        : {}", global.total.session_count);
    println!("  packets         : {}", global.total.total_packets);
    println!("  bytes           : {}", global.total.total_bytes);
    println!(
        "  avg pkt/session : {:.1}",
        global.total.average_packets_per_session
    );
    println!(
        "  avg B/session   : {:.1}",
        global.total.average_bytes_per_session
    );
}
