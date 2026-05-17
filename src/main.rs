mod cli;
mod error;
mod output;
mod pcap;
mod session;
use std::path::PathBuf;

use crate::{
    output::{
        summary::{display_global_summary, display_session_detail},
        table::{display_all, display_range},
    },
    pcap::{
        decoder::decode_capture_files, metadata::DecodedFile, parser::read_capture_files,
        types::CaptureFile,
    },
    session::{builder::build_sessions, stats::compute_global_summary},
};
use clap::Parser;
use cli::Cli;
use pcap::discovery::InputDiscoveryConfig;

fn main() {
    let cli = Cli::parse().validate_or_exit();
    let config = InputDiscoveryConfig::new(cli.files, cli.directory);
    let files = if config.files.is_empty() {
        config.validate_directory()
    } else {
        config.validate_pcap_file()
    };
    let capture_files: Vec<CaptureFile> = read_capture_files(files).unwrap();
    let decoded_files: Vec<DecodedFile> = decode_capture_files(&capture_files);
    if cli.all {
        display_all(&decoded_files);
    } else if let Some(range) = cli.range {
        display_range(&decoded_files, range[0], range[1]);
    }
    let network_sessions = build_sessions(&decoded_files);

    if cli.sessions {
        display_session_detail(&network_sessions);
    }
    let source_files: Vec<PathBuf> = decoded_files
        .iter()
        .map(|df| df.source_file.clone())
        .collect();
    let global = compute_global_summary(&network_sessions, &source_files);
    display_global_summary(&global);
}
