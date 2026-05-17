mod cli;
mod error;
mod output;
mod pcap;
mod session;

use crate::{
    output::display::{DisplayOptions, display_all_files},
    pcap::{
        decoder::decode_capture_files, discovery::InputDiscoveryConfig, metadata::DecodedFile,
        parser::read_capture_files, types::CaptureFile,
    },
    session::{builder::build_sessions, stats::compute_global_summary},
};

use clap::Parser;
use cli::Cli;
use std::path::PathBuf;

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
    let network_sessions = build_sessions(&decoded_files);

    let source_files: Vec<PathBuf> = decoded_files
        .iter()
        .map(|df| df.source_file.clone())
        .collect();

    let global = compute_global_summary(&network_sessions, &source_files);

    let opts = DisplayOptions {
        sessions: cli.sessions,
        packets: cli.packets,
        range: cli.range.as_ref().map(|r| (r[0], r[1])),
    };

    display_all_files(&decoded_files, &network_sessions, &global, &opts);
}
