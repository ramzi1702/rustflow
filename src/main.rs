mod cli;
mod pcap;
mod error;

use clap::Parser;
use cli::Cli;
use pcap::discovery::InputDiscoveryConfig;
use crate::pcap::{parser::{read_capture_files, summarize_captures}, types::CaptureFile};

fn main() {
    let cli = Cli::parse().validate_or_exit();
    let config = InputDiscoveryConfig::new(cli.files, cli.directory);
    let files = if config.files.is_empty() {
        config.validate_directory()
    } else {
        config.validate_pcap_file()
    };
    let capture_files:Vec<CaptureFile> = read_capture_files(files).unwrap();
    println!("{:?}",summarize_captures(capture_files));
}
