mod cli;
mod error;
mod output;
mod pcap;

use crate::{
    output::table::{display_all, display_range},
    pcap::{
        decoder::decode_capture_files,
        metadata::DecodedFile,
        parser::{read_capture_files, summarize_captures},
        types::CaptureFile,
    },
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
    println!("{:?}", summarize_captures(&capture_files));
}
