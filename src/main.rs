mod cli;
mod error;
mod pcap;

use crate::pcap::{
    decoder::decode_packet,
    parser::{read_capture_files, summarize_captures},
    types::CaptureFile,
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
    for capture_file in &capture_files {
        for packet in &capture_file.packets {
            let decoded = decode_packet(packet);
            println!("\n----------------------\n");
            println!("{:?}", decoded.source_file);
            println!("{:?}", decoded.index);
            println!("{:?}", decoded.timestamp);
            println!("{:.6}", decoded.timestamp.as_secs_f64());
            println!("{:?}", decoded.captured_len);
            println!("{:?}", decoded.ethernet);
            println!("{:?}", decoded.network);
            println!("{:?}", decoded.transport);
            println!("\n----------------------\n");
        }
    }

    println!("{:?}", summarize_captures(&capture_files));
}
