mod cli;
mod pcap;
mod error;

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
    
    println!("{:?}", files);
}
