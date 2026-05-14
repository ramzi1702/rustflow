mod cli;
mod pcap;
mod error;

use clap::Parser;
use cli::Cli;
use pcap::types::InputDiscoveryConfig;

#[allow(warnings)]
fn testing() {
    
    let cli = Cli::parse().validate_or_exit();
    println!("{:?}",cli);

    let files = cli.files;
    println!("files : {:?}",files);
}

fn main() {
    // Parsing the arguments
    let cli = Cli::parse().validate_or_exit();
    println!("{:?}",cli);
    let config = InputDiscoveryConfig::new(cli.files, cli.directory);
    println!("{:?}",config);
    let pcap_files = config.validate_pcap_file();
    println!("{:?}",pcap_files);
}
