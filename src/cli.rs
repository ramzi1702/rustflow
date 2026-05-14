
use std::path::PathBuf;

use clap::Parser;

#[derive(Parser,Debug)]
#[command(version)]
#[command(author)]
#[command(about, long_about= None)]

pub struct Cli {

    #[arg(short, long, value_name = "PCAP_FILE")]
    file:Option<PathBuf>,

    #[arg(short, long, value_name = "PCAP_FOLDER")]
    directory:Option<PathBuf>
}
