use clap::{Parser, CommandFactory, error::ErrorKind};
use std::path::PathBuf;

#[derive(Parser,Debug)]
#[command(version)]
#[command(author)]
#[command(about, long_about= None)]

pub struct Cli {

    #[arg(short, long, value_name = "PCAP_FILE")]
    pub files: Vec<PathBuf>,

    #[arg(short, long, value_name = "PCAP_FOLDER")]
    pub directory:Option<PathBuf>,

    #[arg(short, long)]
    pub verbose: bool,
}

impl Cli {
    /// Validates that at least one file or a directory is provided.
    /// If validation fails, prints an error message and exits.
    /// On success, returns self.
    pub fn validate_or_exit(self) -> Self {
        // Check if both are empty
        if self.files.is_empty() && self.directory.is_none() {
            let mut cmd = Cli::command();
            let err = clap::Error::raw(
                ErrorKind::MissingRequiredArgument,
                "You must provide at least one --file or a --directory\n",
            ).with_cmd(&mut cmd);
            let _ = err.print();
            std::process::exit(err.exit_code());
        }

        // All good
        self
    }
}

