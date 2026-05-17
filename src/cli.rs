use clap::{CommandFactory, Parser, error::ErrorKind};
use std::path::PathBuf;

#[allow(clippy::empty_line_after_outer_attr)]
#[derive(Parser, Debug)]
#[command(version)]
#[command(author)]
#[command(about)]

pub struct Cli {
    #[arg(short, long, value_name = "PCAP_FILE")]
    pub files: Vec<PathBuf>,

    #[arg(short, long, value_name = "PCAP_FOLDER")]
    pub directory: Option<PathBuf>,

    #[arg(short, long)]
    pub verbose: bool,

    /// Print per-session detail
    #[arg(short, long)]
    pub sessions: bool,

    /// Display all packets in a table
    #[arg(short, long, conflicts_with = "range")]
    pub all: bool,

    /// Display packets in range: --range FROM TO  (e.g. --range 2 10)
    #[arg(short, long, value_names = ["FROM", "TO"], num_args = 2)]
    pub range: Option<Vec<usize>>,
}

impl Cli {
    /// Validates that at least one file or a directory is provided.
    /// If validation fails, prints an error message and exits.
    /// On success, returns self.
    pub fn validate_or_exit(self) -> Self {
        // Check if both are empty
        if self.files.is_empty() && self.directory.is_none() {
            let mut cmd = Cli::command();
            let _ = cmd.print_help(); // prints to stdout by default, but you can redirect
            let err = clap::Error::raw(
                ErrorKind::MissingRequiredArgument,
                "You must provide at least one --file or a --directory\n",
            )
            .with_cmd(&cmd);
            let _ = err.print();
            std::process::exit(err.exit_code());
        }
        if !self.files.is_empty() && self.directory.is_some() {
            let mut cmd = Cli::command();
            let _ = cmd.print_help(); // prints to stdout by default, but you can redirect
            let err = clap::Error::raw(
                ErrorKind::TooManyValues,
                "You must provide either one --file(at least) or a --directory, not both!\n",
            )
            .with_cmd(&cmd);
            let _ = err.print();
            std::process::exit(err.exit_code());
        }

        // All good
        self
    }
}
