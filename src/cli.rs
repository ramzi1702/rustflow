use clap::{CommandFactory, Parser, error::ErrorKind};
use std::path::PathBuf;

#[allow(clippy::empty_line_after_outer_attr)]
#[derive(Parser, Debug)]
#[command(version)]
#[command(author)]
#[command(about)]

pub struct Cli {
    /// One or more pcap files to analyze. Can be repeated: -f a.pcap -f b.pcap
    #[arg(short, long, value_name = "PCAP_FILE")]
    pub files: Vec<PathBuf>,

    /// A directory to scan for pcap files instead of specifying them individually
    #[arg(short, long, value_name = "PCAP_FOLDER")]
    pub directory: Option<PathBuf>,

    /// Show sessions table
    #[arg(short, long)]
    pub sessions: bool,

    /// Show packets table (all packets, or combined with --range)
    #[arg(short, long)]
    pub packets: bool,

    /// Restrict packet display to a range: --range FROM TO
    #[arg(short, long, value_names = ["FROM", "TO"], num_args = 2, requires = "packets")]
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
