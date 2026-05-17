//! Command-line interface definition.
//!
//! This module defines the arguments accepted by RustFlow.
//!
//! The CLI allows the user to:
//! - provide one or more `.pcap` / `.pcapng` files;
//! - provide a directory containing capture files;
//! - choose whether to display packet tables, session tables, or both;
//! - restrict packet display to a specific index range.
//!
//! Argument parsing is handled by `clap`.

use clap::{CommandFactory, Parser, error::ErrorKind};
use std::path::PathBuf;

/// Command-line arguments accepted by RustFlow.
///
/// This structure is parsed automatically by `clap`.
///
/// # Examples
///
/// Analyze one file and display sessions:
///
/// ```text
/// rustflow -f data/http.pcap --sessions
/// ```
///
/// Analyze one file and display packets:
///
/// ```text
/// rustflow -f data/http.pcap --packets
/// ```
///
/// Analyze packets in a range:
///
/// ```text
/// rustflow -f data/http.pcap --packets --range 0 10
/// ```
///
/// Analyze all capture files in a directory:
///
/// ```text
/// rustflow -d data --sessions
/// ```
#[derive(Parser, Debug)]
#[command(version)]
#[command(author)]
#[command(about)]
pub struct Cli {
    /// One or more PCAP files to analyze.
    ///
    /// This option can be repeated:
    ///
    /// ```text
    /// rustflow -f a.pcap -f b.pcapng
    /// ```
    #[arg(short, long, value_name = "PCAP_FILE")]
    pub files: Vec<PathBuf>,

    /// Directory to scan for PCAP files.
    ///
    /// The directory is scanned for files ending in `.pcap` or `.pcapng`.
    #[arg(short, long, value_name = "PCAP_FOLDER")]
    pub directory: Option<PathBuf>,

    /// Display the network session table.
    #[arg(short, long)]
    pub sessions: bool,

    /// Display the decoded packet table.
    ///
    /// When combined with [`Cli::range`], only packets inside the selected range
    /// are displayed.
    #[arg(short, long)]
    pub packets: bool,

    /// Restrict packet display to an inclusive packet index range.
    ///
    /// This option requires `--packets`.
    ///
    /// Example:
    ///
    /// ```text
    /// rustflow -f data/http.pcap --packets --range 0 10
    /// ```
    #[arg(short, long, value_names = ["FROM", "TO"], num_args = 2, requires = "packets")]
    pub range: Option<Vec<usize>>,
}

impl Cli {
    /// Validates semantic CLI constraints and exits on invalid input.
    ///
    /// `clap` validates argument syntax automatically, but this method checks
    /// project-specific constraints:
    ///
    /// - at least one input source must be provided;
    /// - files and directory input cannot be used at the same time.
    ///
    /// If validation fails, the method prints the generated help message and a
    /// custom error message, then exits the process with the appropriate clap
    /// exit code.
    ///
    /// # Returns
    ///
    /// Returns `self` unchanged when the CLI arguments are valid.
    ///
    /// # Exits
    ///
    /// This function terminates the process with `std::process::exit` when
    /// validation fails.
    pub fn validate_or_exit(self) -> Self {
        // Check if both are empty
        if self.files.is_empty() && self.directory.is_none() {
            let mut cmd = Cli::command();
            let _ = cmd.print_help(); // prints to stdout by default, but you can redirect
            let err = clap::Error::raw(
                ErrorKind::MissingRequiredArgument,
                "You must provide at least one --file(s) or a --directory\n",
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
                "You must provide either --files or --directory, not both!\n",
            )
            .with_cmd(&cmd);
            let _ = err.print();
            std::process::exit(err.exit_code());
        }

        // All good
        self
    }
}
