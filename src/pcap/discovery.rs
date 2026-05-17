//! Input discovery for capture files.
//!
//! This module validates user-provided input paths and resolves them into a
//! list of `.pcap` and `.pcapng` files.
//!
//! Inputs can come either from explicit file paths or from a directory.
use crate::error::InputDiscoveryError as e;
use std::{fs, io, path::PathBuf};

/// Configuration used to discover capture files from CLI input.
///
/// The user can provide either:
/// - one or more files
/// - a directory containing capture files
#[derive(Debug)]
pub struct InputDiscoveryConfig {
    /// Explicit capture files provided by the user.
    pub files: Vec<PathBuf>,

    /// Optional directory to scan for capture files.
    pub directory: Option<PathBuf>,
}

/// Creates a new input discovery configuration.
impl InputDiscoveryConfig {
    pub fn new(files: Vec<PathBuf>, directory: Option<PathBuf>) -> Self {
        Self { files, directory }
    }
}
impl InputDiscoveryConfig {
    /// Validates explicitly provided capture files.
    ///
    /// The function keeps only files with a supported extension:
    /// - `.pcap`
    /// - `.pcapng`
    ///
    /// Invalid paths and unsupported files are reported to stderr and ignored.
    ///
    /// # Returns
    ///
    /// A list of valid capture file paths.
    pub fn validate_pcap_file(self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = Vec::new();
        for file in self.files {
            if !file.is_file() {
                eprintln!("{:?}", e::PathIsNotFile());
                continue;
            }
            match file.extension().and_then(|e| e.to_str()) {
                Some("pcap") => files.push(file),
                Some("pcapng") => files.push(file),
                Some(_) | None => eprintln!("{:?}", e::InvalidPcapExtension()),
            }
        }
        files
    }
}

impl InputDiscoveryConfig {
    /// Scans the configured directory and returns valid capture files.
    ///
    /// The function reads the directory, keeps only regular files, and filters
    /// files by extension.
    ///
    /// Supported extensions:
    /// - `.pcap`
    /// - `.pcapng`
    ///
    /// # Returns
    ///
    /// A list of valid capture file paths found in the directory.
    ///
    /// # Panics
    ///
    /// This function currently panics if `directory` is `None`, because it calls
    /// `self.directory.as_ref().unwrap()`.
    ///
    /// In the current application flow, the CLI validation prevents this situation,
    /// but this should eventually be replaced by explicit error handling.
    pub fn validate_directory(self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = Vec::new();

        let entries = match fs::read_dir(self.directory.as_ref().unwrap()) {
            Ok(entries) => entries,
            Err(_err) => {
                eprintln!("{:?}", e::DirectoryDoesNotExist());
                return files;
            }
        };

        for entry in entries {
            let file = match entry {
                Ok(e) => e.path(),
                Err(_err) => {
                    eprintln!("{:?}", io::Error::from(io::ErrorKind::NotFound));
                    continue;
                }
            };

            if !file.is_file() {
                eprintln!("{:?}", e::PathIsNotFile());
                continue;
            }

            match file.extension().and_then(|e| e.to_str()) {
                Some("pcap") => files.push(file),
                Some("pcapng") => files.push(file),
                Some(_) | None => eprintln!("{:?}", e::InvalidPcapExtension()),
            }
        }
        files
    }
}
