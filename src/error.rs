//! Error types used by RustFlow.
//!
//! This module groups project-specific errors related to input discovery and
//! capture file reading.
//!
//! The current implementation mainly uses these errors for debugging and
//! user-facing messages. Future improvements should make more functions return
//! these errors instead of printing directly or panicking.
use std::path::PathBuf;

/// Errors that can occur while resolving CLI input paths.
///
/// These errors are used when validating file and directory inputs before
/// reading capture files.
#[derive(Debug)]
pub enum InputDiscoveryError {
    /// The provided path exists but is not a regular file.
    PathIsNotFile(),

    /// The provided directory does not exist or cannot be read.
    DirectoryDoesNotExist(),

    /// The provided file does not use a supported capture extension.
    ///
    /// Supported extensions are:
    /// - `.pcap`
    /// - `.pcapng`
    InvalidPcapExtension(),
}

/// Errors that can occur while reading capture files.
///
/// These errors are produced by the PCAP parser when it cannot detect,
/// open, or parse a capture file.
#[derive(Debug)]
pub enum PcapReadError {
    /// The capture file format is not supported.
    ///
    /// RustFlow currently supports:
    /// - `.pcap`
    /// - `.pcapng`
    UnsupportedFormat(),

    /// An error occurred while reading a packet from the given file.
    #[allow(dead_code)]
    PacketReadError(PathBuf),

    /// The capture file could not be initialized or appears empty/invalid.
    EmptyCapture(),
}
