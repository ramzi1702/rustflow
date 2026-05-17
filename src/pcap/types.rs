//! Raw capture data types.
//!
//! This module defines the internal structures used just after reading
//! packets from `.pcap` or `.pcapng` files.
//!
//! At this stage, packets are not decoded yet. They only contain raw bytes,
//! timestamps, lengths, and the source capture file.
use std::{path::PathBuf, time::Duration};

/// Represents one raw packet extracted from a capture file.
///
/// A `RawPacket` stores the packet bytes exactly as they were read from the
/// capture, together with minimal metadata such as the packet index, timestamp,
/// and captured length.
///
/// Protocol information such as IP addresses, ports, or TCP flags is not stored
/// here. That information is extracted later by the decoder.
#[derive(Debug)]
pub struct RawPacket {
    /// Path of the capture file this packet comes from.
    pub source_file: PathBuf,

    /// Packet index inside the source capture file.
    ///
    /// The first packet has index `0`.
    pub index: usize,

    /// Timestamp relative to the first packet of the capture file.
    ///
    /// The first packet starts at `0s`.
    pub timestamp: Duration,

    /// Number of bytes captured for this packet.
    pub captured_len: usize,

    /// Raw packet bytes.
    pub data: Vec<u8>,
}
/// Supported capture file formats.
#[derive(Debug, PartialEq, Eq)]
pub enum CaptureFormat {
    /// Classic `.pcap` capture file.
    Pcap,

    /// `.pcapng` capture file.
    PcapNg,
}
/// Represents a capture file after it has been read.
///
/// A `CaptureFile` contains the source path, the detected capture format,
/// and all raw packets extracted from the file.
#[derive(Debug)]
pub struct CaptureFile {
    /// Path to the capture file.
    pub path: PathBuf,

    /// Detected file format.
    #[allow(dead_code)]
    pub format: CaptureFormat,

    /// Raw packets read from the file.
    pub packets: Vec<RawPacket>,
}
