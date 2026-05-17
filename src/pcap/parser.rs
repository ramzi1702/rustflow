//! Capture file parser.
//!
//! This module reads `.pcap` and `.pcapng` files and converts them into
//! internal [`CaptureFile`] and [`RawPacket`] structures.
//!
//! It does not decode protocols. Packet decoding is handled later by the
//! `decoder` module.

use crate::{
    error::PcapReadError,
    pcap::types::{CaptureFile, CaptureFormat, RawPacket},
};
use pcap_file::{
    pcap::PcapReader,
    pcapng::{PcapNgReader, blocks::Block},
};

use std::{
    fs::File,
    path::{Path, PathBuf},
    time::Duration,
};
/// Detects the capture format from a file extension.
///
/// Supported extensions:
/// - `.pcap`
/// - `.pcapng`
///
/// # Errors
///
/// Returns [`PcapReadError::UnsupportedFormat`] if the file extension is not
/// supported or if the file has no extension.
pub fn detect_capture_format(file: &Path) -> Result<CaptureFormat, PcapReadError> {
    match file.extension().and_then(|e| e.to_str()) {
        Some("pcap") => Ok(CaptureFormat::Pcap),
        Some("pcapng") => Ok(CaptureFormat::PcapNg),
        Some(_) | None => Err(PcapReadError::UnsupportedFormat()),
    }
}

/// Reads all raw packets from one capture file.
///
/// The function supports both classic PCAP and PCAPNG formats. It stores each
/// packet as a [`RawPacket`] and normalizes timestamps so that the first packet
/// starts at `0s`.
///
/// # Errors
///
/// Returns a [`PcapReadError`] if the capture cannot be read or if a packet
/// cannot be parsed.
///
/// # Panics
///
/// This function currently panics if the file cannot be opened because it uses
/// `File::open(...).unwrap()`.
///
/// This should be improved later by returning a proper error instead.
pub fn parse_packets(
    file: &PathBuf,
    format: &CaptureFormat,
) -> Result<Vec<RawPacket>, PcapReadError> {
    let file_e = file.clone();
    let handle = File::open(file).unwrap();
    let mut packets = Vec::<RawPacket>::new();

    if *format == CaptureFormat::Pcap {
        let mut reader = PcapReader::new(handle).map_err(|_| PcapReadError::EmptyCapture())?;
        let mut index = 0;
        let mut first_ts: Option<Duration> = None;
        while let Some(pkt) = reader.next_packet() {
            let pkt = pkt.map_err(|_| PcapReadError::PacketReadError(file_e.clone()))?;
            let abs_ts = pkt.timestamp;
            let first_ts = first_ts.get_or_insert(abs_ts);
            let relative_ts = abs_ts - *first_ts; // ← 0.000000 for packet 0

            packets.push(RawPacket {
                source_file: file.clone(),
                index,
                timestamp: relative_ts,
                captured_len: pkt.data.len(),
                data: pkt.data.into_owned(),
            });
            index += 1;
        }
    } else {
        let mut reader = PcapNgReader::new(handle).map_err(|_| PcapReadError::EmptyCapture())?;
        let mut index = 0;
        let mut first_ts: Option<Duration> = None;
        while let Some(block) = reader.next_block() {
            let block = block.map_err(|_| PcapReadError::PacketReadError(file_e.clone()))?;
            if let Block::EnhancedPacket(epb) = block {
                let abs_ts = epb.timestamp;
                let first_ts = first_ts.get_or_insert(abs_ts);
                let relative_ts = abs_ts - *first_ts; // ← 0.000000 for packet 0
                packets.push(RawPacket {
                    source_file: file.clone(),
                    index,
                    timestamp: relative_ts,
                    captured_len: epb.data.len(),
                    data: epb.data.into_owned(),
                });
                index += 1;
            }
        }
    }

    Ok(packets)
}
/// Reads one capture file and returns its raw packets.
///
/// This function detects the capture format, parses the file, and returns a
/// [`CaptureFile`] containing all extracted raw packets.
///
/// # Errors
///
/// Returns a [`PcapReadError`] if the format is unsupported or if packet reading
/// fails.
pub fn read_capture_file(file: PathBuf) -> Result<CaptureFile, PcapReadError> {
    let capture_file = CaptureFile {
        format: detect_capture_format(&file)?,
        packets: parse_packets(&file, &detect_capture_format(&file)?)?,
        path: file,
    };
    Ok(capture_file)
}
pub fn read_capture_files(files: Vec<PathBuf>) -> Result<Vec<CaptureFile>, PcapReadError> {
    let mut capture_files = Vec::<CaptureFile>::new();
    for file in files {
        capture_files.push(read_capture_file(file)?);
    }

    Ok(capture_files)
}
