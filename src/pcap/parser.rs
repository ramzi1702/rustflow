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
    pcapng::{
        PcapNgReader,
        blocks::{Block, interface_description::InterfaceDescriptionOption},
    },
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
        // Timestamp resolution of each interface, in interface-id order.
        let mut resolutions: Vec<u8> = Vec::new();
        while let Some(block) = reader.next_block() {
            let block = block.map_err(|_| PcapReadError::PacketReadError(file_e.clone()))?;
            if let Block::InterfaceDescription(idb) = &block {
                let tsresol = idb
                    .options
                    .iter()
                    .find_map(|opt| match opt {
                        InterfaceDescriptionOption::IfTsResol(r) => Some(*r),
                        _ => None,
                    })
                    .unwrap_or(DEFAULT_PCAPNG_TSRESOL);
                resolutions.push(tsresol);
            }
            if let Block::EnhancedPacket(epb) = block {
                let tsresol = resolutions
                    .get(epb.interface_id as usize)
                    .copied()
                    .unwrap_or(DEFAULT_PCAPNG_TSRESOL);
                let abs_ts = pcapng_timestamp(epb.timestamp, tsresol);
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

/// Default pcapng timestamp resolution (`if_tsresol` absent): 10^-6 s.
const DEFAULT_PCAPNG_TSRESOL: u8 = 6;

/// Converts a pcapng Enhanced Packet Block timestamp to a real duration.
///
/// `pcap-file` 2.0 returns the raw 64-bit timestamp as if it were in
/// nanoseconds, whatever the interface's `if_tsresol` says. The raw value is
/// recovered and scaled with the interface resolution: `10^-n` seconds when
/// the most significant bit of `tsresol` is 0, `2^-n` seconds otherwise.
fn pcapng_timestamp(raw: Duration, tsresol: u8) -> Duration {
    let units = raw.as_nanos();
    let n = u32::from(tsresol & 0x7f);
    let units_per_second: u128 = if tsresol & 0x80 == 0 {
        10u128.saturating_pow(n)
    } else {
        2u128.saturating_pow(n)
    };
    let secs = units / units_per_second;
    let nanos = (units % units_per_second) * 1_000_000_000 / units_per_second;
    Duration::new(secs as u64, nanos as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcapng_default_resolution_is_microseconds() {
        // Raw value 1_500_000 units at 10^-6 s = 1.5 s.
        let ts = pcapng_timestamp(Duration::from_nanos(1_500_000), 6);
        assert_eq!(ts, Duration::from_millis(1500));
    }

    #[test]
    fn pcapng_nanosecond_resolution_is_unchanged() {
        let raw = Duration::from_nanos(1_234_567_891);
        assert_eq!(pcapng_timestamp(raw, 9), raw);
    }

    #[test]
    fn pcapng_power_of_two_resolution() {
        // 2^-10 s units: 1024 units = 1 s.
        assert_eq!(
            pcapng_timestamp(Duration::from_nanos(1024), 0x80 | 10),
            Duration::from_secs(1)
        );
    }

    #[test]
    fn detects_format_from_extension() {
        assert_eq!(
            detect_capture_format(Path::new("a.pcap")).unwrap(),
            CaptureFormat::Pcap
        );
        assert_eq!(
            detect_capture_format(Path::new("a.pcapng")).unwrap(),
            CaptureFormat::PcapNg
        );
        assert!(detect_capture_format(Path::new("a.txt")).is_err());
    }
}
