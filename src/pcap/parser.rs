use crate::error::PcapReadError;
use crate::pcap::types::{CaptureFile, CaptureFormat, CaptureReadSummary, RawPacket};
use pcap_file::pcap::PcapReader;
use pcap_file::pcapng::{PcapNgReader, blocks::Block};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;
pub fn detect_capture_format(file: &Path) -> Result<CaptureFormat, PcapReadError> {
    match file.extension().and_then(|e| e.to_str()) {
        Some("pcap") => Ok(CaptureFormat::Pcap),
        Some("pcapng") => Ok(CaptureFormat::PcapNg),
        Some(_) | None => Err(PcapReadError::UnsupportedFormat()),
    }
}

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

pub fn summarize_captures(capture_files: &Vec<CaptureFile>) -> CaptureReadSummary {
    let mut file_count = 0;
    let mut packet_count = 0;
    let mut total_captured_bytes = 0;
    for capture_file in capture_files {
        file_count += 1;
        for packet in &capture_file.packets {
            packet_count += 1;
            total_captured_bytes += packet.captured_len;
        }
    }
    CaptureReadSummary {
        file_count,
        packet_count,
        total_captured_bytes,
    }
}
