use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug)]
#[allow(dead_code)]
pub struct RawPacket {
    pub source_file: PathBuf,
    pub index: usize,
    pub timestamp: Duration,
    pub captured_len: usize,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum CaptureFormat {
    Pcap,
    PcapNg,
}
#[derive(Debug)]
#[allow(dead_code)]
pub struct CaptureFile {
    pub path: PathBuf,
    pub format: CaptureFormat,
    pub packets: Vec<RawPacket>,
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct CaptureReadSummary {
    pub file_count: usize,
    pub packet_count: usize,
    pub total_captured_bytes: usize,
}
