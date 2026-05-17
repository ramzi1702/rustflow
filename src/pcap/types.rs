use std::{path::PathBuf, time::Duration};

#[derive(Debug)]
pub struct RawPacket {
    pub source_file: PathBuf,
    pub index: usize,
    pub timestamp: Duration,
    pub captured_len: usize,
    pub data: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CaptureFormat {
    Pcap,
    PcapNg,
}
#[derive(Debug)]
pub struct CaptureFile {
    pub path: PathBuf,
    #[allow(dead_code)]
    pub format: CaptureFormat,
    pub packets: Vec<RawPacket>,
}
