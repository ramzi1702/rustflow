use std::path::PathBuf;

#[derive(Debug)]
pub enum InputDiscoveryError {
    PathIsNotFile( ),
    DirectoryDoesNotExist( ),
    InvalidPcapExtension( ),
}
#[derive(Debug)]
pub enum PcapReadError {
    UnsupportedFormat(),
    #[allow(dead_code)]
    PacketReadError(PathBuf),
    EmptyCapture(),
}
