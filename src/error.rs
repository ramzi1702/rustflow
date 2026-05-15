use std::path::PathBuf;
#[derive(Debug)]
pub enum InputDiscoveryError {
    FileDoesNotExist(PathBuf),
    PathIsNotFile(PathBuf),
    DirectoryDoesNotExist(PathBuf),
    PathIsNotDirectory(PathBuf),
    InvalidPcapExtension(PathBuf),
    NoValidPcapFilesFound,
    IoError(std::io::Error),
}
