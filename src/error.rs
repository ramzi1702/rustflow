#[allow(dead_code)]
#[derive(Debug)]
pub enum InputDiscoveryError {
    FileDoesNotExist( ),
    PathIsNotFile( ),
    DirectoryDoesNotExist( ),
    PathIsNotDirectory( ),
    InvalidPcapExtension( ),
    NoValidPcapFilesFound,
    IoError(std::io::Error),
}
