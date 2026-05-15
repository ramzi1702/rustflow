use std::{fs,path::PathBuf};
use crate::error::InputDiscoveryError as e;
use std::io;

#[derive(Debug)]
pub struct InputDiscoveryConfig {
    pub files: Vec<PathBuf>,
    pub directory: Option<PathBuf>,
}

impl InputDiscoveryConfig {
    pub fn new(
        files: Vec<PathBuf>,
        directory: Option<PathBuf>,
    ) -> Self {
        Self { files, directory }
    }
}

impl InputDiscoveryConfig {
    pub fn validate_pcap_file(self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = Vec::new();
        for file in self.files {
            if !file.is_file() {
                eprintln!("{:?}", e::PathIsNotFile(file));
                continue;
            }
            match file.extension().and_then(|e| e.to_str()) {
                Some("pcap") => files.push(file),
                Some(_) | None => eprintln!("{:?}", e::InvalidPcapExtension(file)),
            }
        }
        files
    }
}

impl InputDiscoveryConfig {
    pub fn validate_directory(self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = Vec::new();
        
        let dir = &self.directory;
        let entries = match fs::read_dir(self.directory.as_ref().unwrap()) {
            Ok(entries) => entries,
            Err(err) => {
                eprintln!("{:?}", e::DirectoryDoesNotExist(self.directory.as_ref().unwrap().clone()));
                return files;
            }
        };

        for entry in entries {
            let file = match entry {
                Ok(e) => e.path(),
                Err(err) => {
                    eprintln!("{:?}", io::Error::from(io::ErrorKind::NotFound));
                    continue;
                }
            };

            if !file.is_file() {
                eprintln!("{:?}", e::PathIsNotFile(file));
                continue;
            }

            match file.extension().and_then(|e| e.to_str()) {
                Some("pcap") => files.push(file),
                Some(_) | None => eprintln!("{:?}", e::InvalidPcapExtension(file)),
            }
        }
        files
    }
}
