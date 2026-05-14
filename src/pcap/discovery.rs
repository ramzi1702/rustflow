use std::path::PathBuf;
use crate::pcap::types::InputDiscoveryConfig;
use crate::error::InputDiscoveryError as e;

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
