use std::path::PathBuf;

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

