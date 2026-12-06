//! Builds throwaway fixture trees for probe tests.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use andromeda_env::hostfs::FixtureFs;

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A temporary directory that stands in for `/`. Removed on drop.
pub struct Tree {
    pub root: PathBuf,
}

impl Tree {
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "andromeda-env-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn at(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    pub fn file(self, path: &str, content: &str) -> Self {
        self.bytes(path, content.as_bytes())
    }

    pub fn bytes(self, path: &str, content: &[u8]) -> Self {
        let full = self.at(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, content).unwrap();
        self
    }

    pub fn dir(self, path: &str) -> Self {
        std::fs::create_dir_all(self.at(path)).unwrap();
        self
    }

    pub fn fs(&self) -> FixtureFs {
        FixtureFs::new(&self.root)
    }

    pub fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
