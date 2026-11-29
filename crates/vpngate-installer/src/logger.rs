use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Logger {
    path: PathBuf,
    file: Option<Arc<Mutex<File>>>,
}

impl Logger {
    pub fn open() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join("vpngate-installer.log");
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        Ok(Self {
            path,
            file: Some(Arc::new(Mutex::new(file))),
        })
    }

    pub fn stderr_only() -> Self {
        Self {
            path: std::env::temp_dir().join("vpngate-installer.log"),
            file: None,
        }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub fn info(&self, text: impl AsRef<str>) {
        self.write_line(text.as_ref());
    }

    pub fn error(&self, text: impl AsRef<str>) {
        self.write_line(text.as_ref());
    }

    pub fn reporter(&self) -> Arc<dyn Fn(String) + Send + Sync> {
        let logger = self.clone();
        Arc::new(move |line| logger.write_line(&line))
    }

    fn write_line(&self, line: &str) {
        let _ = writeln!(std::io::stderr().lock(), "{line}");
        let Some(file) = &self.file else {
            return;
        };
        if let Ok(mut file) = file.lock() {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}
