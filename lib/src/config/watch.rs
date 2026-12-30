use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use notify_debouncer_full::{
    DebounceEventResult, Debouncer, RecommendedCache, new_debouncer,
    notify::{self, RecommendedWatcher, RecursiveMode},
};
use tokio::sync::Notify;

const DEBOUNCE: Duration = Duration::from_millis(200);
const BACKSTOP: Duration = Duration::from_secs(10);

pub struct Watcher {
    _debouncer: Debouncer<RecommendedWatcher, RecommendedCache>,
    changed: Arc<Notify>,
    path: PathBuf,
    seen: Option<Vec<u8>>,
}

impl Watcher {
    pub fn new(path: &Path) -> notify::Result<Self> {
        let changed = Arc::new(Notify::new());
        let notifier = changed.clone();
        let mut debouncer = new_debouncer(DEBOUNCE, None, move |_: DebounceEventResult| {
            notifier.notify_one();
        })?;
        let dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        debouncer.watch(dir, RecursiveMode::NonRecursive)?;
        Ok(Self {
            _debouncer: debouncer,
            changed,
            path: path.to_owned(),
            seen: fs::read(path).ok(),
        })
    }

    pub async fn run(mut self, mut reload: impl FnMut(&Path)) {
        loop {
            tokio::select! {
                () = self.changed.notified() => {}
                () = tokio::time::sleep(BACKSTOP) => {}
            }
            let current = fs::read(&self.path).ok();
            if current != self.seen {
                self.seen = current;
                reload(&self.path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_rename_over_the_file_is_seen() {
        let dir = std::env::temp_dir().join(format!("lanshare-watch-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, "a").unwrap();

        let (sender, mut reloads) = tokio::sync::mpsc::unbounded_channel();
        let watcher = Watcher::new(&path).unwrap();
        tokio::spawn(watcher.run(move |path| {
            let _ = sender.send(fs::read_to_string(path).unwrap());
        }));

        let temp = dir.join(".config.toml.swp");
        fs::write(&temp, "b").unwrap();
        fs::rename(&temp, &path).unwrap();
        let seen = tokio::time::timeout(Duration::from_secs(5), reloads.recv()).await;
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(seen.unwrap().as_deref(), Some("b"));
    }
}
