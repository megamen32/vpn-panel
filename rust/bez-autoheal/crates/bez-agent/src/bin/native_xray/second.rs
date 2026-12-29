//! sing-box beside the main engine, for the servers the main engine cannot
//! reach by itself. It lives exactly as long as the main engine does.
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// A broken server list must not turn into a storm of restarts.
const REST: Duration = Duration::from_secs(5);

struct Running {
    child: Child,
    #[cfg(windows)]
    _job: crate::windows_job::Job,
}
pub(super) struct Second {
    program: PathBuf,
    config: PathBuf,
    running: Option<Running>,
    started: Instant,
}
impl Second {
    /// `None` when no server needs it. The other servers work without it, so
    /// its trouble is only written into the log.
    pub(super) fn beside(
        engine: &Path,
        root: &Path,
        config: &Value,
        card: Option<&str>,
    ) -> Option<Self> {
        if cfg!(target_os = "macos") {
            return None;
        }
        let settings = bez_domain::second_engine::config(config, card)?;
        let result = (|| -> Result<Self, String> {
            let program = bez_platform::release_files::sing_box_beside(engine)
                .ok_or("в этой установке нет sing-box")?;
            let path = root.join("config-second.json");
            let bytes = serde_json::to_vec(&settings).map_err(|error| error.to_string())?;
            super::proxy::write_private(&path, &bytes)?;
            let mut second = Self {
                program,
                config: path,
                running: None,
                started: Instant::now(),
            };
            second.start()?;
            Ok(second)
        })();
        result
            .map_err(|error| eprintln!("bezvpn: серверы TUIC не работают: {error}"))
            .ok()
    }
    fn start(&mut self) -> Result<(), String> {
        self.started = Instant::now();
        let mut command = Command::new(&self.program);
        command
            .args(["run", "--disable-color", "-c"])
            .arg(&self.config)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        super::proxy::tie(&mut command);
        let child = command.spawn().map_err(|error| error.to_string())?;
        self.running = Some(Running {
            #[cfg(windows)]
            _job: crate::windows_job::Job::own(&child)?,
            child,
        });
        Ok(())
    }
    /// Called again and again while the main engine runs.
    pub(super) fn tick(&mut self) {
        let ended = self.running.as_mut().is_none_or(|running| {
            running
                .child
                .try_wait()
                .is_ok_and(|status| status.is_some())
        });
        if ended && self.started.elapsed() >= REST {
            if let Err(error) = self.start() {
                eprintln!("bezvpn: sing-box не запустился: {error}");
            }
        }
    }
}
impl Drop for Second {
    fn drop(&mut self) {
        if let Some(running) = &mut self.running {
            let _ = running.child.kill();
            let _ = running.child.wait();
        }
        let _ = fs::remove_file(&self.config);
    }
}
