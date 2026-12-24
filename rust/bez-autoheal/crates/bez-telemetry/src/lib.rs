//! Low-memory telemetry primitives.
//!
//! The queue is bounded in memory. The spool is also bounded on disk and is
//! only a delivery buffer, never the source of truth for the healing state.

pub mod endpoint_scores;

use async_trait::async_trait;
use bez_domain::TelemetryEvent;
use serde::Serialize;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::fs;
use tokio::io::AsyncWriteExt;

#[derive(Clone, Debug)]
pub struct TelemetryBuffer {
    events: VecDeque<TelemetryEvent>,
    capacity: usize,
    dropped: u64,
}

impl TelemetryBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            events: VecDeque::with_capacity(capacity.min(4096)),
            capacity: capacity.max(1),
            dropped: 0,
        }
    }

    pub fn push(&mut self, event: TelemetryEvent) {
        if self.events.len() >= self.capacity {
            let _ = self.events.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.events.push_back(event);
    }

    pub fn drain(&mut self, max: usize) -> Vec<TelemetryEvent> {
        let count = max.min(self.events.len());
        self.events.drain(..count).collect()
    }

    pub fn prepend(&mut self, events: impl IntoIterator<Item = TelemetryEvent>) {
        let mut events = events.into_iter().collect::<Vec<_>>();
        while let Some(event) = events.pop() {
            if self.events.len() >= self.capacity {
                let _ = self.events.pop_back();
                self.dropped = self.dropped.saturating_add(1);
            }
            self.events.push_front(event);
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TelemetryBatch {
    pub schema_version: u16,
    pub sequence_start: u64,
    pub events: Vec<TelemetryEvent>,
}

#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("telemetry I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("telemetry serialization failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("telemetry sink failed: {0}")]
    Sink(String),
}

#[async_trait]
pub trait TelemetrySink: Send + Sync {
    async fn send(&self, batch: TelemetryBatch) -> Result<(), TelemetryError>;
}

#[derive(Clone, Debug, Default)]
pub struct LogSink;

#[async_trait]
impl TelemetrySink for LogSink {
    async fn send(&self, batch: TelemetryBatch) -> Result<(), TelemetryError> {
        eprintln!("{}", serde_json::to_string(&batch)?);
        Ok(())
    }
}

/// JSONL spool with a hard byte cap. Rotation is intentionally simple and
/// deterministic: once the cap is reached, the oldest complete file is
/// replaced. The real OTLP sink can drain this file in batches.
#[derive(Clone, Debug)]
pub struct BoundedSpool {
    path: PathBuf,
    max_bytes: u64,
}

impl BoundedSpool {
    pub fn new(path: impl Into<PathBuf>, max_bytes: u64) -> Self {
        Self {
            path: path.into(),
            max_bytes: max_bytes.max(1024),
        }
    }

    pub async fn append<T: Serialize>(&self, value: &T) -> Result<(), TelemetryError> {
        let line = serde_json::to_vec(value)?;
        let current = fs::metadata(&self.path)
            .await
            .map(|meta| meta.len())
            .unwrap_or(0);
        if current.saturating_add(line.len() as u64 + 1) > self.max_bytes {
            let rotated = self.path.with_extension("jsonl.old");
            let _ = fs::rename(&self.path, rotated).await;
        }
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .await?;
        file.write_all(&line).await?;
        file.write_all(b"\n").await?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bez_domain::{ErrorClass, NetworkKind, SwitchReason};

    fn event(n: u64) -> TelemetryEvent {
        TelemetryEvent {
            at_ms: n,
            node: "n".into(),
            network: NetworkKind::Wired,
            interface: "eth0".into(),
            network_fingerprint: "wired-a".into(),
            candidate: None,
            generation: 1,
            kind: "test".into(),
            latency_ms: None,
            error: Some(ErrorClass::Unknown),
            reason: Some(SwitchReason::Manual),
        }
    }

    #[test]
    fn buffer_drops_oldest_at_capacity() {
        let mut buffer = TelemetryBuffer::new(2);
        buffer.push(event(1));
        buffer.push(event(2));
        buffer.push(event(3));
        assert_eq!(buffer.len(), 2);
        assert_eq!(buffer.dropped(), 1);
        assert_eq!(buffer.drain(2)[0].at_ms, 2);
    }
}
