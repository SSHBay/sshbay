//! Shared types and ring-buffer helpers for `ObservationManager`.

use crate::collectors::{MetricsSample, UpdatesSample, WorkloadsSample};
use crate::extensions::MetricAlertEvent;
use crate::ssh::SshAliasBinding;
use crate::storage::{ServerProfile, VerifiedTarget};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionState {
    pub state: String,
    pub revision: Option<String>,
    pub host_key: Option<String>,
    pub account: Option<String>,
    pub endpoint: Option<String>,
    pub diagnostic: Option<String>,
    pub diagnostic_detail: Option<String>,
    #[serde(default)]
    pub clone_collision: bool,
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self {
            state: "disconnected".into(),
            revision: None,
            host_key: None,
            account: None,
            endpoint: None,
            diagnostic: None,
            diagnostic_detail: None,
            clone_collision: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveServerSnapshot {
    pub profile: ServerProfile,
    pub connection: ConnectionState,
    pub metrics: Option<MetricsSample>,
    pub workloads: Option<WorkloadsSample>,
    pub updates: Option<UpdatesSample>,
    pub cpu_history: Vec<Option<f64>>,
    pub memory_history: Vec<Option<f64>>,
    pub disk_history: Vec<Option<f64>>,
    pub errors: HashMap<String, String>,
}

pub(crate) struct LiveSession {
    pub(crate) session_rev: u64,
    pub(crate) binding: SshAliasBinding,
    pub(crate) target: VerifiedTarget,
    pub(crate) connection: ConnectionState,
    pub(crate) metrics: Option<MetricsSample>,
    pub(crate) workloads: Option<WorkloadsSample>,
    pub(crate) updates: Option<UpdatesSample>,
    pub(crate) cpu_history: VecDeque<Option<f64>>,
    pub(crate) memory_history: VecDeque<Option<f64>>,
    pub(crate) disk_history: VecDeque<Option<f64>>,
    pub(crate) errors: HashMap<String, String>,
    pub(crate) wake_updates: Arc<Notify>,
    pub(crate) wake_workloads: Arc<Notify>,
    pub(crate) wake_metrics: Arc<Notify>,
    pub(crate) task: Option<JoinHandle<()>>,
}

pub type SampleHook = Arc<dyn Fn(MetricAlertEvent) + Send + Sync>;
pub type RdpTeardownHook = Arc<dyn Fn(&str) + Send + Sync>;

pub(crate) fn push_ring(buf: &mut VecDeque<Option<f64>>, value: Option<f64>) {
    if buf.len() >= 24 {
        buf.pop_front();
    }
    buf.push_back(value);
}
