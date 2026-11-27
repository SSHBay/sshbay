//! Historical CPU / memory / disk charts built from the SQLite 1-minute rollups.
//! Ranges are downsampled to 1 h = 1 min, 24 h = 15 min and 7 d = 2 h buckets.

use crate::error::{AppError, AppResult};
use crate::storage::{MetricMinute, RetentionStatus, Store};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricPoint {
    pub at: String,
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub disk: Option<f64>,
    pub samples: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricSeriesSummary {
    pub latest: Option<f64>,
    pub avg: Option<f64>,
    pub peak: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MetricHistoryResponse {
    pub range: String,
    pub bucket_minutes: i64,
    pub points: Vec<MetricPoint>,
    pub cpu: MetricSeriesSummary,
    pub memory: MetricSeriesSummary,
    pub disk: MetricSeriesSummary,
}

#[derive(Default)]
struct Weighted {
    sum: f64,
    weight: f64,
}

impl Weighted {
    fn add(&mut self, value: Option<f64>, samples: i64) {
        if let Some(v) = value {
            let w = samples.max(1) as f64;
            self.sum += v * w;
            self.weight += w;
        }
    }

    fn mean(&self) -> Option<f64> {
        (self.weight > 0.0).then(|| round1(self.sum / self.weight))
    }
}

#[derive(Default)]
struct Bucket {
    cpu: Weighted,
    memory: Weighted,
    disk: Weighted,
    samples: i64,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn summarize(values: &[Option<f64>]) -> MetricSeriesSummary {
    let present: Vec<f64> = values.iter().flatten().copied().collect();
    if present.is_empty() {
        return MetricSeriesSummary::default();
    }
    MetricSeriesSummary {
        latest: values.iter().rev().flatten().next().copied().map(round1),
        avg: Some(round1(present.iter().sum::<f64>() / present.len() as f64)),
        peak: present.iter().copied().fold(None, |m: Option<f64>, v| Some(m.map_or(v, |x| x.max(v)))).map(round1),
    }
}

fn range_spec(range: &str) -> AppResult<(Duration, i64)> {
    match range {
        "1h" => Ok((Duration::hours(1), 1)),
        "24h" => Ok((Duration::hours(24), 15)),
        "7d" => Ok((Duration::days(7), 120)),
        "30d" => Ok((Duration::days(30), 360)),
        "90d" => Ok((Duration::days(90), 720)),
        _ => Err(AppError::bad_request("invalidRange", "Range must be one of: 1h, 24h, 7d, 30d, 90d.")),
    }
}

pub fn query_metric_history(store: &Store, server_id: &str, range: &str) -> AppResult<MetricHistoryResponse> {
    query_metric_history_at(store, server_id, range, Utc::now())
}

fn query_metric_history_at(
    store: &Store,
    server_id: &str,
    range: &str,
    now: DateTime<Utc>,
) -> AppResult<MetricHistoryResponse> {
    let (duration, bucket_minutes) = range_spec(range)?;
    let profile = store.get_server(server_id)?;
    let since = now - duration;
    let prefix = (since - Duration::minutes(2)).format("%Y-%m-%dT%H:%M:%S").to_string();
    let rows = store.read_metric_rollups_since(&profile.id, profile.generation, &prefix)?;

    let span = bucket_minutes * 60;
    let mut buckets: BTreeMap<i64, Bucket> = BTreeMap::new();
    for row in rows {
        let Ok(parsed) = DateTime::parse_from_rfc3339(&row.at) else { continue };
        let ts = parsed.with_timezone(&Utc).timestamp();
        if ts < since.timestamp() || ts > now.timestamp() + 60 {
            continue;
        }
        let bucket = buckets.entry((ts / span) * span).or_default();
        bucket.cpu.add(row.cpu, row.cpu_samples);
        bucket.memory.add(row.memory, row.memory_samples);
        bucket.disk.add(row.disk, row.disk_samples);
        bucket.samples += row.samples;
    }

    let points: Vec<MetricPoint> = buckets
        .into_iter()
        .filter_map(|(ts, b)| {
            Some(MetricPoint {
                at: DateTime::from_timestamp(ts, 0)?.to_rfc3339_opts(SecondsFormat::Secs, true),
                cpu: b.cpu.mean(),
                memory: b.memory.mean(),
                disk: b.disk.mean(),
                samples: b.samples,
            })
        })
        .collect();
    let series = |pick: fn(&MetricPoint) -> Option<f64>| {
        summarize(&points.iter().map(pick).collect::<Vec<_>>())
    };
    Ok(MetricHistoryResponse {
        range: range.to_string(),
        bucket_minutes,
        cpu: series(|p| p.cpu),
        memory: series(|p| p.memory),
        disk: series(|p| p.disk),
        points,
    })
}

pub(crate) fn map_minute(r: &rusqlite::Row<'_>) -> rusqlite::Result<MetricMinute> {
    Ok(MetricMinute {
        boot_id: r.get(0)?,
        at: r.get(1)?,
        samples: r.get(2)?,
        cpu: r.get(3)?,
        cpu_samples: r.get(4)?,
        memory: r.get(5)?,
        memory_samples: r.get(6)?,
        disk: r.get(7)?,
        disk_samples: r.get(8)?,
        uptime: r.get(9)?,
        uptime_samples: r.get(10)?,
    })
}

pub(crate) fn build_retention(metric_days: i64, buckets: i64, last: Option<String>) -> RetentionStatus {
    RetentionStatus {
        raw_metric_hours: 24,
        minute_aggregate_days: metric_days.clamp(7, 3650),
        operation_days: 90,
        cleanup_interval_minutes: 5,
        state: if last.is_some() { "ready".into() } else { "pending".into() },
        last_cleanup_at: last,
        raw_samples: 0,
        minute_buckets: buckets,
        dropped_samples: 0,
        session_dropped_samples: 0,
        wal_reclaimed: true,
        permanent_replay_markers: true,
        remote_cleanup: "onActionAdmission".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, Store, String, DateTime<Utc>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("control.sqlite3")).unwrap();
        let id = store.add_server("Primary VPS", "prod-web-01").unwrap().id;
        let now = DateTime::parse_from_rfc3339("2026-11-26T12:00:30Z").unwrap().with_timezone(&Utc);
        (dir, store, id, now)
    }

    fn record(store: &Store, id: &str, boot: &str, at: &str, cpu: f64) {
        store
            .record_metric_minute(id, 1, boot, at, Some(cpu), Some(40.0), Some(60.0), Some(100.0))
            .unwrap();
    }

    #[test]
    fn one_hour_keeps_minute_points_and_summaries() {
        let (_dir, store, id, now) = fixture();
        for (at, cpu) in [("11:58", 10.0), ("11:59", 20.0), ("12:00", 30.0)] {
            record(&store, &id, "boot", &format!("2026-11-26T{at}:00Z"), cpu);
        }
        let h = query_metric_history_at(&store, &id, "1h", now).unwrap();
        assert_eq!((h.bucket_minutes, h.points.len()), (1, 3));
        assert_eq!((h.cpu.latest, h.cpu.avg, h.cpu.peak), (Some(30.0), Some(20.0), Some(30.0)));
        assert_eq!(h.memory.avg, Some(40.0));
    }

    #[test]
    fn day_range_averages_across_boots_into_fifteen_minute_buckets() {
        let (_dir, store, id, now) = fixture();
        record(&store, &id, "boot-a", "2026-11-26T11:00:00Z", 10.0);
        record(&store, &id, "boot-b", "2026-11-26T11:05:00Z", 30.0);
        record(&store, &id, "boot-b", "2026-11-26T11:20:00Z", 50.0);
        let h = query_metric_history_at(&store, &id, "24h", now).unwrap();
        assert_eq!(h.points.len(), 2);
        assert_eq!((h.points[0].cpu, h.points[0].samples), (Some(20.0), 2));
        assert_eq!(h.points[1].cpu, Some(50.0));
        assert_eq!(h.points[0].at, "2026-11-26T11:00:00Z");
    }

    #[test]
    fn week_range_uses_two_hour_buckets_and_rejects_unknown_ranges() {
        let (_dir, store, id, now) = fixture();
        record(&store, &id, "boot", "2026-11-26T10:00:00Z", 10.0);
        record(&store, &id, "boot", "2026-11-26T11:59:00Z", 30.0);
        record(&store, &id, "boot", "2026-11-26T12:00:00Z", 50.0);
        record(&store, &id, "boot", "2026-11-10T12:00:00Z", 99.0);
        let h = query_metric_history_at(&store, &id, "7d", now).unwrap();
        assert_eq!(h.points.len(), 2);
        assert_eq!(h.points[0].cpu, Some(20.0));
        assert_eq!(query_metric_history_at(&store, &id, "30d", now).unwrap().bucket_minutes, 360);
        assert_eq!(query_metric_history_at(&store, &id, "90d", now).unwrap().points.len(), 3);
        assert!(query_metric_history_at(&store, &id, "365d", now).is_err());
    }

    #[test]
    fn empty_history_has_no_points_or_summaries() {
        let (_dir, store, id, now) = fixture();
        let h = query_metric_history_at(&store, &id, "1h", now).unwrap();
        assert!(h.points.is_empty());
        assert!(h.cpu.latest.is_none() && h.cpu.avg.is_none() && h.cpu.peak.is_none());
    }
}
