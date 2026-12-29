//! Scan Scheduling store, next-run computation, due-scan check, and opt-in user-mode
//! Windows Task Scheduler registration (via schtasks; never a background service).

use crate::models::{ScanSchedule, ScheduleFrequency};
use chrono::{DateTime, Datelike, Duration, NaiveTime, TimeZone, Utc};
use std::fs;
use std::path::PathBuf;
use thiserror::Error;
use uuid::Uuid;

const SCHEDULES_FILE: &str = "schedules.json";

#[derive(Debug, Error)]
pub enum ScheduleError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Invalid time format (expected HH:MM): {0}")]
    InvalidTime(String),
    #[error("Schedule not found: {0}")]
    NotFound(String),
    #[error("Task Scheduler registration error: {0}")]
    TaskScheduler(String),
}

pub fn compute_next_run(
    frequency: ScheduleFrequency,
    time_hhmm: &str,
    day_of_week: Option<u8>,
    day_of_month: Option<u8>,
    now: DateTime<Utc>,
) -> Result<DateTime<Utc>, ScheduleError> {
    let parsed_time = NaiveTime::parse_from_str(time_hhmm.trim(), "%H:%M")
        .map_err(|_| ScheduleError::InvalidTime(time_hhmm.to_string()))?;

    let today_candidate = Utc
        .from_utc_datetime(&now.date_naive().and_time(parsed_time));

    match frequency {
        ScheduleFrequency::Daily => {
            if today_candidate > now {
                Ok(today_candidate)
            } else {
                Ok(today_candidate + Duration::days(1))
            }
        }
        ScheduleFrequency::Weekly => {
            let target_dow = day_of_week.unwrap_or(1) % 7;
            let current_dow = now.weekday().num_days_from_sunday() as u8;
            let days_ahead = (target_dow + 7 - current_dow) % 7;
            let mut candidate = today_candidate + Duration::days(days_ahead as i64);
            if candidate <= now {
                candidate += Duration::days(7);
            }
            Ok(candidate)
        }
        ScheduleFrequency::Monthly => {
            let dom = day_of_month.unwrap_or(1).clamp(1, 28) as u32;
            let this_month_date = now.date_naive().with_day(dom).unwrap_or(now.date_naive());
            let candidate = Utc.from_utc_datetime(&this_month_date.and_time(parsed_time));
            if candidate > now {
                Ok(candidate)
            } else {
                let (next_year, next_month) = if now.month() == 12 {
                    (now.year() + 1, 1)
                } else {
                    (now.year(), now.month() + 1)
                };
                let next_date = chrono::NaiveDate::from_ymd_opt(next_year, next_month, dom)
                    .unwrap_or(this_month_date + Duration::days(30));
                Ok(Utc.from_utc_datetime(&next_date.and_time(parsed_time)))
            }
        }
    }
}

pub struct ScheduleStore {
    path: PathBuf,
}

impl ScheduleStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Result<Self, ScheduleError> {
        let dir = data_dir.into();
        fs::create_dir_all(&dir)?;
        Ok(Self {
            path: dir.join(SCHEDULES_FILE),
        })
    }

    pub fn list(&self) -> Result<Vec<ScanSchedule>, ScheduleError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_str(&raw)?)
    }

    pub fn create(
        &self,
        name: String,
        frequency: ScheduleFrequency,
        time_hhmm: String,
        day_of_week: Option<u8>,
        day_of_month: Option<u8>,
        scan_mode: String,
        custom_path: Option<String>,
        launch_at_scheduled_time: bool,
    ) -> Result<ScanSchedule, ScheduleError> {
        let now = Utc::now();
        let next_run = compute_next_run(frequency, &time_hhmm, day_of_week, day_of_month, now)?;
        let id = Uuid::new_v4().to_string();
        let task_name = format!("VigilScan_{}", &id[..8]);

        let mut schedule = ScanSchedule {
            id,
            name,
            frequency,
            time_hhmm,
            day_of_week,
            day_of_month,
            scan_mode,
            custom_path,
            enabled: true,
            launch_at_scheduled_time,
            task_registered: false,
            task_name,
            next_run_at: next_run.to_rfc3339(),
            last_run_at: None,
            last_result: None,
        };

        if schedule.launch_at_scheduled_time {
            register_windows_task(&schedule)?;
            schedule.task_registered = true;
        }

        let mut items = self.list()?;
        items.insert(0, schedule.clone());
        self.write_all(&items)?;
        Ok(schedule)
    }

    pub fn toggle_launch_task(&self, id: &str, enable: bool) -> Result<ScanSchedule, ScheduleError> {
        let mut items = self.list()?;
        let item = items
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| ScheduleError::NotFound(id.to_string()))?;

        if enable {
            register_windows_task(item)?;
            item.launch_at_scheduled_time = true;
            item.task_registered = true;
        } else {
            let _ = unregister_windows_task(item);
            item.launch_at_scheduled_time = false;
            item.task_registered = false;
        }

        let cloned = item.clone();
        self.write_all(&items)?;
        Ok(cloned)
    }

    pub fn delete(&self, id: &str) -> Result<bool, ScheduleError> {
        let mut items = self.list()?;
        if let Some(pos) = items.iter().position(|s| s.id == id) {
            let removed = items.remove(pos);
            if removed.task_registered {
                let _ = unregister_windows_task(&removed);
            }
            self.write_all(&items)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn record_run(&self, id: &str, result_summary: String) -> Result<ScanSchedule, ScheduleError> {
        let mut items = self.list()?;
        let item = items
            .iter_mut()
            .find(|s| s.id == id)
            .ok_or_else(|| ScheduleError::NotFound(id.to_string()))?;

        let now = Utc::now();
        item.last_run_at = Some(now.to_rfc3339());
        item.last_result = Some(result_summary);
        if let Ok(next) = compute_next_run(
            item.frequency,
            &item.time_hhmm,
            item.day_of_week,
            item.day_of_month,
            now + Duration::seconds(60),
        ) {
            item.next_run_at = next.to_rfc3339();
        }

        let cloned = item.clone();
        self.write_all(&items)?;
        Ok(cloned)
    }

    pub fn due_schedules(&self, now: DateTime<Utc>) -> Result<Vec<ScanSchedule>, ScheduleError> {
        let items = self.list()?;
        Ok(items
            .into_iter()
            .filter(|s| {
                if !s.enabled {
                    return false;
                }
                chrono::DateTime::parse_from_rfc3339(&s.next_run_at)
                    .map(|dt| dt.with_timezone(&Utc) <= now)
                    .unwrap_or(false)
            })
            .collect())
    }

    fn write_all(&self, items: &[ScanSchedule]) -> Result<(), ScheduleError> {
        let tmp = self.path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(items)?;
        fs::write(&tmp, json)?;
        fs::rename(tmp, &self.path)?;
        Ok(())
    }
}

fn register_windows_task(schedule: &ScanSchedule) -> Result<(), ScheduleError> {
    #[cfg(windows)]
    {
        use crate::proc::hidden_command;
        let exe = crate::elevation::launcher_exe()
            .ok_or(())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "Vigil.exe".to_string());
        let tr = format!("\"{}\" --scheduled-scan {}", exe, schedule.id);
        let sc = match schedule.frequency {
            ScheduleFrequency::Daily => "DAILY",
            ScheduleFrequency::Weekly => "WEEKLY",
            ScheduleFrequency::Monthly => "MONTHLY",
        };
        let mut args = vec![
            "/Create".to_string(),
            "/F".to_string(),
            "/TN".to_string(),
            schedule.task_name.clone(),
            "/TR".to_string(),
            tr,
            "/SC".to_string(),
            sc.to_string(),
            "/ST".to_string(),
            schedule.time_hhmm.clone(),
        ];
        if schedule.frequency == ScheduleFrequency::Weekly {
            let days = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
            let d = days[(schedule.day_of_week.unwrap_or(1) % 7) as usize];
            args.push("/D".to_string());
            args.push(d.to_string());
        } else if schedule.frequency == ScheduleFrequency::Monthly {
            args.push("/D".to_string());
            args.push(schedule.day_of_month.unwrap_or(1).clamp(1, 28).to_string());
        }

        let out = crate::proc::output_timeout(hidden_command("schtasks").args(&args), std::time::Duration::from_secs(20))?;
        if !out.status.success() {
            return Err(ScheduleError::TaskScheduler(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = schedule;
        Ok(())
    }
}

fn unregister_windows_task(schedule: &ScanSchedule) -> Result<(), ScheduleError> {
    #[cfg(windows)]
    {
        use crate::proc::hidden_command;
        let _ = crate::proc::output_timeout(
            hidden_command("schtasks").args(["/Delete", "/F", "/TN", &schedule.task_name]),
            std::time::Duration::from_secs(20),
        );
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = schedule;
        Ok(())
    }
}
