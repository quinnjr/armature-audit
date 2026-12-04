//! Retention policies for audit logs

use crate::backend::AuditBackend;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use tokio::time::interval;

/// Retention policy configuration
#[derive(Debug, Clone)]
pub struct RetentionPolicy {
    /// Maximum age of audit logs
    pub max_age: Duration,

    /// How often to run cleanup
    pub cleanup_interval: Duration,
}

impl RetentionPolicy {
    /// Create a new retention policy
    ///
    /// # Examples
    ///
    /// ```
    /// use armature_audit::*;
    /// use std::time::Duration;
    ///
    /// // Keep logs for 90 days, cleanup daily
    /// let policy = RetentionPolicy::new(Duration::from_secs(90 * 24 * 3600));
    /// ```
    pub fn new(max_age: Duration) -> Self {
        Self {
            max_age,
            cleanup_interval: Duration::from_secs(24 * 3600), // Daily by default
        }
    }

    /// Set cleanup interval
    pub fn cleanup_interval(mut self, interval: Duration) -> Self {
        self.cleanup_interval = interval;
        self
    }

    /// Keep logs for N days (saturating at `u64::MAX` seconds).
    pub fn days(days: u64) -> Self {
        Self::new(Duration::from_secs(days.saturating_mul(24 * 3600)))
    }

    /// Keep logs for N hours (saturating at `u64::MAX` seconds).
    pub fn hours(hours: u64) -> Self {
        Self::new(Duration::from_secs(hours.saturating_mul(3600)))
    }

    /// Keep logs for N minutes (saturating at `u64::MAX` seconds).
    pub fn minutes(minutes: u64) -> Self {
        Self::new(Duration::from_secs(minutes.saturating_mul(60)))
    }
}

/// Retention manager
///
/// Manages automatic cleanup of old audit logs.
pub struct RetentionManager {
    backend: Arc<dyn AuditBackend>,
    policy: RetentionPolicy,
    running: Arc<tokio::sync::Mutex<bool>>,
}

impl RetentionManager {
    /// Create a new retention manager
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use armature_audit::*;
    /// use std::sync::Arc;
    ///
    /// let backend = Arc::new(MemoryBackend::new());
    /// let policy = RetentionPolicy::days(90);
    /// let manager = RetentionManager::new(backend, policy);
    /// ```
    pub fn new(backend: Arc<dyn AuditBackend>, policy: RetentionPolicy) -> Self {
        Self {
            backend,
            policy,
            running: Arc::new(tokio::sync::Mutex::new(false)),
        }
    }

    /// Run cleanup once
    ///
    /// Deletes audit logs older than the retention period.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use armature_audit::*;
    /// # use std::sync::Arc;
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// # let backend = Arc::new(MemoryBackend::new());
    /// # let policy = RetentionPolicy::days(90);
    /// let manager = RetentionManager::new(backend, policy);
    /// let deleted = manager.cleanup().await?;
    /// println!("Deleted {} old audit logs", deleted);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn cleanup(&self) -> Result<usize, crate::backend::AuditBackendError> {
        // A `max_age` reaching before the earliest representable instant means
        // no event can be old enough to delete.
        let Some(cutoff) = time::Duration::try_from(self.policy.max_age)
            .ok()
            .and_then(|max_age| OffsetDateTime::now_utc().checked_sub(max_age))
        else {
            tracing::info!(
                "Skipping audit log cleanup: max_age {:?} predates every representable timestamp",
                self.policy.max_age
            );
            return Ok(0);
        };
        tracing::info!("Running audit log cleanup (cutoff: {})", cutoff);

        let deleted = self.backend.delete_before(cutoff).await?;

        if deleted > 0 {
            tracing::info!("Deleted {} old audit logs", deleted);
        }

        Ok(deleted)
    }

    /// Start automatic cleanup
    ///
    /// Runs cleanup periodically in the background.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use armature_audit::*;
    /// # use std::sync::Arc;
    /// # async fn example() {
    /// # let backend = Arc::new(MemoryBackend::new());
    /// # let policy = RetentionPolicy::days(90);
    /// let manager = Arc::new(RetentionManager::new(backend, policy));
    /// manager.start().await;
    /// # }
    /// ```
    pub async fn start(self: Arc<Self>) {
        let mut running = self.running.lock().await;
        if *running {
            tracing::warn!("Retention manager already running");
            return;
        }
        *running = true;
        drop(running);

        let manager = self.clone();
        tokio::spawn(async move {
            let mut ticker = interval(manager.policy.cleanup_interval);

            loop {
                ticker.tick().await;

                let running = manager.running.lock().await;
                if !*running {
                    break;
                }
                drop(running);

                match manager.cleanup().await {
                    Ok(deleted) => {
                        if deleted > 0 {
                            tracing::info!("Retention cleanup: deleted {} logs", deleted);
                        }
                    }
                    // A backend that cannot delete (e.g. stdout) will never be
                    // able to; stop the background task instead of re-erroring
                    // on every tick forever.
                    Err(crate::backend::AuditBackendError::NotSupported) => {
                        tracing::warn!(
                            "Retention backend does not support deletion; \
                             stopping retention manager"
                        );
                        *manager.running.lock().await = false;
                        break;
                    }
                    Err(e) => {
                        tracing::error!("Retention cleanup failed: {}", e);
                    }
                }
            }

            tracing::info!("Retention manager stopped");
        });
    }

    /// Stop automatic cleanup
    pub async fn stop(&self) {
        let mut running = self.running.lock().await;
        *running = false;
    }

    /// Check if manager is running
    pub async fn is_running(&self) -> bool {
        *self.running.lock().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AuditEvent, MemoryBackend};

    #[test]
    fn test_retention_policy_days() {
        let policy = RetentionPolicy::days(90);
        assert_eq!(policy.max_age, Duration::from_secs(90 * 24 * 3600));
    }

    #[test]
    fn test_retention_policy_hours() {
        let policy = RetentionPolicy::hours(24);
        assert_eq!(policy.max_age, Duration::from_secs(24 * 3600));
    }

    #[test]
    fn test_retention_policy_minutes_and_saturation() {
        assert_eq!(
            RetentionPolicy::minutes(5).max_age,
            Duration::from_secs(300)
        );
        assert_eq!(
            RetentionPolicy::days(u64::MAX).max_age,
            Duration::from_secs(u64::MAX)
        );
    }

    #[tokio::test]
    async fn test_cleanup_with_unrepresentable_max_age_deletes_nothing() {
        let backend = Arc::new(MemoryBackend::new());
        backend.write(&AuditEvent::new("kept")).await.unwrap();
        let manager = RetentionManager::new(backend.clone(), RetentionPolicy::days(u64::MAX));
        assert_eq!(manager.cleanup().await.unwrap(), 0);
        assert_eq!(backend.get_events().await.len(), 1);
    }

    #[tokio::test]
    async fn test_retention_manager_cleanup() {
        let backend = Arc::new(MemoryBackend::new());
        let backend_clone = backend.clone();

        // Add old event
        let old_event = AuditEvent::new("old");
        backend.write(&old_event).await.unwrap();

        // Wait a bit
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Add new event
        let new_event = AuditEvent::new("new");
        backend.write(&new_event).await.unwrap();

        // Create retention manager with very short retention
        let policy = RetentionPolicy::new(Duration::from_millis(5));
        let manager = RetentionManager::new(backend_clone, policy);

        // Wait for retention period to pass
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        // Run cleanup
        let deleted = manager.cleanup().await.unwrap();

        // Both events should be deleted (they're both old now)
        assert!(deleted > 0);
    }

    #[tokio::test]
    async fn test_retention_manager_cleanup_file_backend() {
        use crate::FileBackend;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let backend = Arc::new(FileBackend::new(&path));

        // One old event, one fresh event.
        let mut old_event = AuditEvent::new("old");
        old_event.timestamp = OffsetDateTime::now_utc() - time::Duration::hours(2);
        backend.write(&old_event).await.unwrap();
        backend.write(&AuditEvent::new("new")).await.unwrap();
        backend.flush().await.unwrap();

        // Keep only the last hour.
        let policy = RetentionPolicy::new(Duration::from_secs(3600));
        let manager = RetentionManager::new(backend.clone(), policy);

        let deleted = manager.cleanup().await.unwrap();
        assert_eq!(deleted, 1, "the old file-backed entry should be deleted");

        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("new"));
        assert!(!content.contains("\"event_type\":\"old\""));
    }

    #[tokio::test]
    async fn test_retention_manager_start_stop() {
        let backend = Arc::new(MemoryBackend::new());
        let policy = RetentionPolicy::minutes(1);
        let manager = Arc::new(RetentionManager::new(backend, policy));

        assert!(!manager.is_running().await);

        manager.clone().start().await;

        // Give it a moment to start
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        assert!(manager.is_running().await);

        manager.stop().await;

        // Give it a moment to stop
        tokio::time::sleep(tokio::time::Duration::from_millis(10)).await;

        assert!(!manager.is_running().await);
    }
}
