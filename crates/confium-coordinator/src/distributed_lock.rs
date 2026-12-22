//! Distributed lock manager — TTL-based leases with fencing tokens.

use jiff::{Span, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// A distributed lock lease.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    /// Resource the lease is held for.
    pub resource: String,
    /// Identifier of the lease holder.
    pub holder: String,
    /// Monotonically increasing fencing token.
    pub fencing_token: u64,
    /// Time the lease was acquired.
    pub acquired_at: Timestamp,
    /// Time the lease expires.
    pub expires_at: Timestamp,
}

/// Thread-safe distributed lock manager (in-memory; production
/// implementations use Redis or etcd).
pub struct DistributedLockManager {
    leases: Mutex<HashMap<String, Lease>>,
    next_token: Mutex<u64>,
}

impl DistributedLockManager {
    /// Create a manager with no leases.
    pub fn new() -> Self {
        Self {
            leases: Mutex::new(HashMap::new()),
            next_token: Mutex::new(1),
        }
    }

    /// Try to acquire a lock. Returns the fencing token if acquired,
    /// or None if the resource is held by another holder.
    pub fn try_acquire(&self, resource: &str, holder: &str, ttl: Span) -> Option<u64> {
        let mut leases = self.leases.lock().unwrap();
        let now = Timestamp::now();

        if let Some(existing) = leases.get(resource)
            && existing.holder != holder
            && existing.expires_at > now
        {
            return None;
        }

        let mut next = self.next_token.lock().unwrap();
        let token = *next;
        *next += 1;

        leases.insert(
            resource.into(),
            Lease {
                resource: resource.into(),
                holder: holder.into(),
                fencing_token: token,
                acquired_at: now,
                expires_at: now + ttl,
            },
        );
        Some(token)
    }

    /// Release a lock. Only the holder can release.
    pub fn release(&self, resource: &str, holder: &str) -> bool {
        let mut leases = self.leases.lock().unwrap();
        if let Some(lease) = leases.get(resource)
            && lease.holder == holder
        {
            leases.remove(resource);
            return true;
        }
        false
    }

    /// Renew an existing lease. Returns the new expiry time.
    pub fn renew(&self, resource: &str, holder: &str, ttl: Span) -> Option<Timestamp> {
        let mut leases = self.leases.lock().unwrap();
        let lease = leases.get_mut(resource)?;
        if lease.holder != holder {
            return None;
        }
        lease.expires_at = Timestamp::now() + ttl;
        Some(lease.expires_at)
    }

    /// Check if a resource is currently locked.
    pub fn is_locked(&self, resource: &str) -> bool {
        let leases = self.leases.lock().unwrap();
        leases
            .get(resource)
            .map(|l| l.expires_at > Timestamp::now())
            .unwrap_or(false)
    }

    /// Get the current holder of a resource.
    pub fn holder(&self, resource: &str) -> Option<String> {
        let leases = self.leases.lock().unwrap();
        leases.get(resource).map(|l| l.holder.clone())
    }

    /// Purge expired leases.
    pub fn purge_expired(&self) -> usize {
        let mut leases = self.leases.lock().unwrap();
        let now = Timestamp::now();
        let before = leases.len();
        leases.retain(|_, l| l.expires_at > now);
        before - leases.len()
    }

    /// Number of active leases.
    pub fn active_count(&self) -> usize {
        let leases = self.leases.lock().unwrap();
        let now = Timestamp::now();
        leases.values().filter(|l| l.expires_at > now).count()
    }
}

impl Default for DistributedLockManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::ToSpan;

    #[test]
    fn acquire_returns_token() {
        let mgr = DistributedLockManager::new();
        let token = mgr.try_acquire("res", "a", 30.seconds());
        assert!(token.is_some());
        assert!(token.unwrap() > 0);
    }

    #[test]
    fn cannot_acquire_held_resource() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "a", 30.seconds());
        let token = mgr.try_acquire("res", "b", 30.seconds());
        assert!(token.is_none());
    }

    #[test]
    fn same_holder_can_reacquire() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "a", 30.seconds());
        let token = mgr.try_acquire("res", "a", 30.seconds());
        assert!(token.is_some());
    }

    #[test]
    fn release_by_holder() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "a", 30.seconds());
        assert!(mgr.release("res", "a"));
        assert!(!mgr.is_locked("res"));
    }

    #[test]
    fn release_by_wrong_holder_fails() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "a", 30.seconds());
        assert!(!mgr.release("res", "b"));
    }

    #[test]
    fn renew_extends_lease() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "a", 10.seconds());
        let new_expiry = mgr.renew("res", "a", 60.seconds());
        assert!(new_expiry.is_some());
    }

    #[test]
    fn renew_wrong_holder_fails() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "a", 10.seconds());
        assert!(mgr.renew("res", "b", 60.seconds()).is_none());
    }

    #[test]
    fn fencing_tokens_monotonic() {
        let mgr = DistributedLockManager::new();
        let t1 = mgr.try_acquire("r1", "a", 30.seconds()).unwrap();
        mgr.release("r1", "a");
        let t2 = mgr.try_acquire("r2", "a", 30.seconds()).unwrap();
        assert!(t2 > t1);
    }

    #[test]
    fn expired_lease_can_be_acquired() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "a", (-1).seconds()); // already expired
        assert!(!mgr.is_locked("res"));
        let token = mgr.try_acquire("res", "b", 30.seconds());
        assert!(token.is_some());
    }

    #[test]
    fn purge_expired_removes_stale() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("r1", "a", (-1).seconds()); // expired
        mgr.try_acquire("r2", "b", 30.seconds());
        assert_eq!(mgr.purge_expired(), 1);
        assert_eq!(mgr.active_count(), 1);
    }

    #[test]
    fn holder_returns_current() {
        let mgr = DistributedLockManager::new();
        mgr.try_acquire("res", "alice", 30.seconds());
        assert_eq!(mgr.holder("res").as_deref(), Some("alice"));
    }
}
