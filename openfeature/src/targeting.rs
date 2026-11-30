//! Per-targeting-key memo for the AB Testing evaluations the bridge makes.
//!
//! It exists because the plain flag getter is a map read while `evaluate_ab` is
//! a network call: without a memo, an application evaluating flags per request
//! would go from zero round trips to one per evaluation. The OpenFeature
//! specification anticipates provider-side caching - `CACHED` is in the reason
//! set precisely for a value served from a provider cache - so this is
//! sanctioned rather than a workaround.
//!
//! Two properties are load-bearing beyond the caching itself:
//!
//! - **One request per targeting key, not per flag.** A miss evaluates every
//!   flag key the local snapshot holds, so N evaluations in one request cost
//!   one round trip.
//! - **Concurrent misses for the same key coalesce into one request.** Without
//!   this, a burst of parallel evaluations on a cold entry produces a request
//!   each.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use westyx_nexus::NexusError;

/// Bounds how long a targeted result is reused. Thirty seconds keeps a cohort
/// change from appearing not to take effect while collapsing a per-request
/// burst into at most two calls a minute per targeting key.
pub const DEFAULT_TARGETING_TTL: Duration = Duration::from_secs(30);

/// Upper bound on `targeting_ttl` and `addon_suppression` (24 h) so extreme
/// durations like `Duration::MAX` cannot overflow `Instant + Duration`.
pub(crate) const MAX_MEMO_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

/// Bounds how many targeting keys the memo holds at once. A long-lived
/// provider evaluating for many users would otherwise accumulate an entry per
/// user for the process's life.
pub const DEFAULT_MAX_TARGETING_KEYS: usize = 10_000;

/// How long the bridge stops calling `evaluate_ab` after the service reports
/// the AB Testing add-on is not active. A throttle, not a latch: a project that
/// buys the add-on starts getting targeted results within this window with
/// nothing to restart.
pub const DEFAULT_ADDON_SUPPRESSION: Duration = Duration::from_secs(5 * 60);

/// The service's cap for one `evaluate-ab` call. A larger snapshot is split
/// across successive requests.
const MAX_KEYS_PER_REQUEST: usize = 200;

/// Reads the clock. Injectable so the expiry and eviction paths are testable
/// without sleeping.
pub(crate) type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Canonical cache & coalescing key combining `targeting_key` and sorted
/// `(k, v)` cohort attributes so attribute changes never reuse stale cohort
/// decisions.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    targeting_key: String,
    attributes: Vec<(String, String)>,
}

impl CacheKey {
    pub(crate) fn new(targeting_key: &str, attributes: &HashMap<String, String>) -> Self {
        let mut pairs: Vec<(String, String)> = attributes
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        pairs.sort_unstable();
        CacheKey {
            targeting_key: targeting_key.to_string(),
            attributes: pairs,
        }
    }
}

/// What one `evaluate_ab` attempt produced.
///
/// `Clone`, because every caller coalescing onto one in-flight request receives
/// it. `NexusError` is not `Clone` and does not need to be: the three outcomes
/// the bridge distinguishes are "evaluated", "the add-on is not active" and
/// "something else failed", and only the last carries a message, for the debug
/// log.
#[derive(Clone, Debug)]
pub(crate) enum FetchOutcome {
    /// The evaluation succeeded; every requested key is in the map.
    Evaluated(Arc<HashMap<String, bool>>),
    /// The service answered that the AB Testing add-on is not active.
    AddonMissing,
    /// The environment is switched off; `first` is true for the first refusal since a success.
    EnvironmentDisabled { first: bool },
    /// The service is locked down (HTTP 423); `first` is true for the first refusal since a success.
    ServiceLocked { first: bool },
    /// A transport or server failure, with its message for the debug log.
    Failed(Arc<str>),
}

/// One targeting key's evaluated flag set, with the instant it stops being
/// reusable and a generation tag for O(1) FIFO eviction.
struct TargetedEntry {
    values: Arc<HashMap<String, bool>>,
    expires_at: Instant,
    generation: u64,
}

struct MemoState {
    entries: HashMap<CacheKey, TargetedEntry>,
    /// FIFO insertion order of `(key, generation)` for O(1) amortised eviction.
    order: VecDeque<(CacheKey, u64)>,
    next_gen: u64,
    /// Last observed `NexusClient::snapshot_version()`. Advancing it clears
    /// cached entries and environment/service-locked holds.
    last_snapshot_version: u64,
    /// Receivers for the calls currently in flight, one per `(targeting_key, attributes)`.
    inflight: HashMap<CacheKey, watch::Receiver<Option<FetchOutcome>>>,
    /// `Some` while a recent add-on-not-active answer is being honoured.
    addon_missing_until: Option<Instant>,
    /// `Some` while a recent switched-off-environment answer is being honoured.
    environment_off_until: Option<Instant>,
    environment_reported: bool,
    service_locked_until: Option<Instant>,
    service_locked_reported: bool,
}

/// Caches `evaluate_ab` results per targeting key.
pub(crate) struct TargetingMemo {
    ttl: Duration,
    max_keys: usize,
    addon_suppression: Duration,
    clock: Clock,
    state: Mutex<MemoState>,
}

/// Written by hand because the clock is a closure, which has no `Debug`. The
/// output carries the configuration and the live entry count - never a
/// targeting key, which identifies an end user.
impl std::fmt::Debug for TargetingMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (entries, inflight) = {
            let state = lock(&self.state);
            (state.entries.len(), state.inflight.len())
        };
        f.debug_struct("TargetingMemo")
            .field("ttl", &self.ttl)
            .field("max_keys", &self.max_keys)
            .field("addon_suppression", &self.addon_suppression)
            .field("entries", &entries)
            .field("inflight", &inflight)
            .finish()
    }
}

/// A poisoned memo lock must not take the provider down: an evaluation that
/// cannot reach the cache still has an honest answer available from the
/// snapshot. Recovering the guard keeps the panic contained to the evaluation
/// that caused it.
fn lock(state: &Mutex<MemoState>) -> MutexGuard<'_, MemoState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl TargetingMemo {
    pub(crate) fn new(ttl: Duration, max_keys: usize, addon_suppression: Duration) -> Self {
        Self::with_clock(ttl, max_keys, addon_suppression, Arc::new(Instant::now))
    }

    pub(crate) fn with_clock(
        ttl: Duration,
        max_keys: usize,
        addon_suppression: Duration,
        clock: Clock,
    ) -> Self {
        TargetingMemo {
            ttl,
            max_keys,
            addon_suppression,
            clock,
            state: Mutex::new(MemoState {
                entries: HashMap::new(),
                order: VecDeque::new(),
                next_gen: 0,
                last_snapshot_version: 0,
                inflight: HashMap::new(),
                addon_missing_until: None,
                environment_off_until: None,
                environment_reported: false,
                service_locked_until: None,
                service_locked_reported: false,
            }),
        }
    }

    /// Invalidate cached targeting results and clear environment/service-locked
    /// holds whenever the underlying client applies a newer snapshot.
    pub(crate) fn sync_snapshot_version(&self, version: u64) {
        let mut state = lock(&self.state);
        if state.last_snapshot_version == version {
            return;
        }
        state.last_snapshot_version = version;
        state.entries.clear();
        state.order.clear();
        state.environment_off_until = None;
        state.environment_reported = false;
        state.service_locked_until = None;
        state.service_locked_reported = false;
    }

    /// Clear all cached entries and holds (used on provider shutdown).
    pub(crate) fn clear(&self) {
        let mut state = lock(&self.state);
        state.entries.clear();
        state.order.clear();
        state.addon_missing_until = None;
        state.environment_off_until = None;
        state.environment_reported = false;
        state.service_locked_until = None;
        state.service_locked_reported = false;
    }

    /// A live entry's value for one flag.
    ///
    /// `None` means there is nothing usable: either no live entry for this
    /// `(targeting_key, attributes)` pair, or a live entry that does not carry
    /// the flag.
    pub(crate) fn lookup(&self, key: &CacheKey, flag_key: &str) -> Option<bool> {
        let state = lock(&self.state);
        let entry = state.entries.get(key)?;
        if (self.clock)() >= entry.expires_at {
            return None;
        }
        entry.values.get(flag_key).copied()
    }

    /// Whether a recent answer said the add-on is not active, so the bridge
    /// should serve the snapshot without a request.
    pub(crate) fn addon_suppressed(&self) -> bool {
        let state = lock(&self.state);
        state
            .addon_missing_until
            .is_some_and(|until| (self.clock)() < until)
    }

    /// Whether a recent answer said the environment is switched off, so the
    /// bridge should serve the snapshot as stale without a request.
    pub(crate) fn environment_held(&self) -> bool {
        let state = lock(&self.state);
        state
            .environment_off_until
            .is_some_and(|until| (self.clock)() < until)
    }

    /// Start the hold; true for the first refusal since the last success.
    fn hold_environment(&self) -> bool {
        let mut state = lock(&self.state);
        state.environment_off_until = (self.clock)().checked_add(self.addon_suppression);
        !std::mem::replace(&mut state.environment_reported, true)
    }

    /// Whether the service is locked (HTTP 423), so the bridge should serve
    /// the snapshot as stale without a request.
    pub(crate) fn service_locked_held(&self) -> bool {
        let state = lock(&self.state);
        state
            .service_locked_until
            .is_some_and(|until| (self.clock)() < until)
    }

    fn hold_service_locked(&self) -> bool {
        let mut state = lock(&self.state);
        state.service_locked_until = (self.clock)().checked_add(self.addon_suppression);
        !std::mem::replace(&mut state.service_locked_reported, true)
    }

    fn suppress_addon(&self) {
        let mut state = lock(&self.state);
        state.addon_missing_until = (self.clock)().checked_add(self.addon_suppression);
    }

    /// Called on any successful evaluation. Clearing on success - rather than
    /// only letting the window lapse - is what stops the suppression from
    /// behaving like a latch.
    fn clear_addon_suppression(&self) {
        let mut state = lock(&self.state);
        state.addon_missing_until = None;
        state.environment_off_until = None;
        state.environment_reported = false;
        state.service_locked_until = None;
        state.service_locked_reported = false;
    }

    fn store(&self, key: CacheKey, values: Arc<HashMap<String, bool>>) {
        let mut state = lock(&self.state);
        let now = (self.clock)();
        let Some(expires_at) = now.checked_add(self.ttl) else {
            return;
        };
        // Always sweep stale/expired front entries in O(1) amortised so
        // repeated refreshes of a small key set cannot grow `order` unboundedly.
        pop_stale_front(&mut state, now);
        if !state.entries.contains_key(&key) && state.entries.len() >= self.max_keys {
            evict(&mut state, now, self.max_keys);
        }
        state.next_gen = state.next_gen.wrapping_add(1);
        let generation = state.next_gen;
        state.entries.insert(
            key.clone(),
            TargetedEntry {
                values,
                expires_at,
                generation,
            },
        );
        state.order.push_back((key, generation));
        let max_order = self.max_keys.saturating_mul(2).max(16);
        if state.order.len() > max_order {
            let MemoState { entries, order, .. } = &mut *state;
            order.retain(|(k, g)| entries.get(k).is_some_and(|e| e.generation == *g));
        }
    }

    /// Evaluate every key for one `(targeting_key, attributes)` pair, or wait
    /// for the call another task already started for the same one.
    ///
    /// When a Tokio runtime is active, the leader runs on a spawned task so
    /// cancelling one caller's future does not abort the evaluation for other
    /// non-cancelled followers. When polled on a non-Tokio executor, it runs
    /// inline without panicking.
    pub(crate) async fn fetch_once<F, Fut>(
        self: &Arc<Self>,
        key: CacheKey,
        keys: Vec<String>,
        evaluate: F,
    ) -> FetchOutcome
    where
        F: Fn(Vec<String>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<HashMap<String, bool>, NexusError>> + Send + 'static,
    {
        if keys.is_empty() {
            return FetchOutcome::Evaluated(Arc::new(HashMap::new()));
        }

        enum Role {
            Follower(watch::Receiver<Option<FetchOutcome>>),
            Leader(
                watch::Sender<Option<FetchOutcome>>,
                watch::Receiver<Option<FetchOutcome>>,
            ),
        }

        let role = {
            let mut state = lock(&self.state);
            if let Some(existing) = state.inflight.get(&key) {
                Role::Follower(existing.clone())
            } else {
                let (tx, rx) = watch::channel(None);
                state.inflight.insert(key.clone(), rx.clone());
                Role::Leader(tx, rx)
            }
        };

        let mut rx = match role {
            Role::Follower(rx) => rx,
            Role::Leader(tx, rx) => {
                // Construct the guard BEFORE spawning so even a runtime shutdown
                // before the first poll still clears the inflight slot on drop.
                let slot = OwnedInflightGuard {
                    memo: Arc::clone(self),
                    key: key.clone(),
                };
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let memo = Arc::clone(self);
                    let task_key = key.clone();
                    handle.spawn(async move {
                        let _slot = slot;
                        let outcome = memo.run_leader(task_key, &keys, evaluate).await;
                        let _ = tx.send(Some(outcome));
                    });
                    rx
                } else {
                    let _slot = slot;
                    let outcome = self.run_leader(key, &keys, evaluate).await;
                    let _ = tx.send(Some(outcome.clone()));
                    return outcome;
                }
            }
        };

        loop {
            let current = rx.borrow_and_update().clone();
            if let Some(outcome) = current {
                return outcome;
            }
            if rx.changed().await.is_err() {
                return FetchOutcome::Failed(Arc::from(
                    "the coalesced evaluation was dropped before it completed",
                ));
            }
        }
    }

    async fn run_leader<F, Fut>(
        self: &Arc<Self>,
        task_key: CacheKey,
        keys: &[String],
        evaluate: F,
    ) -> FetchOutcome
    where
        F: Fn(Vec<String>) -> Fut,
        Fut: Future<Output = Result<HashMap<String, bool>, NexusError>>,
    {
        match evaluate_all(keys, evaluate).await {
            Ok(values) => {
                let values = Arc::new(values);
                self.clear_addon_suppression();
                self.store(task_key, Arc::clone(&values));
                FetchOutcome::Evaluated(values)
            }
            Err(err) if is_addon_missing(&err) => {
                self.suppress_addon();
                FetchOutcome::AddonMissing
            }
            Err(NexusError::EnvironmentDisabled { .. }) => FetchOutcome::EnvironmentDisabled {
                first: self.hold_environment(),
            },
            Err(NexusError::ServiceLocked { .. }) => FetchOutcome::ServiceLocked {
                first: self.hold_service_locked(),
            },
            Err(err) => FetchOutcome::Failed(Arc::from(err.to_string())),
        }
    }
}

/// Releases a cache key's in-flight slot when the leader finishes, panics, or
/// is dropped before its first poll.
struct OwnedInflightGuard {
    memo: Arc<TargetingMemo>,
    key: CacheKey,
}

impl Drop for OwnedInflightGuard {
    fn drop(&mut self) {
        lock(&self.memo.state).inflight.remove(&self.key);
    }
}

fn pop_stale_front(state: &mut MemoState, now: Instant) {
    while let Some((front_key, front_gen)) = state.order.front() {
        let should_pop = match state.entries.get(front_key) {
            None => true,
            Some(entry) if entry.generation != *front_gen => true,
            Some(entry) if now >= entry.expires_at => true,
            Some(_) => false,
        };
        if !should_pop {
            break;
        }
        if let Some((k, g)) = state.order.pop_front()
            && state.entries.get(&k).is_some_and(|e| e.generation == g)
        {
            state.entries.remove(&k);
        }
    }
}

/// O(1) amortised eviction: pop oldest entries from the FIFO queue (skipping
/// stale generations already overwritten or expired) until below `max_keys`.
fn evict(state: &mut MemoState, now: Instant, max_keys: usize) {
    pop_stale_front(state, now);

    // If still at capacity, evict the single oldest live entry in O(1).
    while state.entries.len() >= max_keys {
        let Some((k, g)) = state.order.pop_front() else {
            break;
        };
        if state.entries.get(&k).is_some_and(|e| e.generation == g) {
            state.entries.remove(&k);
        }
    }
}

/// Splits the key set at the service's per-call cap.
///
/// A partial failure fails the whole call: serving a merge of one successful
/// chunk and one missing chunk would hand back a targeted answer for some flags
/// and a snapshot answer for others inside a single evaluation, with the reason
/// code claiming both were targeted.
pub(crate) async fn evaluate_all<F, Fut>(
    keys: &[String],
    evaluate: F,
) -> Result<HashMap<String, bool>, NexusError>
where
    F: Fn(Vec<String>) -> Fut,
    Fut: Future<Output = Result<HashMap<String, bool>, NexusError>>,
{
    if keys.is_empty() {
        // The endpoint's `keys` field is required and rejects an empty array,
        // and there is nothing to evaluate anyway.
        return Ok(HashMap::new());
    }

    let mut out = HashMap::with_capacity(keys.len());
    for chunk in keys.chunks(MAX_KEYS_PER_REQUEST) {
        let results = evaluate(chunk.to_vec()).await?;
        out.extend(results);
    }
    Ok(out)
}

/// Whether an `evaluate_ab` error is the add-on gate rather than a transport or
/// server failure. The two get different treatment: an absent add-on means the
/// snapshot is authoritative, a transport failure means it is merely the best
/// available answer.
pub(crate) fn is_addon_missing(err: &NexusError) -> bool {
    matches!(err, NexusError::AbAddonNotAvailable)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A clock the test moves by hand, so expiry and eviction are exercised
    /// without sleeping.
    #[derive(Clone)]
    struct TestClock(Arc<Mutex<Instant>>);

    impl TestClock {
        fn new() -> Self {
            TestClock(Arc::new(Mutex::new(Instant::now())))
        }

        fn advance(&self, by: Duration) {
            let mut now = self.0.lock().expect("test clock");
            *now += by;
        }

        fn as_clock(&self) -> Clock {
            let inner = Arc::clone(&self.0);
            Arc::new(move || *inner.lock().expect("test clock"))
        }
    }

    fn memo(clock: &TestClock, ttl_secs: u64, max_keys: usize) -> Arc<TargetingMemo> {
        Arc::new(TargetingMemo::with_clock(
            Duration::from_secs(ttl_secs),
            max_keys,
            Duration::from_secs(300),
            clock.as_clock(),
        ))
    }

    fn ck(user: &str) -> CacheKey {
        CacheKey::new(user, &HashMap::new())
    }

    fn values(pairs: &[(&str, bool)]) -> Arc<HashMap<String, bool>> {
        Arc::new(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), *v))
                .collect::<HashMap<_, _>>(),
        )
    }

    #[test]
    fn a_stored_entry_is_returned_until_it_expires() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        memo.store(ck("user-1"), values(&[("checkout", true)]));

        assert_eq!(memo.lookup(&ck("user-1"), "checkout"), Some(true));
        clock.advance(Duration::from_secs(29));
        assert_eq!(memo.lookup(&ck("user-1"), "checkout"), Some(true));
        clock.advance(Duration::from_secs(1));
        assert_eq!(
            memo.lookup(&ck("user-1"), "checkout"),
            None,
            "expired at the TTL"
        );
    }

    /// A live entry that does not carry the flag is not a targeted `false`. The
    /// distinction matters: reading it as `false` would override a caller's
    /// `true` default for a flag the entry simply never covered.
    #[test]
    fn a_live_entry_missing_the_flag_is_not_a_false() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        memo.store(ck("user-1"), values(&[("checkout", true)]));

        assert_eq!(memo.lookup(&ck("user-1"), "some-other-flag"), None);
        assert_eq!(memo.lookup(&ck("user-2"), "checkout"), None);
    }

    #[test]
    fn the_memo_is_bounded_and_evicts_the_earliest_expiring_entry() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 2);

        memo.store(ck("oldest"), values(&[("f", true)]));
        clock.advance(Duration::from_secs(1));
        memo.store(ck("newer"), values(&[("f", true)]));
        clock.advance(Duration::from_secs(1));
        memo.store(ck("newest"), values(&[("f", true)]));

        assert_eq!(
            memo.lookup(&ck("oldest"), "f"),
            None,
            "evicted to make room"
        );
        assert_eq!(memo.lookup(&ck("newer"), "f"), Some(true));
        assert_eq!(memo.lookup(&ck("newest"), "f"), Some(true));
    }

    /// Expired entries are swept before anything live is dropped, so the usual
    /// case costs no live entry at all.
    #[test]
    fn expired_entries_are_swept_before_a_live_one_is_dropped() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 2);

        memo.store(ck("stale-1"), values(&[("f", true)]));
        memo.store(ck("stale-2"), values(&[("f", true)]));
        clock.advance(Duration::from_secs(31));
        memo.store(ck("fresh"), values(&[("f", true)]));

        assert_eq!(memo.lookup(&ck("fresh"), "f"), Some(true));
    }

    #[test]
    fn addon_suppression_expires_on_its_own() {
        let clock = TestClock::new();
        let memo = TargetingMemo::with_clock(
            Duration::from_secs(30),
            10,
            Duration::from_secs(300),
            clock.as_clock(),
        );

        assert!(!memo.addon_suppressed());
        memo.suppress_addon();
        assert!(memo.addon_suppressed());

        clock.advance(Duration::from_secs(299));
        assert!(memo.addon_suppressed());
        clock.advance(Duration::from_secs(1));
        assert!(
            !memo.addon_suppressed(),
            "a throttle, not a latch: it lapses without anything being restarted"
        );
    }

    #[tokio::test]
    async fn a_locked_service_holds_and_reports_once() {
        let memo = Arc::new(TargetingMemo::new(
            Duration::from_secs(30),
            100,
            Duration::from_secs(300),
        ));
        let keys = vec!["f".to_string()];
        let locked = || async {
            Err(NexusError::ServiceLocked {
                operation: "evaluate_ab",
            })
        };
        assert!(matches!(
            memo.fetch_once(ck("u1"), keys.clone(), move |_| locked())
                .await,
            FetchOutcome::ServiceLocked { first: true }
        ));
        assert!(memo.service_locked_held());
        assert!(matches!(
            memo.fetch_once(ck("u2"), keys, move |_| locked()).await,
            FetchOutcome::ServiceLocked { first: false }
        ));
    }

    #[tokio::test]
    async fn a_switched_off_environment_holds_and_reports_once() {
        let memo = Arc::new(TargetingMemo::new(
            Duration::from_secs(30),
            100,
            Duration::from_secs(300),
        ));
        let keys = vec!["f".to_string()];
        let off = || async {
            Err(NexusError::EnvironmentDisabled {
                operation: "evaluate_ab",
            })
        };
        assert!(matches!(
            memo.fetch_once(ck("u1"), keys.clone(), move |_| off())
                .await,
            FetchOutcome::EnvironmentDisabled { first: true }
        ));
        assert!(memo.environment_held());
        assert!(matches!(
            memo.fetch_once(ck("u2"), keys, move |_| off()).await,
            FetchOutcome::EnvironmentDisabled { first: false }
        ));
        memo.clear_addon_suppression();
        assert!(!memo.environment_held());
    }

    #[test]
    fn any_success_clears_the_addon_suppression() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);

        memo.suppress_addon();
        assert!(memo.addon_suppressed());
        memo.clear_addon_suppression();
        assert!(!memo.addon_suppressed());
    }

    #[tokio::test]
    async fn a_successful_fetch_stores_the_result_and_clears_suppression() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        memo.suppress_addon();

        let outcome = memo
            .fetch_once(ck("user-1"), vec!["checkout".to_string()], |_| async {
                Ok(HashMap::from([("checkout".to_string(), true)]))
            })
            .await;

        assert!(matches!(outcome, FetchOutcome::Evaluated(_)));
        assert_eq!(memo.lookup(&ck("user-1"), "checkout"), Some(true));
        assert!(!memo.addon_suppressed());
    }

    #[tokio::test]
    async fn an_addon_missing_answer_suppresses_without_storing() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);

        let outcome = memo
            .fetch_once(ck("user-1"), vec!["checkout".to_string()], |_| async {
                Err(NexusError::AbAddonNotAvailable)
            })
            .await;

        assert!(matches!(outcome, FetchOutcome::AddonMissing));
        assert!(memo.addon_suppressed());
        assert_eq!(memo.lookup(&ck("user-1"), "checkout"), None);
    }

    #[tokio::test]
    async fn a_transport_failure_neither_stores_nor_suppresses() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);

        let outcome = memo
            .fetch_once(ck("user-1"), vec!["checkout".to_string()], |_| async {
                Err(NexusError::RateLimited)
            })
            .await;

        assert!(matches!(outcome, FetchOutcome::Failed(_)));
        assert!(
            !memo.addon_suppressed(),
            "a rate limit says nothing about the add-on"
        );
        assert_eq!(memo.lookup(&ck("user-1"), "checkout"), None);
    }

    /// Concurrent misses for one targeting key produce one request. Without
    /// this, a burst of parallel evaluations on a cold entry costs a request
    /// each - which is what makes a per-user provider unaffordable.
    #[tokio::test]
    async fn concurrent_misses_for_one_key_coalesce_into_one_request() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        let calls = Arc::new(AtomicUsize::new(0));

        let make_eval = || {
            let calls = Arc::clone(&calls);
            move |_keys: Vec<String>| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Ok(HashMap::from([("checkout".to_string(), true)]))
                }
            }
        };

        let keys = vec!["checkout".to_string()];
        let (a, b, c) = tokio::join!(
            memo.fetch_once(ck("user-1"), keys.clone(), make_eval()),
            memo.fetch_once(ck("user-1"), keys.clone(), make_eval()),
            memo.fetch_once(ck("user-1"), keys, make_eval()),
        );

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "one request for three misses"
        );
        for outcome in [a, b, c] {
            match outcome {
                FetchOutcome::Evaluated(values) => {
                    assert_eq!(values.get("checkout"), Some(&true));
                }
                other => panic!("every caller gets the leader's result, got {other:?}"),
            }
        }
    }

    /// Two different targeting keys are two different users; they must not
    /// share a request or an answer.
    #[tokio::test]
    async fn different_targeting_keys_do_not_coalesce() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        let calls = Arc::new(AtomicUsize::new(0));

        let make_eval = || {
            let calls = Arc::clone(&calls);
            move |_keys: Vec<String>| {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::task::yield_now().await;
                    Ok(HashMap::from([("checkout".to_string(), true)]))
                }
            }
        };

        let keys = vec!["checkout".to_string()];
        tokio::join!(
            memo.fetch_once(ck("user-1"), keys.clone(), make_eval()),
            memo.fetch_once(ck("user-2"), keys, make_eval()),
        );

        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn different_attributes_for_same_user_do_not_collide_in_cache() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        let free = CacheKey::new("user-1", &HashMap::from([("plan".into(), "free".into())]));
        let pro = CacheKey::new("user-1", &HashMap::from([("plan".into(), "pro".into())]));

        memo.store(free.clone(), values(&[("feature", false)]));
        memo.store(pro.clone(), values(&[("feature", true)]));

        assert_eq!(memo.lookup(&free, "feature"), Some(false));
        assert_eq!(memo.lookup(&pro, "feature"), Some(true));
    }

    #[test]
    fn snapshot_version_advance_invalidates_cache_and_clears_holds() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        memo.sync_snapshot_version(1);
        memo.store(ck("user-1"), values(&[("f", true)]));
        memo.hold_environment();
        memo.hold_service_locked();
        assert!(memo.environment_held());
        assert!(memo.service_locked_held());

        memo.sync_snapshot_version(2);
        assert_eq!(memo.lookup(&ck("user-1"), "f"), None);
        assert!(!memo.environment_held());
        assert!(!memo.service_locked_held());
    }

    #[tokio::test]
    async fn empty_keys_in_fetch_once_does_not_clear_addon_suppression() {
        let clock = TestClock::new();
        let memo = memo(&clock, 30, 10);
        memo.suppress_addon();
        assert!(memo.addon_suppressed());

        let outcome = memo
            .fetch_once(ck("user-1"), vec![], |_| async {
                panic!("must not call evaluate when keys is empty")
            })
            .await;
        assert!(matches!(outcome, FetchOutcome::Evaluated(m) if m.is_empty()));
        assert!(memo.addon_suppressed());
    }

    /// The service caps one call at 200 keys, so a larger snapshot is split -
    /// and the results are merged, not replaced.
    #[tokio::test]
    async fn a_large_snapshot_is_split_at_the_service_cap() {
        let keys: Vec<String> = (0..450).map(|i| format!("flag-{i}")).collect();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));

        let merged = evaluate_all(&keys, |chunk| {
            let calls = Arc::clone(&calls);
            let seen = Arc::clone(&seen);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                seen.lock().expect("seen").push(chunk.len());
                Ok(chunk.into_iter().map(|k| (k, true)).collect())
            }
        })
        .await
        .expect("chunked evaluation");

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(*seen.lock().expect("seen"), vec![200, 200, 50]);
        assert_eq!(merged.len(), 450, "every chunk's results are kept");
    }

    /// A partial failure fails the whole call: half a targeted answer merged
    /// with half a snapshot answer, both reported as targeted, is worse than
    /// falling back cleanly.
    #[tokio::test]
    async fn a_failed_chunk_fails_the_whole_evaluation() {
        let keys: Vec<String> = (0..250).map(|i| format!("flag-{i}")).collect();
        let calls = Arc::new(AtomicUsize::new(0));

        let result = evaluate_all(&keys, |chunk| {
            let calls = Arc::clone(&calls);
            async move {
                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(chunk.into_iter().map(|k| (k, true)).collect())
                } else {
                    Err(NexusError::RateLimited)
                }
            }
        })
        .await;

        assert!(result.is_err());
    }

    /// The endpoint's `keys` field is required and rejects an empty array, so
    /// an empty snapshot must not produce a request at all.
    #[tokio::test]
    async fn an_empty_key_set_makes_no_request() {
        let calls = Arc::new(AtomicUsize::new(0));

        let merged = evaluate_all(&[], |chunk| {
            let calls = Arc::clone(&calls);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(chunk.into_iter().map(|k| (k, true)).collect())
            }
        })
        .await
        .expect("no request, no failure");

        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(merged.is_empty());
    }
}
