use std::collections::HashMap;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Timelike, Utc};
use uuid::Uuid;

use crate::api::response::PaginatedResponse;
use crate::error::{AppError, AppResult};
use crate::models::attestation::{
    AttestationFailure, AttestationResult, CorrelationType, FailureResultFilter, FailureType,
    Incident, PipelineResult, TimelineBucket,
};

/// Default page size for the paginated failure list (FR-112), aligned
/// with the frontend entries-per-page default (FR-111).
pub const DEFAULT_FAILURES_PAGE_SIZE: u64 = 5;

/// Default maximum page size for the paginated failure list (FR-112).
/// Deployments may lower or raise it via `FailureFilter::max_page_size`
/// (the handler resolves it from `ATTESTATION_FAILURES_MAX_PAGE_SIZE`).
pub const MAX_FAILURES_PAGE_SIZE: u64 = 100;

/// Default page size for the paginated incident list (FR-122), aligned
/// with the frontend entries-per-page default (FR-121).
pub const DEFAULT_INCIDENTS_PAGE_SIZE: u64 = 5;

/// Default maximum page size for the paginated incident list (FR-122).
/// Deployments may lower or raise it via `IncidentFilter::max_page_size`
/// (the handler resolves it from `INCIDENTS_MAX_PAGE_SIZE`).
pub const MAX_INCIDENTS_PAGE_SIZE: u64 = 100;

/// Filter carried through `AttestationRepository::correlate_incidents`
/// (FR-122): optional correlation type and the requested page.
/// Implementations filter first, then slice exactly one page, so
/// totals always describe the filtered set. This is the sole backing
/// query for FR-121, ordered newest-first by `created_at` with `id`
/// as the deterministic tie-break, and counts individual incidents.
#[derive(Debug, Clone, PartialEq)]
pub struct IncidentFilter {
    pub page: u64,
    pub page_size: u64,
    pub max_page_size: u64,
    pub correlation_type: Option<CorrelationType>,
    pub include_orphans: bool,
}

impl IncidentFilter {
    /// Unfiltered first page with the FR-122 defaults.
    pub fn new() -> Self {
        Self {
            page: 1,
            page_size: DEFAULT_INCIDENTS_PAGE_SIZE,
            max_page_size: MAX_INCIDENTS_PAGE_SIZE,
            correlation_type: None,
            include_orphans: false,
        }
    }

    /// Page actually served (1-based; zero clamps to the first page).
    pub fn served_page(&self) -> u64 {
        self.page.max(1)
    }

    /// Page size actually served: never below 1, never above the cap.
    pub fn served_page_size(&self) -> u64 {
        self.page_size.clamp(1, self.max_page_size.max(1))
    }

    /// Offset of the served page within the filtered set.
    pub fn offset(&self) -> u64 {
        (self.served_page() - 1).saturating_mul(self.served_page_size())
    }

    /// Wrap one served page with pagination metadata computed over the
    /// filtered set (`total_items` counts every match, not this page).
    pub fn paginated(&self, items: Vec<Incident>, total_items: u64) -> PaginatedResponse<Incident> {
        let page_size = self.served_page_size();
        PaginatedResponse {
            items,
            page: self.served_page(),
            page_size,
            total_items,
            total_pages: total_items.div_ceil(page_size),
        }
    }
}

impl Default for IncidentFilter {
    fn default() -> Self {
        Self::new()
    }
}

/// Generate deterministic mock incidents for testing and demo seeding
/// (FR-121/FR-122). The first 33 are `Temporal` (to satisfy the
/// `?correlation_type=Temporal → 33/2` fixture), the remainder cycle
/// through `Causal`, `Topological`, and `PolicyLinked`. Ordering is
/// already `created_at DESC, id ASC` so pagination is deterministic.
pub fn mock_incidents(count: usize) -> Vec<Incident> {
    let now = Utc::now();
    let mut incidents = Vec::with_capacity(count);
    for i in 0..count {
        let correlation_type = if i < 33 {
            CorrelationType::Temporal
        } else {
            match (i - 33) % 3 {
                0 => CorrelationType::Causal,
                1 => CorrelationType::Topological,
                _ => CorrelationType::PolicyLinked,
            }
        };
        let id = Uuid::new_v5(
            &Uuid::NAMESPACE_OID,
            format!("incident-{}-{:?}", i, correlation_type).as_bytes(),
        );
        incidents.push(Incident {
            id,
            correlation_type,
            severity: "high".into(),
            affected_agents: vec![format!("agent-{}", i % 50)],
            failure_type: FailureType::QuoteInvalid,
            created_at: now - Duration::minutes(i as i64),
            updated_at: now - Duration::minutes(i as i64),
            failure_count: 1,
            root_cause: Some("test root cause".into()),
            recommended_action: Some("investigate".into()),
            audit_link: None,
            status: "open".into(),
            orphan: false,
        });
    }
    incidents.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    incidents
}

/// Filter carried through `AttestationRepository::list_failures`
/// (FR-112): time range, optional FR-110 result category, and the
/// requested page. Implementations filter first, then slice exactly
/// one page, so totals always describe the filtered set.
#[derive(Debug, Clone, PartialEq)]
pub struct FailureFilter {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub result: Option<FailureResultFilter>,
    pub page: u64,
    pub page_size: u64,
    pub max_page_size: u64,
}

impl FailureFilter {
    /// Unfiltered first page with the FR-112 defaults.
    pub fn new(start: DateTime<Utc>, end: DateTime<Utc>) -> Self {
        Self {
            start,
            end,
            result: None,
            page: 1,
            page_size: DEFAULT_FAILURES_PAGE_SIZE,
            max_page_size: MAX_FAILURES_PAGE_SIZE,
        }
    }

    /// Page actually served (1-based; zero clamps to the first page).
    pub fn served_page(&self) -> u64 {
        self.page.max(1)
    }

    /// Page size actually served: never below 1, never above the cap.
    pub fn served_page_size(&self) -> u64 {
        self.page_size.clamp(1, self.max_page_size.max(1))
    }

    /// Offset of the served page within the filtered set.
    pub fn offset(&self) -> u64 {
        (self.served_page() - 1).saturating_mul(self.served_page_size())
    }

    /// Wrap one served page with pagination metadata computed over the
    /// filtered set (`total_items` counts every match, not this page).
    pub fn paginated(
        &self,
        items: Vec<AttestationFailure>,
        total_items: u64,
    ) -> PaginatedResponse<AttestationFailure> {
        let page_size = self.served_page_size();
        PaginatedResponse {
            items,
            page: self.served_page(),
            page_size,
            total_items,
            total_pages: total_items.div_ceil(page_size),
        }
    }
}

#[async_trait]
pub trait AttestationRepository: Send + Sync + 'static {
    async fn store_result(&self, result: &AttestationResult) -> AppResult<()>;
    async fn query_timeline(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        total_successful: u64,
        total_failed: u64,
        total_timed_out: u64,
    ) -> AppResult<Vec<TimelineBucket>>;
    async fn get_pipeline(&self, agent_id: Uuid) -> AppResult<Vec<PipelineResult>>;
    /// One page of derived failure records (FR-112). Filtering
    /// (range + result) applies before slicing, and `page_size` is
    /// capped at `filter.max_page_size`. Pages beyond the last return
    /// empty items with correct totals, never an error.
    async fn list_failures(
        &self,
        filter: FailureFilter,
    ) -> AppResult<PaginatedResponse<AttestationFailure>>;
    /// Stored unsuccessful results for `GET /api/attestations`
    /// history (FR-024), newest first. The FR-112 failures endpoint
    /// deliberately does not use this unbounded read.
    async fn list_failure_results(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<Vec<AttestationResult>>;
    /// One page of correlated incidents (FR-122). Filtering
    /// (correlation_type) applies before slicing, and `page_size` is
    /// capped at `filter.max_page_size`. Pages beyond the last return
    /// empty items with correct totals, never an error. This is the
    /// sole backing query for FR-121, ordered newest-first
    /// (`created_at DESC, id ASC`), and counts individual incidents.
    async fn correlate_incidents(
        &self,
        filter: IncidentFilter,
    ) -> AppResult<PaginatedResponse<Incident>>;
    async fn get_incident(&self, id: Uuid) -> AppResult<Option<Incident>>;
    async fn query_counts(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<(u64, u64, u64)>;
    async fn count_agent_failures(
        &self,
        agent_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<u64>;
    async fn seed_if_empty(&self) {}
}

/// Distribute `total` events across `n` buckets with deterministic variation.
///
/// Uses a simple hash-like pattern so the chart looks natural rather than
/// flat. The output always sums exactly to `total`.
fn distribute_with_variation(total: u64, n: u64) -> Vec<u64> {
    if n == 0 {
        return vec![];
    }
    if total == 0 {
        return vec![0; n as usize];
    }

    let mut raw: Vec<f64> = Vec::with_capacity(n as usize);
    for i in 0..n {
        let wave = 1.0 + 0.5 * ((i as f64) * 0.9).sin();
        let hash = ((i.wrapping_mul(2654435761)) >> 16) % 100;
        let jitter = 0.7 + (hash as f64) / 100.0 * 0.6;
        raw.push(wave * jitter);
    }

    let sum: f64 = raw.iter().sum();
    let mut buckets: Vec<u64> = raw
        .iter()
        .map(|w| (w / sum * total as f64) as u64)
        .collect();

    let assigned: u64 = buckets.iter().sum();
    let mut remainder = total.saturating_sub(assigned);
    if remainder > 0 {
        let mut fractionals: Vec<(usize, f64)> = raw
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let exact = w / sum * total as f64;
                (i, exact - exact.floor())
            })
            .collect();
        fractionals.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        for (idx, _) in fractionals {
            if remainder == 0 {
                break;
            }
            buckets[idx] += 1;
            remainder -= 1;
        }
    }

    buckets
}

const MAX_IN_MEMORY_RESULTS: usize = 100_000;
const DRAIN_TARGET: usize = 80_000;

pub struct FallbackAttestationRepository {
    results: RwLock<Vec<AttestationResult>>,
    incidents: RwLock<Vec<Incident>>,
}

impl FallbackAttestationRepository {
    pub fn new() -> Self {
        Self {
            results: RwLock::new(Vec::new()),
            incidents: RwLock::new(Vec::new()),
        }
    }

    /// In-memory repository pre-populated with 200 mock incidents
    /// (FR-121/FR-122 demo data). Mirrors `InMemoryAlertRepository::new_with_seed_data`.
    pub fn new_with_seed_data() -> Self {
        let repo = Self::new();
        repo.seed_incidents(200);
        repo
    }

    /// Insert an incident directly (test helper / future correlation engine).
    pub fn insert_incident(&self, incident: Incident) {
        self.incidents.write().unwrap().push(incident);
    }

    /// Seed `count` synthetic incidents with deterministic ordering
    /// (newest-first by `created_at`, `id` tie-break) and correlation
    /// distribution matching the FR-122 test fixtures: the first 33 are
    /// Temporal, the remainder cycle through the other types. Used by
    /// pagination tests to generate 200 or 100_000 incidents without
    /// manual per-incident construction.
    pub fn seed_incidents(&self, count: usize) {
        let mut incidents = self.incidents.write().unwrap();
        *incidents = mock_incidents(count);
    }

    /// Clear all stored incidents (test helper).
    pub fn clear_incidents(&self) {
        self.incidents.write().unwrap().clear();
    }
}

impl Default for FallbackAttestationRepository {
    fn default() -> Self {
        Self::new()
    }
}

fn in_range(ts: &DateTime<Utc>, start: &DateTime<Utc>, end: &DateTime<Utc>) -> bool {
    ts >= start && ts <= end
}

impl FallbackAttestationRepository {
    /// Stored failures matching range + optional result category,
    /// newest first with ID as the stable tiebreaker so consecutive
    /// pages never overlap or skip entries (FR-112).
    fn failure_results(
        &self,
        start: &DateTime<Utc>,
        end: &DateTime<Utc>,
        result: Option<FailureResultFilter>,
    ) -> Vec<AttestationResult> {
        let results = self.results.read().unwrap();
        let mut failures: Vec<AttestationResult> = results
            .iter()
            .filter(|r| {
                !r.success
                    && in_range(&r.timestamp, start, end)
                    && result.map_or(true, |category| category.matches(r))
            })
            .cloned()
            .collect();
        failures.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| a.id.cmp(&b.id)));
        failures
    }

    /// Incidents matching the optional correlation type and orphan
    /// inclusion, ordered newest-first by `created_at` with
    /// deterministic `id` tie-break (FR-122, FR-026/122 SDD 3.3.6).
    /// Filtering applies before pagination so totals describe the
    /// filtered set.
    fn incident_results(
        &self,
        correlation_type: Option<CorrelationType>,
        include_orphans: bool,
    ) -> Vec<Incident> {
        let incidents = self.incidents.read().unwrap();
        let mut filtered: Vec<Incident> = incidents
            .iter()
            .filter(|incident| {
                correlation_type.map_or(true, |filter| incident.correlation_type == filter)
                    && (include_orphans || !incident.orphan)
            })
            .cloned()
            .collect();
        filtered.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.id.cmp(&b.id))
        });
        filtered
    }
}

#[async_trait]
impl AttestationRepository for FallbackAttestationRepository {
    async fn store_result(&self, result: &AttestationResult) -> AppResult<()> {
        let mut results = self.results.write().unwrap();
        results.push(result.clone());
        if results.len() > MAX_IN_MEMORY_RESULTS {
            let drain_count = results.len() - DRAIN_TARGET;
            results.drain(..drain_count);
        }
        Ok(())
    }

    async fn query_timeline(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        total_successful: u64,
        total_failed: u64,
        total_timed_out: u64,
    ) -> AppResult<Vec<TimelineBucket>> {
        use crate::models::attestation::FailureType;

        let results = self.results.read().unwrap();
        let in_range_results: Vec<&AttestationResult> = results
            .iter()
            .filter(|r| in_range(&r.timestamp, &start, &end))
            .collect();

        if !in_range_results.is_empty() {
            let mut hourly: HashMap<DateTime<Utc>, (u64, u64, u64)> = HashMap::new();
            for r in &in_range_results {
                let hour = r
                    .timestamp
                    .date_naive()
                    .and_hms_opt(r.timestamp.hour(), 0, 0)
                    .map(|naive| DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc))
                    .unwrap_or(r.timestamp);
                let entry = hourly.entry(hour).or_insert((0, 0, 0));
                if r.success {
                    entry.0 += 1;
                } else if r.failure_type == Some(FailureType::Timeout) {
                    entry.2 += 1;
                } else {
                    entry.1 += 1;
                }
            }
            let mut buckets: Vec<TimelineBucket> = hourly
                .into_iter()
                .map(|(hour, (successful, failed, timed_out))| TimelineBucket {
                    hour,
                    successful,
                    failed,
                    timed_out,
                })
                .collect();
            buckets.sort_by_key(|b| b.hour);
            return Ok(buckets);
        }

        let total_hours = (end - start).num_hours().max(1) as u64;

        let start_hour = start
            .date_naive()
            .and_hms_opt(start.hour(), 0, 0)
            .unwrap_or(start.naive_utc());
        let start_hour = DateTime::<Utc>::from_naive_utc_and_offset(start_hour, Utc);

        let success_weights = distribute_with_variation(total_successful, total_hours);
        let fail_weights = distribute_with_variation(total_failed, total_hours);
        let timeout_weights = distribute_with_variation(total_timed_out, total_hours);

        let mut buckets = Vec::with_capacity(total_hours as usize);
        for i in 0..total_hours {
            let hour = start_hour + Duration::hours(i as i64);
            buckets.push(TimelineBucket {
                hour,
                successful: success_weights[i as usize],
                failed: fail_weights[i as usize],
                timed_out: timeout_weights[i as usize],
            });
        }

        Ok(buckets)
    }

    async fn get_pipeline(&self, _agent_id: Uuid) -> AppResult<Vec<PipelineResult>> {
        Err(AppError::Internal("not implemented".into()))
    }

    async fn list_failures(
        &self,
        filter: FailureFilter,
    ) -> AppResult<PaginatedResponse<AttestationFailure>> {
        let failures = self.failure_results(&filter.start, &filter.end, filter.result);
        let total_items = failures.len() as u64;
        let offset = filter.offset() as usize;
        let items = failures
            .into_iter()
            .skip(offset)
            .take(filter.served_page_size() as usize)
            .map(|result| AttestationFailure::from(&result))
            .collect();
        Ok(filter.paginated(items, total_items))
    }

    async fn list_failure_results(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<Vec<AttestationResult>> {
        Ok(self.failure_results(&start, &end, None))
    }

    async fn correlate_incidents(
        &self,
        filter: IncidentFilter,
    ) -> AppResult<PaginatedResponse<Incident>> {
        let incidents = self.incident_results(filter.correlation_type, filter.include_orphans);
        let total_items = incidents.len() as u64;
        let offset = filter.offset() as usize;
        let items = incidents
            .into_iter()
            .skip(offset)
            .take(filter.served_page_size() as usize)
            .collect();
        Ok(filter.paginated(items, total_items))
    }

    async fn get_incident(&self, id: Uuid) -> AppResult<Option<Incident>> {
        let incidents = self.incidents.read().unwrap();
        Ok(incidents.iter().find(|incident| incident.id == id).cloned())
    }

    async fn query_counts(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<(u64, u64, u64)> {
        use crate::models::attestation::FailureType;

        let results = self.results.read().unwrap();
        let mut successful = 0u64;
        let mut failed = 0u64;
        let mut timed_out = 0u64;
        for r in results.iter() {
            if in_range(&r.timestamp, &start, &end) {
                if r.success {
                    successful += 1;
                } else if r.failure_type == Some(FailureType::Timeout) {
                    timed_out += 1;
                } else {
                    failed += 1;
                }
            }
        }
        Ok((successful, failed, timed_out))
    }

    async fn count_agent_failures(
        &self,
        agent_id: Uuid,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> AppResult<u64> {
        let results = self.results.read().unwrap();
        let count = results
            .iter()
            .filter(|r| {
                r.agent_id == agent_id && !r.success && in_range(&r.timestamp, &start, &end)
            })
            .count();
        Ok(count as u64)
    }

    async fn seed_if_empty(&self) {
        let should_seed = {
            let incidents = self.incidents.read().unwrap();
            incidents.is_empty()
        };
        if should_seed {
            self.seed_incidents(200);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::attestation::{CorrelationType, FailureType, Incident};

    fn make_result(success: bool) -> AttestationResult {
        AttestationResult {
            id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            success,
            failure_type: if success {
                None
            } else {
                Some(FailureType::QuoteInvalid)
            },
            failure_reason: if success {
                None
            } else {
                Some("test failure".into())
            },
            latency_ms: 42,
            verifier_id: "verifier-1".into(),
        }
    }

    #[test]
    fn distribute_with_variation_sums_correctly() {
        let total = 100;
        let buckets = distribute_with_variation(total, 24);
        assert_eq!(buckets.len(), 24);
        assert_eq!(buckets.iter().sum::<u64>(), total);
    }

    #[test]
    fn distribute_with_variation_handles_zero_total() {
        let buckets = distribute_with_variation(0, 10);
        assert_eq!(buckets, vec![0; 10]);
    }

    #[test]
    fn distribute_with_variation_handles_zero_buckets() {
        let buckets = distribute_with_variation(100, 0);
        assert!(buckets.is_empty());
    }

    #[tokio::test]
    async fn fallback_query_timeline_produces_correct_buckets() {
        let repo = FallbackAttestationRepository::new();
        let end = Utc::now();
        let start = end - Duration::hours(24);

        let buckets = repo.query_timeline(start, end, 100, 10, 4).await.unwrap();
        assert_eq!(buckets.len(), 24);

        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        let total_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();
        assert_eq!(total_success, 100);
        assert_eq!(total_failed, 10);
        assert_eq!(total_timed_out, 4);
    }

    #[tokio::test]
    async fn fallback_store_and_query_counts() {
        let repo = FallbackAttestationRepository::new();

        for _ in 0..5 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&make_result(false)).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();
        assert_eq!(successful, 5);
        assert_eq!(failed, 3);
        assert_eq!(timed_out, 0);
    }

    fn failure_filter(start: DateTime<Utc>, end: DateTime<Utc>) -> FailureFilter {
        FailureFilter::new(start, end)
    }

    #[tokio::test]
    async fn fallback_store_and_list_failures() {
        let repo = FallbackAttestationRepository::new();

        repo.store_result(&make_result(true)).await.unwrap();
        repo.store_result(&make_result(false)).await.unwrap();
        repo.store_result(&make_result(false)).await.unwrap();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let page = repo
            .list_failures(failure_filter(start, end))
            .await
            .unwrap();
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.total_items, 2);
        assert_eq!(page.total_pages, 1);
        assert_eq!(page.page, 1);
        assert_eq!(page.page_size, DEFAULT_FAILURES_PAGE_SIZE);
    }

    #[tokio::test]
    async fn fallback_list_failures_paginates_and_filters_by_result() {
        let repo = FallbackAttestationRepository::new();
        let now = Utc::now();
        for i in 0..33 {
            let mut failed = make_result(false);
            failed.timestamp = now - Duration::minutes(i);
            repo.store_result(&failed).await.unwrap();
        }
        for _ in 0..5 {
            let mut timeout = make_timeout_result();
            timeout.timestamp = now;
            repo.store_result(&timeout).await.unwrap();
        }

        let start = now - Duration::hours(1);
        let end = now + Duration::hours(1);

        let mut filter = failure_filter(start, end);
        filter.result = Some(FailureResultFilter::Failed);
        let page = repo.list_failures(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 7);
        assert!(page
            .items
            .iter()
            .all(|f| f.failure_type != FailureType::Timeout));

        filter.page = 2;
        let page = repo.list_failures(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 5);
        assert_eq!(page.total_items, 33);

        filter.page = 99;
        let page = repo.list_failures(filter).await.unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 7);
    }

    #[tokio::test]
    async fn fallback_list_failures_clamps_page_size_to_cap() {
        let repo = FallbackAttestationRepository::new();
        for _ in 0..15 {
            repo.store_result(&make_result(false)).await.unwrap();
        }
        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);

        let mut filter = failure_filter(start, end);
        filter.page_size = 5_000;
        filter.max_page_size = 10;
        let page = repo.list_failures(filter).await.unwrap();
        assert_eq!(page.page_size, 10);
        assert_eq!(page.items.len(), 10);
        assert_eq!(page.total_items, 15);
        assert_eq!(page.total_pages, 2);
    }

    #[tokio::test]
    async fn fallback_list_failures_ordering_is_stable_across_pages() {
        let repo = FallbackAttestationRepository::new();
        let timestamp = Utc::now();
        let mut ids = Vec::new();
        for _ in 0..6 {
            let mut failed = make_result(false);
            failed.timestamp = timestamp;
            ids.push((failed.id, failed.agent_id));
            repo.store_result(&failed).await.unwrap();
        }
        ids.sort();

        let start = timestamp - Duration::hours(1);
        let end = timestamp + Duration::hours(1);
        let mut seen = Vec::new();
        for page_number in 1..=3 {
            let mut filter = failure_filter(start, end);
            filter.page = page_number;
            filter.page_size = 2;
            let page = repo.list_failures(filter).await.unwrap();
            assert_eq!(page.items.len(), 2);
            seen.extend(page.items.iter().map(|f| f.agent_id));
        }
        let expected: Vec<Uuid> = ids.iter().map(|(_, agent_id)| *agent_id).collect();
        assert_eq!(seen, expected, "same-timestamp rows must order by ID");
    }

    #[tokio::test]
    async fn fallback_query_timeline_uses_stored_data() {
        let repo = FallbackAttestationRepository::new();

        for _ in 0..5 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&make_result(false)).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let buckets = repo.query_timeline(start, end, 0, 0, 0).await.unwrap();

        assert!(!buckets.is_empty());
        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        assert_eq!(total_success, 5);
        assert_eq!(total_failed, 2);
    }

    #[tokio::test]
    async fn fallback_query_timeline_falls_back_when_empty() {
        let repo = FallbackAttestationRepository::new();
        let end = Utc::now();
        let start = end - Duration::hours(24);

        let buckets = repo.query_timeline(start, end, 50, 5, 2).await.unwrap();
        assert_eq!(buckets.len(), 24);
        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();
        assert_eq!(total_success, 50);
        assert_eq!(total_timed_out, 2);
    }

    #[tokio::test]
    async fn fallback_count_agent_failures() {
        let repo = FallbackAttestationRepository::new();
        let agent_a = Uuid::new_v4();
        let agent_b = Uuid::new_v4();

        for _ in 0..3 {
            let mut r = make_result(false);
            r.agent_id = agent_a;
            repo.store_result(&r).await.unwrap();
        }
        for _ in 0..2 {
            let mut r = make_result(false);
            r.agent_id = agent_b;
            repo.store_result(&r).await.unwrap();
        }
        let mut r = make_result(true);
        r.agent_id = agent_a;
        repo.store_result(&r).await.unwrap();

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        assert_eq!(
            repo.count_agent_failures(agent_a, start, end)
                .await
                .unwrap(),
            3
        );
        assert_eq!(
            repo.count_agent_failures(agent_b, start, end)
                .await
                .unwrap(),
            2
        );
        assert_eq!(
            repo.count_agent_failures(Uuid::new_v4(), start, end)
                .await
                .unwrap(),
            0
        );
    }

    fn make_timeout_result() -> AttestationResult {
        AttestationResult {
            id: Uuid::new_v4(),
            agent_id: Uuid::new_v4(),
            timestamp: Utc::now(),
            success: false,
            failure_type: Some(FailureType::Timeout),
            failure_reason: Some("timeout".into()),
            latency_ms: 45,
            verifier_id: "verifier-1".into(),
        }
    }

    #[tokio::test]
    async fn fallback_query_counts_separates_timeout_from_fail() {
        let repo = FallbackAttestationRepository::new();

        for _ in 0..5 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&make_result(false)).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&make_timeout_result()).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let (successful, failed, timed_out) = repo.query_counts(start, end).await.unwrap();
        assert_eq!(successful, 5);
        assert_eq!(failed, 3);
        assert_eq!(timed_out, 2);
    }

    #[tokio::test]
    async fn fallback_timeline_separates_timeout_from_fail_in_stored_data() {
        let repo = FallbackAttestationRepository::new();

        for _ in 0..4 {
            repo.store_result(&make_result(true)).await.unwrap();
        }
        for _ in 0..2 {
            repo.store_result(&make_result(false)).await.unwrap();
        }
        for _ in 0..3 {
            repo.store_result(&make_timeout_result()).await.unwrap();
        }

        let start = Utc::now() - Duration::hours(1);
        let end = Utc::now() + Duration::hours(1);
        let buckets = repo.query_timeline(start, end, 0, 0, 0).await.unwrap();

        let total_success: u64 = buckets.iter().map(|b| b.successful).sum();
        let total_failed: u64 = buckets.iter().map(|b| b.failed).sum();
        let total_timed_out: u64 = buckets.iter().map(|b| b.timed_out).sum();
        assert_eq!(total_success, 4);
        assert_eq!(total_failed, 2);
        assert_eq!(total_timed_out, 3);
    }

    #[tokio::test]
    async fn fallback_correlate_incidents_paginates_and_filters_by_correlation_type() {
        let repo = FallbackAttestationRepository::new();
        repo.seed_incidents(40);
        // 33 temporal + 7 causal from seeding
        let mut filter = IncidentFilter::new();
        filter.correlation_type = Some(CorrelationType::Temporal);
        filter.page_size = 25;
        filter.max_page_size = 25;
        let page = repo.correlate_incidents(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 25);
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 2);
        assert!(page
            .items
            .iter()
            .all(|inc| inc.correlation_type == CorrelationType::Temporal));

        filter.page = 2;
        let page = repo.correlate_incidents(filter.clone()).await.unwrap();
        assert_eq!(page.items.len(), 8);
        assert_eq!(page.total_items, 33);

        filter.page = 99;
        let page = repo.correlate_incidents(filter).await.unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.total_items, 33);
        assert_eq!(page.total_pages, 2);
    }

    #[tokio::test]
    async fn fallback_correlate_incidents_clamps_page_size_to_cap() {
        let repo = FallbackAttestationRepository::new();
        repo.seed_incidents(15);
        let mut filter = IncidentFilter::new();
        filter.page_size = 5_000;
        filter.max_page_size = 10;
        let page = repo.correlate_incidents(filter).await.unwrap();
        assert_eq!(page.page_size, 10);
        assert_eq!(page.items.len(), 10);
        assert_eq!(page.total_items, 15);
        assert_eq!(page.total_pages, 2);
    }

    #[tokio::test]
    async fn fallback_correlate_incidents_ordering_is_stable_across_pages() {
        let repo = FallbackAttestationRepository::new();
        let timestamp = Utc::now();
        let mut ids = Vec::new();
        for _ in 0..6 {
            let id = Uuid::new_v4();
            ids.push(id);
            repo.insert_incident(Incident {
                id,
                correlation_type: CorrelationType::Temporal,
                severity: "high".into(),
                affected_agents: vec!["agent-1".into()],
                failure_type: FailureType::QuoteInvalid,
                created_at: timestamp,
                updated_at: timestamp,
                failure_count: 1,
                root_cause: None,
                recommended_action: None,
                audit_link: None,
                status: "open".into(),
                orphan: false,
            });
        }
        ids.sort();

        let mut seen = Vec::new();
        for page_number in 1..=3 {
            let mut filter = IncidentFilter::new();
            filter.page = page_number;
            filter.page_size = 2;
            filter.max_page_size = 100;
            let page = repo.correlate_incidents(filter).await.unwrap();
            assert_eq!(page.items.len(), 2);
            seen.extend(page.items.iter().map(|inc| inc.id));
        }
        assert_eq!(seen, ids, "same-timestamp rows must order by ID");
    }

    #[tokio::test]
    async fn fallback_get_incident_returns_correct_incident() {
        let repo = FallbackAttestationRepository::new();
        repo.seed_incidents(5);
        let page = repo
            .correlate_incidents(IncidentFilter::new())
            .await
            .unwrap();
        let id = page.items[0].id;
        let incident = repo.get_incident(id).await.unwrap().unwrap();
        assert_eq!(incident.id, id);
    }

    #[tokio::test]
    async fn fallback_get_incident_returns_none_for_unknown() {
        let repo = FallbackAttestationRepository::new();
        repo.seed_incidents(1);
        let incident = repo.get_incident(Uuid::new_v4()).await.unwrap();
        assert!(incident.is_none());
    }
}
