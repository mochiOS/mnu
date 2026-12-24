use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};

#[cfg(feature = "performance-instrumentation")]
use core::sync::atomic::AtomicU64;
pub use mnu_abi::performance::{
    AllocationSubsystem, BootMilestone, CounterMetric, FrameAllocationFailure, GaugeMetric,
    HeapAllocationSizeClass, LatencyMetric,
};
#[cfg(feature = "performance-instrumentation")]
use mnu_metrics::{
    AtomicGauge, AtomicHistogram, GaugeSnapshot as MetricGaugeSnapshot, HistogramSnapshot,
};

pub use crate::arch::counter::{ClockInfo, ClockSource};

static INVARIANT_TSC: AtomicBool = AtomicBool::new(false);
static RDTSCP: AtomicBool = AtomicBool::new(false);
static TSC_FREQUENCY_KHZ: AtomicU32 = AtomicU32::new(0);
static TSC_FREQUENCY_SOURCE: AtomicU8 = AtomicU8::new(ClockSource::Unavailable as u8);

#[cfg(feature = "performance-instrumentation")]
static LATENCIES: [[AtomicHistogram; LatencyMetric::COUNT]; crate::percpu::MAX_CPUS] =
    [const { [const { AtomicHistogram::new() }; LatencyMetric::COUNT] }; crate::percpu::MAX_CPUS];
#[cfg(feature = "performance-instrumentation")]
static COUNTERS: [AtomicU64; CounterMetric::COUNT] =
    [const { AtomicU64::new(0) }; CounterMetric::COUNT];
#[cfg(feature = "performance-instrumentation")]
static GAUGES: [AtomicGauge; GaugeMetric::COUNT] =
    [const { AtomicGauge::new() }; GaugeMetric::COUNT];
#[cfg(feature = "performance-instrumentation")]
static BOOT_MILESTONES: [AtomicU64; BootMilestone::COUNT] =
    [const { AtomicU64::new(0) }; BootMilestone::COUNT];
#[cfg(feature = "performance-instrumentation")]
static HEAP_ALLOCATIONS_BY_SIZE: [AtomicU64; HeapAllocationSizeClass::COUNT] =
    [const { AtomicU64::new(0) }; HeapAllocationSizeClass::COUNT];
#[cfg(feature = "performance-instrumentation")]
static HEAP_ALLOCATIONS_BY_CPU: [AtomicU64; mnu_abi::performance::PERFORMANCE_CPU_SLOTS] =
    [const { AtomicU64::new(0) }; mnu_abi::performance::PERFORMANCE_CPU_SLOTS];
#[cfg(feature = "performance-instrumentation")]
static HEAP_ALLOCATIONS_BY_SUBSYSTEM: [AtomicU64; AllocationSubsystem::COUNT] =
    [const { AtomicU64::new(0) }; AllocationSubsystem::COUNT];
#[cfg(feature = "performance-instrumentation")]
static HEAP_INTERNAL_FRAGMENTATION: AtomicGauge = AtomicGauge::new();
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATOR_REQUESTS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATOR_FREE_LIST_HITS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATOR_BUMP_HITS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATOR_CONTIGUOUS_REQUESTS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATOR_REGIONS_EXAMINED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ZERO_CALLS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ZERO_BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ZERO_CYCLES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATOR_FAILURES: [AtomicU64; FrameAllocationFailure::COUNT] =
    [const { AtomicU64::new(0) }; FrameAllocationFailure::COUNT];
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATOR_LOCK_WAIT: AtomicHistogram = AtomicHistogram::new();
#[cfg(feature = "performance-instrumentation")]
static FRAME_RECYCLED_PAGES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATED_PAGES_BY_CPU: [AtomicU64; mnu_abi::performance::PERFORMANCE_CPU_SLOTS] =
    [const { AtomicU64::new(0) }; mnu_abi::performance::PERFORMANCE_CPU_SLOTS];
#[cfg(feature = "performance-instrumentation")]
static FRAME_ALLOCATED_PAGES_BY_SUBSYSTEM: [AtomicU64; AllocationSubsystem::COUNT] =
    [const { AtomicU64::new(0) }; AllocationSubsystem::COUNT];
#[cfg(feature = "performance-instrumentation")]
static FRAME_ZERO_CALLS_BY_SUBSYSTEM: [AtomicU64; AllocationSubsystem::COUNT] =
    [const { AtomicU64::new(0) }; AllocationSubsystem::COUNT];
#[cfg(feature = "performance-instrumentation")]
static FRAME_ZERO_CYCLES_BY_SUBSYSTEM: [AtomicU64; AllocationSubsystem::COUNT] =
    [const { AtomicU64::new(0) }; AllocationSubsystem::COUNT];
#[cfg(feature = "performance-instrumentation")]
static TIMER_QUEUE_HOUSEKEEPING: [AtomicHistogram; TimerQueueKind::COUNT] =
    [const { AtomicHistogram::new() }; TimerQueueKind::COUNT];
#[cfg(feature = "performance-instrumentation")]
static TIMER_QUEUE_FULL_SCANS: [AtomicU64; TimerQueueKind::COUNT] =
    [const { AtomicU64::new(0) }; TimerQueueKind::COUNT];
#[cfg(feature = "performance-instrumentation")]
static TIMER_QUEUE_SKIPPED_CHECKS: [AtomicU64; TimerQueueKind::COUNT] =
    [const { AtomicU64::new(0) }; TimerQueueKind::COUNT];
#[cfg(feature = "performance-instrumentation")]
static TIMER_QUEUE_WAKEUPS: [AtomicU64; TimerQueueKind::COUNT] =
    [const { AtomicU64::new(0) }; TimerQueueKind::COUNT];
#[cfg(feature = "performance-instrumentation")]
static VFS_METADATA_QUERIES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_READ_RANGE_CALLS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_WRITE_RANGE_CALLS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_READ_REQUESTED_BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_READ_TRANSFERRED_BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_WRITE_REQUESTED_BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_WRITE_TRANSFERRED_BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_TEMPORARY_BUFFER_ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_TEMPORARY_BUFFER_BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_PATH_CLONE_ALLOCATIONS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static VFS_PATH_CLONE_BYTES: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static PROCESS_FORK_LATENCY: AtomicHistogram = AtomicHistogram::new();
#[cfg(feature = "performance-instrumentation")]
static PROCESS_FORK_PAGES_COPIED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static PROCESS_FORK_PAGES_SHARED: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static COPY_ON_WRITE_FAULTS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "performance-instrumentation")]
static COPY_ON_WRITE_PAGES_COPIED: AtomicU64 = AtomicU64::new(0);

#[cfg(feature = "performance-instrumentation")]
const ALLOCATION_THREAD_SLOTS: usize = crate::task::ThreadQueue::MAX_THREADS;
#[cfg(feature = "performance-instrumentation")]
const ALLOCATION_CONTEXT_SLOTS: usize =
    ALLOCATION_THREAD_SLOTS + mnu_abi::performance::PERFORMANCE_CPU_SLOTS;
#[cfg(feature = "performance-instrumentation")]
static ALLOCATION_CONTEXTS: [AtomicU8; ALLOCATION_CONTEXT_SLOTS] =
    [const { AtomicU8::new(AllocationSubsystem::Other as u8) }; ALLOCATION_CONTEXT_SLOTS];

#[cfg(feature = "performance-instrumentation")]
#[derive(Clone, Copy)]
pub(crate) enum TimerQueueKind {
    Sleep,
}

#[cfg(feature = "performance-instrumentation")]
impl TimerQueueKind {
    const COUNT: usize = Self::Sleep as usize + 1;
}

pub struct AllocationScope {
    #[cfg(feature = "performance-instrumentation")]
    context_index: usize,
    #[cfg(feature = "performance-instrumentation")]
    previous: u8,
}

impl AllocationScope {
    #[inline]
    pub fn enter(subsystem: AllocationSubsystem) -> Self {
        #[cfg(feature = "performance-instrumentation")]
        {
            let context_index = allocation_context_index();
            let previous =
                ALLOCATION_CONTEXTS[context_index].swap(subsystem as u8, Ordering::Relaxed);
            return Self {
                context_index,
                previous,
            };
        }

        #[cfg(not(feature = "performance-instrumentation"))]
        {
            let _ = subsystem;
            Self {}
        }
    }
}

impl Drop for AllocationScope {
    #[inline]
    fn drop(&mut self) {
        #[cfg(feature = "performance-instrumentation")]
        ALLOCATION_CONTEXTS[self.context_index].store(self.previous, Ordering::Relaxed);
    }
}

#[cfg(feature = "performance-instrumentation")]
fn allocation_context_index() -> usize {
    crate::percpu::current_thread_slot()
        .filter(|slot| *slot < ALLOCATION_THREAD_SLOTS)
        .unwrap_or_else(|| ALLOCATION_THREAD_SLOTS + crate::percpu::current_cpu_id())
}

#[cfg(feature = "performance-instrumentation")]
fn current_allocation_subsystem() -> AllocationSubsystem {
    match ALLOCATION_CONTEXTS[allocation_context_index()].load(Ordering::Relaxed) {
        1 => AllocationSubsystem::Scheduler,
        2 => AllocationSubsystem::Ipc,
        3 => AllocationSubsystem::Vfs,
        4 => AllocationSubsystem::PageFault,
        5 => AllocationSubsystem::NetworkReceive,
        6 => AllocationSubsystem::NetworkTransmit,
        7 => AllocationSubsystem::BlockIo,
        8 => AllocationSubsystem::ProcessCreation,
        9 => AllocationSubsystem::ThreadCreation,
        10 => AllocationSubsystem::Syscall,
        _ => AllocationSubsystem::Other,
    }
}

#[inline]
pub fn record_heap_allocation(user_bytes: usize, reserved_bytes: usize) {
    #[cfg(feature = "performance-instrumentation")]
    {
        let size_class = HeapAllocationSizeClass::for_size(user_bytes);
        HEAP_ALLOCATIONS_BY_SIZE[size_class as usize].fetch_add(1, Ordering::Relaxed);

        let cpu = crate::percpu::current_cpu_id();
        HEAP_ALLOCATIONS_BY_CPU[cpu].fetch_add(1, Ordering::Relaxed);

        let subsystem = current_allocation_subsystem();
        HEAP_ALLOCATIONS_BY_SUBSYSTEM[subsystem as usize].fetch_add(1, Ordering::Relaxed);
        HEAP_INTERNAL_FRAGMENTATION.add(reserved_bytes.saturating_sub(user_bytes) as u64);
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (user_bytes, reserved_bytes);
}

#[inline]
pub fn record_heap_deallocation(user_bytes: usize, reserved_bytes: usize) {
    #[cfg(feature = "performance-instrumentation")]
    HEAP_INTERNAL_FRAGMENTATION.subtract(reserved_bytes.saturating_sub(user_bytes) as u64);

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (user_bytes, reserved_bytes);
}

#[inline]
pub fn record_frame_request(contiguous: bool) {
    #[cfg(feature = "performance-instrumentation")]
    {
        FRAME_ALLOCATOR_REQUESTS.fetch_add(1, Ordering::Relaxed);
        if contiguous {
            FRAME_ALLOCATOR_CONTIGUOUS_REQUESTS.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = contiguous;
}

#[inline]
pub fn record_frame_free_list_hit() {
    #[cfg(feature = "performance-instrumentation")]
    FRAME_ALLOCATOR_FREE_LIST_HITS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_frame_bump_hit() {
    #[cfg(feature = "performance-instrumentation")]
    FRAME_ALLOCATOR_BUMP_HITS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_frame_region_examined() {
    #[cfg(feature = "performance-instrumentation")]
    FRAME_ALLOCATOR_REGIONS_EXAMINED.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_frame_failure(reason: FrameAllocationFailure) {
    #[cfg(feature = "performance-instrumentation")]
    FRAME_ALLOCATOR_FAILURES[reason as usize].fetch_add(1, Ordering::Relaxed);

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = reason;
}

#[inline]
pub fn record_frame_allocation(page_count: usize) {
    let pages = page_count as u64;
    increment(CounterMetric::FrameAllocations, pages);
    gauge_add(GaugeMetric::FramesInUse, pages);

    #[cfg(feature = "performance-instrumentation")]
    {
        FRAME_ALLOCATED_PAGES_BY_CPU[crate::percpu::current_cpu_id()]
            .fetch_add(pages, Ordering::Relaxed);
        FRAME_ALLOCATED_PAGES_BY_SUBSYSTEM[current_allocation_subsystem() as usize]
            .fetch_add(pages, Ordering::Relaxed);
    }
}

#[inline]
pub fn frame_zero_start() -> u64 {
    #[cfg(feature = "performance-instrumentation")]
    return timestamp();

    #[cfg(not(feature = "performance-instrumentation"))]
    0
}

#[inline]
pub fn record_frame_zero(start: u64, bytes: usize) {
    #[cfg(feature = "performance-instrumentation")]
    {
        FRAME_ZERO_CALLS.fetch_add(1, Ordering::Relaxed);
        FRAME_ZERO_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
        let cycles = elapsed_cycles(start);
        FRAME_ZERO_CYCLES.fetch_add(cycles, Ordering::Relaxed);
        let subsystem = current_allocation_subsystem() as usize;
        FRAME_ZERO_CALLS_BY_SUBSYSTEM[subsystem].fetch_add(1, Ordering::Relaxed);
        FRAME_ZERO_CYCLES_BY_SUBSYSTEM[subsystem].fetch_add(cycles, Ordering::Relaxed);
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (start, bytes);
}

#[inline]
pub fn frame_allocator_lock_start() -> u64 {
    #[cfg(feature = "performance-instrumentation")]
    return timestamp();

    #[cfg(not(feature = "performance-instrumentation"))]
    0
}

#[inline]
pub fn record_frame_allocator_lock_wait(start: u64) {
    #[cfg(feature = "performance-instrumentation")]
    FRAME_ALLOCATOR_LOCK_WAIT.record(elapsed_cycles(start));

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = start;
}

#[inline]
pub fn add_frame_recycled() {
    #[cfg(feature = "performance-instrumentation")]
    FRAME_RECYCLED_PAGES.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn remove_frame_recycled() {
    #[cfg(feature = "performance-instrumentation")]
    {
        let _ = FRAME_RECYCLED_PAGES.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |pages| {
            Some(pages.saturating_sub(1))
        });
    }
}

#[inline]
pub fn clear_frame_recycled() {
    #[cfg(feature = "performance-instrumentation")]
    FRAME_RECYCLED_PAGES.store(0, Ordering::Relaxed);
}

#[cfg(feature = "performance-instrumentation")]
pub fn frame_recycled_pages() -> u64 {
    FRAME_RECYCLED_PAGES.load(Ordering::Relaxed)
}

pub fn initialize_clock() -> ClockInfo {
    let ClockInfo {
        invariant_tsc,
        rdtscp,
        frequency_khz,
        source,
    } = crate::arch::counter::initialize();

    RDTSCP.store(rdtscp, Ordering::Relaxed);
    INVARIANT_TSC.store(invariant_tsc, Ordering::Relaxed);
    TSC_FREQUENCY_KHZ.store(frequency_khz, Ordering::Relaxed);
    TSC_FREQUENCY_SOURCE.store(source as u8, Ordering::Relaxed);

    ClockInfo {
        invariant_tsc,
        rdtscp,
        frequency_khz,
        source,
    }
}

pub fn clock_info() -> ClockInfo {
    ClockInfo {
        invariant_tsc: INVARIANT_TSC.load(Ordering::Relaxed),
        rdtscp: RDTSCP.load(Ordering::Relaxed),
        frequency_khz: TSC_FREQUENCY_KHZ.load(Ordering::Relaxed),
        source: ClockSource::from_raw(TSC_FREQUENCY_SOURCE.load(Ordering::Relaxed)),
    }
}

#[inline]
pub fn timestamp() -> u64 {
    crate::arch::counter::timestamp()
}

#[inline]
pub fn elapsed_cycles(start: u64) -> u64 {
    timestamp().saturating_sub(start)
}

pub fn cycles_to_nanoseconds(cycles: u64) -> Option<u64> {
    let frequency_khz = u128::from(TSC_FREQUENCY_KHZ.load(Ordering::Relaxed));
    if frequency_khz == 0 {
        return None;
    }
    let nanoseconds = u128::from(cycles).saturating_mul(1_000_000) / frequency_khz;
    u64::try_from(nanoseconds).ok()
}

#[inline]
pub fn record_latency(metric: LatencyMetric, start: u64) {
    record_latency_cycles(metric, elapsed_cycles(start));
}

#[inline]
pub fn record_latency_cycles(metric: LatencyMetric, cycles: u64) {
    #[cfg(feature = "performance-instrumentation")]
    LATENCIES[crate::percpu::current_cpu_id()][metric as usize].record(cycles);

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (metric, cycles);
}

#[inline]
pub fn process_fork_start() -> u64 {
    #[cfg(feature = "performance-instrumentation")]
    return timestamp();

    #[cfg(not(feature = "performance-instrumentation"))]
    0
}

#[inline]
pub fn record_process_fork(start: u64, copied_pages: u64, shared_pages: u64) {
    #[cfg(feature = "performance-instrumentation")]
    {
        PROCESS_FORK_LATENCY.record(elapsed_cycles(start));
        PROCESS_FORK_PAGES_COPIED.fetch_add(copied_pages, Ordering::Relaxed);
        PROCESS_FORK_PAGES_SHARED.fetch_add(shared_pages, Ordering::Relaxed);
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (start, copied_pages, shared_pages);
}

#[inline]
pub fn record_copy_on_write_fault(copied_page: bool) {
    #[cfg(feature = "performance-instrumentation")]
    {
        COPY_ON_WRITE_FAULTS.fetch_add(1, Ordering::Relaxed);
        if copied_page {
            COPY_ON_WRITE_PAGES_COPIED.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = copied_page;
}

#[inline]
pub fn record_vfs_metadata_query() {
    #[cfg(feature = "performance-instrumentation")]
    VFS_METADATA_QUERIES.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_vfs_read_range() {
    #[cfg(feature = "performance-instrumentation")]
    VFS_READ_RANGE_CALLS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_vfs_write_range() {
    #[cfg(feature = "performance-instrumentation")]
    VFS_WRITE_RANGE_CALLS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn record_vfs_read(requested_bytes: u64, transferred_bytes: u64) {
    #[cfg(feature = "performance-instrumentation")]
    {
        VFS_READ_REQUESTED_BYTES.fetch_add(requested_bytes, Ordering::Relaxed);
        VFS_READ_TRANSFERRED_BYTES.fetch_add(transferred_bytes, Ordering::Relaxed);
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (requested_bytes, transferred_bytes);
}

#[inline]
pub fn record_vfs_write(requested_bytes: u64, transferred_bytes: u64) {
    #[cfg(feature = "performance-instrumentation")]
    {
        VFS_WRITE_REQUESTED_BYTES.fetch_add(requested_bytes, Ordering::Relaxed);
        VFS_WRITE_TRANSFERRED_BYTES.fetch_add(transferred_bytes, Ordering::Relaxed);
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (requested_bytes, transferred_bytes);
}

#[inline]
pub fn record_vfs_temporary_buffer(bytes: usize) {
    #[cfg(feature = "performance-instrumentation")]
    {
        VFS_TEMPORARY_BUFFER_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        VFS_TEMPORARY_BUFFER_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = bytes;
}

#[inline]
pub fn record_vfs_path_clone(bytes: usize) {
    #[cfg(feature = "performance-instrumentation")]
    {
        VFS_PATH_CLONE_ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        VFS_PATH_CLONE_BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = bytes;
}

#[inline]
#[cfg(feature = "performance-instrumentation")]
pub(crate) fn record_timer_queue_check(
    queue: TimerQueueKind,
    start: u64,
    full_scan: bool,
    wakeups: usize,
) {
    let index = queue as usize;
    TIMER_QUEUE_HOUSEKEEPING[index].record(elapsed_cycles(start));
    if full_scan {
        TIMER_QUEUE_FULL_SCANS[index].fetch_add(1, Ordering::Relaxed);
    } else {
        TIMER_QUEUE_SKIPPED_CHECKS[index].fetch_add(1, Ordering::Relaxed);
    }
    TIMER_QUEUE_WAKEUPS[index].fetch_add(wakeups as u64, Ordering::Relaxed);
}

#[cfg(feature = "performance-instrumentation")]
pub fn latency_snapshot(metric: LatencyMetric) -> HistogramSnapshot {
    merged_latency(metric as usize)
}

#[inline]
pub fn increment(metric: CounterMetric, value: u64) {
    #[cfg(feature = "performance-instrumentation")]
    {
        let counter = &COUNTERS[metric as usize];
        let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            Some(current.saturating_add(value))
        });
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (metric, value);
}

#[cfg(feature = "performance-instrumentation")]
pub fn counter(metric: CounterMetric) -> u64 {
    COUNTERS[metric as usize].load(Ordering::Relaxed)
}

#[inline]
pub fn gauge_add(metric: GaugeMetric, value: u64) {
    #[cfg(feature = "performance-instrumentation")]
    GAUGES[metric as usize].add(value);

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (metric, value);
}

#[inline]
pub fn gauge_subtract(metric: GaugeMetric, value: u64) {
    #[cfg(feature = "performance-instrumentation")]
    GAUGES[metric as usize].subtract(value);

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = (metric, value);
}

#[cfg(feature = "performance-instrumentation")]
pub fn gauge_snapshot(metric: GaugeMetric) -> MetricGaugeSnapshot {
    GAUGES[metric as usize].snapshot()
}

#[inline]
pub fn mark_boot(milestone: BootMilestone) {
    #[cfg(feature = "performance-instrumentation")]
    {
        let timestamp = timestamp().max(1);
        let _ = BOOT_MILESTONES[milestone as usize].compare_exchange(
            0,
            timestamp,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    #[cfg(not(feature = "performance-instrumentation"))]
    let _ = milestone;
}

#[cfg(feature = "performance-instrumentation")]
pub fn boot_milestone(milestone: BootMilestone) -> Option<u64> {
    let timestamp = BOOT_MILESTONES[milestone as usize].load(Ordering::Relaxed);
    (timestamp != 0).then_some(timestamp)
}

#[cfg(feature = "performance-instrumentation")]
mod snapshot;
#[cfg(feature = "performance-instrumentation")]
use snapshot::merged_latency;
#[cfg(feature = "performance-instrumentation")]
pub use snapshot::snapshot;
