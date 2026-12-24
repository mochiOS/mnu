//! 各 CPU とサブシステムの統計を ABI の形式に集約する。

use super::*;

pub fn snapshot() -> mnu_abi::performance::KernelPerformanceSnapshot {
    use mnu_abi::performance::{
        FrameActivitySnapshot, FrameAllocatorSnapshot, GaugeSnapshot, KernelPerformanceSnapshot,
        ProcessActivitySnapshot, TimerActivitySnapshot, VfsActivitySnapshot,
        PERFORMANCE_FLAG_INSTRUMENTED, PERFORMANCE_FLAG_INVARIANT_TSC, PERFORMANCE_FLAG_RDTSCP,
        PERFORMANCE_FLAG_WEAK_SNAPSHOT, PERFORMANCE_SNAPSHOT_VERSION,
    };

    let clock = clock_info();
    let mut flags = PERFORMANCE_FLAG_INSTRUMENTED | PERFORMANCE_FLAG_WEAK_SNAPSHOT;
    if clock.invariant_tsc {
        flags |= PERFORMANCE_FLAG_INVARIANT_TSC;
    }
    if clock.rdtscp {
        flags |= PERFORMANCE_FLAG_RDTSCP;
    }

    let gauges: [GaugeSnapshot; GaugeMetric::COUNT] = core::array::from_fn(|index| {
        let snapshot = GAUGES[index].snapshot();
        GaugeSnapshot {
            current: snapshot.current,
            peak: snapshot.peak,
        }
    });
    let frames_in_use = gauges[GaugeMetric::FramesInUse as usize].current;
    let frames_quarantined = gauges[GaugeMetric::FramesQuarantined as usize].current;
    let (usable_frames, frame_fragmentation) = crate::mem::frame::performance_snapshot();

    KernelPerformanceSnapshot {
        version: PERFORMANCE_SNAPSHOT_VERSION,
        size: core::mem::size_of::<KernelPerformanceSnapshot>() as u32,
        flags,
        tsc_frequency_khz: u64::from(clock.frequency_khz),
        clock_source: clock.source as u32,
        kernel_stack_high_water_bytes: crate::task::kernel_stack_high_water_bytes(),
        usable_frames,
        free_frames: usable_frames.saturating_sub(frames_in_use.saturating_add(frames_quarantined)),
        heap_capacity_bytes: crate::mem::allocator::HEAP_SIZE as u64,
        counters: core::array::from_fn(|index| COUNTERS[index].load(Ordering::Relaxed)),
        gauges,
        latencies: core::array::from_fn(|index| distribution_snapshot(merged_latency(index))),
        boot_timestamps: core::array::from_fn(|index| {
            BOOT_MILESTONES[index].load(Ordering::Relaxed)
        }),
        heap_committed_bytes: crate::mem::allocator::heap_committed_bytes() as u64,
        heap_internal_fragmentation: {
            let snapshot = HEAP_INTERNAL_FRAGMENTATION.snapshot();
            GaugeSnapshot {
                current: snapshot.current,
                peak: snapshot.peak,
            }
        },
        heap_allocations_by_size: core::array::from_fn(|index| {
            HEAP_ALLOCATIONS_BY_SIZE[index].load(Ordering::Relaxed)
        }),
        heap_allocations_by_cpu: core::array::from_fn(|index| {
            HEAP_ALLOCATIONS_BY_CPU[index].load(Ordering::Relaxed)
        }),
        heap_allocations_by_subsystem: core::array::from_fn(|index| {
            HEAP_ALLOCATIONS_BY_SUBSYSTEM[index].load(Ordering::Relaxed)
        }),
        frame_allocator: FrameAllocatorSnapshot {
            requests: FRAME_ALLOCATOR_REQUESTS.load(Ordering::Relaxed),
            free_list_hits: FRAME_ALLOCATOR_FREE_LIST_HITS.load(Ordering::Relaxed),
            bump_hits: FRAME_ALLOCATOR_BUMP_HITS.load(Ordering::Relaxed),
            contiguous_requests: FRAME_ALLOCATOR_CONTIGUOUS_REQUESTS.load(Ordering::Relaxed),
            memory_map_regions_examined: FRAME_ALLOCATOR_REGIONS_EXAMINED.load(Ordering::Relaxed),
            zero_calls: FRAME_ZERO_CALLS.load(Ordering::Relaxed),
            zero_bytes: FRAME_ZERO_BYTES.load(Ordering::Relaxed),
            zero_cycles: FRAME_ZERO_CYCLES.load(Ordering::Relaxed),
            failures: core::array::from_fn(|index| {
                FRAME_ALLOCATOR_FAILURES[index].load(Ordering::Relaxed)
            }),
        },
        frame_allocator_lock_wait: distribution_snapshot(FRAME_ALLOCATOR_LOCK_WAIT.snapshot()),
        frame_fragmentation,
        frame_activity: FrameActivitySnapshot {
            allocated_pages_by_cpu: core::array::from_fn(|index| {
                FRAME_ALLOCATED_PAGES_BY_CPU[index].load(Ordering::Relaxed)
            }),
            allocated_pages_by_subsystem: core::array::from_fn(|index| {
                FRAME_ALLOCATED_PAGES_BY_SUBSYSTEM[index].load(Ordering::Relaxed)
            }),
            zero_calls_by_subsystem: core::array::from_fn(|index| {
                FRAME_ZERO_CALLS_BY_SUBSYSTEM[index].load(Ordering::Relaxed)
            }),
            zero_cycles_by_subsystem: core::array::from_fn(|index| {
                FRAME_ZERO_CYCLES_BY_SUBSYSTEM[index].load(Ordering::Relaxed)
            }),
        },
        timer_activity: TimerActivitySnapshot {
            sleep_queue: timer_queue_snapshot(TimerQueueKind::Sleep),
            reserved: Default::default(),
        },
        vfs_activity: VfsActivitySnapshot {
            metadata_queries: VFS_METADATA_QUERIES.load(Ordering::Relaxed),
            read_range_calls: VFS_READ_RANGE_CALLS.load(Ordering::Relaxed),
            write_range_calls: VFS_WRITE_RANGE_CALLS.load(Ordering::Relaxed),
            read_requested_bytes: VFS_READ_REQUESTED_BYTES.load(Ordering::Relaxed),
            read_transferred_bytes: VFS_READ_TRANSFERRED_BYTES.load(Ordering::Relaxed),
            write_requested_bytes: VFS_WRITE_REQUESTED_BYTES.load(Ordering::Relaxed),
            write_transferred_bytes: VFS_WRITE_TRANSFERRED_BYTES.load(Ordering::Relaxed),
            temporary_buffer_allocations: VFS_TEMPORARY_BUFFER_ALLOCATIONS.load(Ordering::Relaxed),
            temporary_buffer_bytes: VFS_TEMPORARY_BUFFER_BYTES.load(Ordering::Relaxed),
            path_clone_allocations: VFS_PATH_CLONE_ALLOCATIONS.load(Ordering::Relaxed),
            path_clone_bytes: VFS_PATH_CLONE_BYTES.load(Ordering::Relaxed),
        },
        process_activity: ProcessActivitySnapshot {
            fork_latency: distribution_snapshot(PROCESS_FORK_LATENCY.snapshot()),
            fork_pages_copied: PROCESS_FORK_PAGES_COPIED.load(Ordering::Relaxed),
            fork_pages_shared: PROCESS_FORK_PAGES_SHARED.load(Ordering::Relaxed),
            copy_on_write_faults: COPY_ON_WRITE_FAULTS.load(Ordering::Relaxed),
            copy_on_write_pages_copied: COPY_ON_WRITE_PAGES_COPIED.load(Ordering::Relaxed),
        },
    }
}

#[cfg(feature = "performance-instrumentation")]
fn timer_queue_snapshot(queue: TimerQueueKind) -> mnu_abi::performance::TimerQueueSnapshot {
    let index = queue as usize;
    mnu_abi::performance::TimerQueueSnapshot {
        housekeeping: distribution_snapshot(TIMER_QUEUE_HOUSEKEEPING[index].snapshot()),
        full_scans: TIMER_QUEUE_FULL_SCANS[index].load(Ordering::Relaxed),
        skipped_checks: TIMER_QUEUE_SKIPPED_CHECKS[index].load(Ordering::Relaxed),
        wakeups: TIMER_QUEUE_WAKEUPS[index].load(Ordering::Relaxed),
    }
}

#[cfg(feature = "performance-instrumentation")]
pub(super) fn merged_latency(metric_index: usize) -> HistogramSnapshot {
    let mut merged = HistogramSnapshot::empty();
    for cpu in &LATENCIES {
        merged.merge(&cpu[metric_index].snapshot());
    }
    merged
}

#[cfg(feature = "performance-instrumentation")]
fn distribution_snapshot(
    snapshot: HistogramSnapshot,
) -> mnu_abi::performance::DistributionSnapshot {
    mnu_abi::performance::DistributionSnapshot {
        count: snapshot.count,
        sum_cycles: snapshot.sum,
        max_cycles: snapshot.max,
        p50_cycles: snapshot.percentile(50, 100).unwrap_or(0),
        p95_cycles: snapshot.percentile(95, 100).unwrap_or(0),
        p99_cycles: snapshot.percentile(99, 100).unwrap_or(0),
    }
}
