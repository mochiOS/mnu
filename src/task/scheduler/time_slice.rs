//! スレッドの実行特性と優先度からタイムスライスを決定する。

use crate::task::ids::SchedulingClass;

pub(super) fn time_slice_ticks_for_thread(
    is_foreground: bool,
    process_priority: u8,
    interactive_score: u8,
    cpu_burst_score: u8,
) -> u64 {
    let class = classify_thread(
        is_foreground,
        process_priority,
        interactive_score,
        cpu_burst_score,
    );

    class_time_slice_ticks(class, is_foreground, interactive_score, process_priority)
}

fn classify_thread(
    is_foreground: bool,
    process_priority: u8,
    interactive_score: u8,
    cpu_burst_score: u8,
) -> SchedulingClass {
    let scheduler = crate::config::kernel().scheduler;

    if is_foreground {
        SchedulingClass::Interactive
    } else if process_priority >= scheduler.low_priority_threshold {
        SchedulingClass::Background
    } else if cpu_burst_score >= 4 || process_priority >= scheduler.cpu_bias_priority_threshold {
        SchedulingClass::CpuBound
    } else if interactive_score >= 2 || process_priority <= scheduler.interactive_priority_threshold
    {
        SchedulingClass::Interactive
    } else {
        SchedulingClass::Normal
    }
}

fn class_time_slice_ticks(
    class: SchedulingClass,
    is_foreground: bool,
    interactive_score: u8,
    process_priority: u8,
) -> u64 {
    let scheduler = crate::config::kernel().scheduler;

    match class {
        SchedulingClass::Interactive => interactive_ticks(
            &scheduler,
            is_foreground,
            interactive_score,
            process_priority,
        ),
        SchedulingClass::Normal => scheduler.normal_ticks(),
        SchedulingClass::CpuBound => scheduler.cpu_bound_ticks(),
        SchedulingClass::Background => {
            scheduler.background_ticks()
                + ((process_priority.saturating_sub(scheduler.low_priority_threshold)) / 16) as u64
        }
    }
}

fn interactive_ticks(
    scheduler: &crate::config::SchedulerConfig,
    is_foreground: bool,
    interactive_score: u8,
    process_priority: u8,
) -> u64 {
    if is_foreground || interactive_score >= 6 || process_priority <= 7 {
        scheduler.interactive_min_ticks()
    } else if interactive_score >= 4 || process_priority <= 15 {
        scheduler.interactive_mid_ticks()
    } else {
        scheduler.interactive_max_ticks()
    }
}
