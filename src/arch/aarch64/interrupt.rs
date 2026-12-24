//! 共通の VM、スケジューラ、アップコールを使った例外処理。割り込み資源と所有権は別途受け取る。
use crate::arch::exception::{ExceptionFrame, ExceptionKind, ExceptionOrigin, UserAbort};
use crate::arch::gic::{self, NativeTimer};
use crate::arch::memory::paging::{mapper::MapToError, Mapper, Page, Size4KiB};
use crate::syscall::syscall_entry::{finish_user_trap, retain_user_trap};
use core::sync::atomic::{AtomicBool, Ordering};
use mnu_abi::arm64_interrupts::Resources;

// プロセスの切り替え後も TTBR1 に残るカーネル仮想領域。物理アドレスとは独立している。
const CPU_INTERFACE_VA: u64 = 0xffff_c000_0000_0000;
const DISTRIBUTOR_VA: u64 = CPU_INTERFACE_VA + 8192;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Routing {
    Guest(Resources),
    Native(NativeTimer),
}

impl Routing {
    fn mappings(self) -> [(u64, u64); 2] {
        match self {
            Self::Guest(r) => [
                (CPU_INTERFACE_VA, r.cpu_interface_base),
                (CPU_INTERFACE_VA + 4096, r.cpu_interface_base + 4096),
            ],
            Self::Native(r) => [
                (CPU_INTERFACE_VA, r.cpu_interface),
                (DISTRIBUTOR_VA, r.distributor),
            ],
        }
    }

    fn cpu_size(self) -> u64 {
        match self {
            Self::Guest(r) => r.cpu_interface_size,
            Self::Native(_) => 4096,
        }
    }

    fn timer_irq(self) -> u32 {
        match self {
            Self::Guest(r) => r.timer_interrupt,
            Self::Native(r) => r.interrupt,
        }
    }
}

struct Controller {
    routing: Routing,
    clock: crate::arch::timer::Clock,
    frequency: u64,
}
static CONTROLLER: spin::Once<Controller> = spin::Once::new();
static READY: [AtomicBool; crate::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; crate::percpu::MAX_CPUS];

/// Domain は割り当てられたインターフェースだけを、直接起動時には物理 Distributor もカーネル専用にマップする。
fn map_controller(routing: Routing) -> crate::Result<()> {
    use crate::arch::memory::paging::{PageTableFlags as Flags, PhysFrame};
    use crate::arch::memory::{PhysAddr, VirtAddr};
    use crate::result::{Kernel, Memory};

    let mut table_guard = crate::mem::paging::PAGE_TABLE.lock();
    let table = table_guard
        .as_mut()
        .ok_or(Kernel::Memory(Memory::NotMapped))?;
    let mappings = routing.mappings();
    let pages = mappings.map(|(address, _)| Page::containing_address(VirtAddr::new(address)));
    if pages.iter().any(|page| !table.page_is_vacant(*page)) {
        return Err(Kernel::Memory(Memory::AlreadyMapped));
    }

    let mut allocator_guard = crate::mem::frame::lock_allocator();
    let allocator = allocator_guard
        .as_mut()
        .ok_or(Kernel::Memory(Memory::OutOfMemory))?;
    let flags = Flags::PRESENT
        | Flags::WRITABLE
        | Flags::NO_EXECUTE
        | Flags::NO_CACHE
        | Flags::WRITE_THROUGH
        | Flags::BIT_52;

    for (index, &page) in pages.iter().enumerate() {
        let physical = mappings[index].1;
        let frame = PhysFrame::containing_address(PhysAddr::new(physical));
        // 検証済みの起動資源でこのバンクを確保し、同じ VM ロック下で両末端の空きを確認済み。
        // 借用した MMIO は特権 RW/Device/XN とし、RAM フレームの集計から除外する。
        let flush = unsafe { table.map_to(page, frame, flags, allocator) }.map_err(|error| {
            rollback_controller(table, &pages[..index]);
            controller_map_error(error)
        })?;
        flush.flush();
    }
    Ok(())
}

fn rollback_controller(table: &mut impl Mapper<Size4KiB>, pages: &[Page]) {
    // 今回マップした末端だけを外す。MMIO フレームを RAM として解放しない。
    for &page in pages {
        let Ok((_, flush)) = table.unmap(page) else {
            crate::arch::halt()
        };
        flush.flush();
    }
}

fn controller_map_error(error: MapToError<Size4KiB>) -> crate::Kernel {
    use crate::result::Memory;
    crate::Kernel::Memory(match error {
        MapToError::FrameAllocationFailed | MapToError::FrameReleaseFailed => Memory::OutOfMemory,
        MapToError::PageAlreadyMapped(_) | MapToError::ParentEntryHugePage => Memory::AlreadyMapped,
        MapToError::InvalidPermissions => Memory::PermissionDenied,
        _ => Memory::InvalidAddress,
    })
}

pub fn initialize_scheduler(info: &'static crate::BootInfo) -> crate::Result<()> {
    use crate::result::{Device, Kernel};
    if info.validate().is_err()
        || crate::arch::interrupts::are_enabled()
        || !crate::percpu::kernel_page_table_ready()
    {
        return Err(Kernel::InvalidParam);
    }

    let routing = if info.feature_flags & mnu_abi::boot::BOOT_FEATURE_ARM64_INTERRUPTS != 0 {
        Routing::Guest(info.arm64_interrupts)
    } else if !crate::hypervisor_guest::is_active() && info.cpu_enabled == 1 {
        Routing::Native(gic::native_timer().ok_or(Kernel::InvalidParam)?)
    } else {
        return Err(Kernel::InvalidParam);
    };

    let frequency = crate::arch::counter::frequency_hz();
    let controller = CONTROLLER.try_call_once(|| {
        let clock = crate::arch::timer::Clock::new(
            crate::arch::counter::timestamp(),
            frequency,
            crate::interrupt::timer::TICKS_PER_SECOND,
        )
        .map_err(|_| Kernel::InvalidParam)?;
        map_controller(routing)?;
        Ok(Controller {
            routing,
            clock,
            frequency,
        })
    })?;
    if controller.routing != routing
        || controller.frequency != frequency
        || READY[crate::percpu::current_cpu_id()].load(Ordering::Acquire)
    {
        return Err(Kernel::InvalidParam);
    }

    enable_routing(routing)?;

    // 起動時に割り当てたバンクを保持している。
    let mut interface = unsafe {
        crate::arch::gic::CpuInterface::new(CPU_INTERFACE_VA, controller.routing.cpu_size())
    }
    .map_err(|_| Kernel::Device(Device::HardwareFailure))?;
    interface
        .enable()
        .map_err(|_| Kernel::Device(Device::HardwareFailure))?;

    let mut timer = crate::arch::timer::LocalTimer::new(crate::interrupt::timer::TICKS_PER_SECOND)
        .map_err(|_| Kernel::InvalidParam)?;
    timer
        .start()
        .map_err(|_| Kernel::Device(Device::HardwareFailure))?;
    READY[crate::percpu::current_cpu_id()].store(true, Ordering::Release);
    Ok(())
}

fn enable_routing(routing: Routing) -> crate::Result<()> {
    use crate::result::{Device, Kernel};
    match routing {
        Routing::Guest(_) => {
            if crate::hypervisor_guest::invoke(
                mnu_abi::hypervisor::HypercallNumber::EventIrqEnable,
                0,
                0,
                0,
            ) != mnu_abi::hypervisor::HYPERCALL_SUCCESS
            {
                return Err(Kernel::Device(Device::HardwareFailure));
            }
        }
        Routing::Native(timer) => {
            // 許可済みのバンクと PPI を使い、マッピングを維持し、IRQ をマスクして起動 CPU だけで実行する。
            unsafe { gic::enable_timer_ppi(DISTRIBUTOR_VA, timer.interrupt) }
                .map_err(|_| Kernel::Device(Device::HardwareFailure))?;
        }
    }
    Ok(())
}

/// 正常時には再スケジュールの要否を返す。
fn dispatch_irq(controller: &Controller, number: u32, user: bool) -> Option<bool> {
    if number == controller.routing.timer_irq() {
        let mut timer =
            crate::arch::timer::LocalTimer::new(crate::interrupt::timer::TICKS_PER_SECOND).ok()?;
        let now = timer.handle().ok()?;
        crate::interrupt::timer::advance_to(controller.clock.ticks(now));
        crate::performance::increment(crate::performance::CounterMetric::TimerInterrupts, 1);
        return Some(crate::task::scheduler_tick(user));
    }

    // 起床、イベント、管理の割り込みは通知のみ。データは既存の処理が取り出すまで EL2 のキューに残す。
    match controller.routing {
        Routing::Guest(r) if number == r.tlb_interrupt => {
            crate::mem::tlb_shootdown::service_pending();
        }
        Routing::Guest(r)
            if [r.wake_interrupt, r.event_interrupt, r.management_interrupt].contains(&number) => {}
        _ => {
            crate::error!("Unassigned ARM IRQ {}", number);
            return None;
        }
    }

    Some(false)
}

fn handle_irq(frame: &mut ExceptionFrame) -> u64 {
    if !READY[crate::percpu::current_cpu_id()].load(Ordering::Acquire) {
        return 1;
    }
    crate::syscall::syscall_entry::verify_kernel_page_table_before_rust();
    let user = frame.origin() == Some(ExceptionOrigin::LowerAArch64);
    if !user && frame.origin() != Some(ExceptionOrigin::CurrentSpx) {
        return 1;
    }
    let thread = if user {
        let Some(id) = retain_user_trap(frame) else {
            return 1;
        };
        Some(id)
    } else {
        None
    };

    let Some(controller) = CONTROLLER.get() else {
        return 1;
    };
    let Ok(mut interface) = (unsafe {
        crate::arch::gic::CpuInterface::new(CPU_INTERFACE_VA, controller.routing.cpu_size())
    }) else {
        return 1;
    };
    let Ok(pending) = interface.acknowledge() else {
        return 1;
    };

    let mut schedule = false;
    if let Some(pending) = pending {
        let Some(reschedule) = dispatch_irq(controller, pending.interrupt(), user) else {
            return 1;
        };
        schedule = reschedule;
        if pending.complete().is_err() {
            return 1;
        }
    }

    // スタックや CPU を切り替える前に、割り込みを受け付けた CPU で EOI を完了する。
    if schedule {
        crate::task::schedule_and_switch();
    }
    if let Some(id) = thread {
        crate::syscall::upcall::prepare_interrupt_return(frame);
        return u64::from(!finish_user_trap(frame, id));
    }
    0
}

pub fn init() {
    if crate::arch::interrupts::are_enabled() {
        crate::arch::halt();
    }
    // 起動時と副 CPU の初期化時には IRQ をマスクし、EL1 スタック、FP/SIMD、ベクターのマッピングを維持する。
    unsafe { crate::arch::exception::install_vectors() };
}

fn resolve_user_abort(abort: UserAbort) -> Result<(), mnu_abi::MemoryFaultCause> {
    use mnu_abi::MemoryFaultCause;
    if abort.write && abort.protection {
        let root = crate::syscall::syscall_entry::current_thread_user_page_table()
            .ok_or(MemoryFaultCause::Unresolved)?;
        match crate::syscall::process::resolve_user_copy_on_write(root, abort.address) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(crate::Kernel::Memory(crate::result::Memory::Busy)) => {
                crate::task::yield_now();
                return Ok(());
            }
            Err(_) => return Err(MemoryFaultCause::Unresolved),
        }
    }
    let cause = match crate::syscall::process::handle_user_memory_fault(
        abort.address,
        abort.write,
        abort.execute,
        false,
    ) {
        Ok(()) => return Ok(()),
        Err(fault) if fault.is_retryable() => {
            // VM は全ガードを解放済み。更新側に実行機会を譲ってから元の命令を再試行する。
            crate::task::yield_now();
            return Ok(());
        }
        Err(fault) => fault.cause(),
    };
    if !abort.protection && crate::interrupt::user_stack::try_grow_user_stack(abort.address) {
        return Ok(());
    }
    Err(cause)
}

fn terminate(frame: &ExceptionFrame, cause: mnu_abi::MemoryFaultCause) -> ! {
    let address =
        if matches!(frame.exception_class(), 0x20 | 0x24) && frame.syndrome() & (1 << 10) == 0 {
            frame.fault_address()
        } else {
            0
        };
    if let Some(id) = crate::task::current_thread_id() {
        crate::task::with_thread_mut(id, |thread| {
            thread.note_exception(crate::util::process_diagnostics::Exception {
                timestamp_ns: crate::syscall::time::monotonic_nanoseconds(),
                vector: u32::from(frame.exception_class()),
                cause: cause as u32,
                error_code: frame.syndrome(),
                instruction: frame.instruction_pointer(),
                stack_pointer: frame.user_stack_pointer(),
                address,
            });
        });
    }
    crate::task::scheduler::exit_current_process(u64::MAX)
}

/// ベクター入口だけがカーネル所有の完全なフレームを渡す。非ゼロを返すと ERET を禁止する。
#[unsafe(no_mangle)]
unsafe extern "C" fn mnu_aarch64_exception_dispatch(raw: *mut ExceptionFrame) -> u64 {
    let frame = unsafe { &mut *raw };
    if frame.origin() == Some(ExceptionOrigin::LowerAArch64) {
        crate::cpu::branch_predictor_barrier();
    }
    if frame.kind() == Some(ExceptionKind::Irq) {
        return handle_irq(frame);
    }
    if frame.kind() != Some(ExceptionKind::Synchronous)
        || frame.origin() != Some(ExceptionOrigin::LowerAArch64)
    {
        // FIQ、SError、カーネル障害には専用処理が必要。未知の特権障害をシステムコール成功として再開しない。
        crate::error!(
            "Unhandled native exception: kind={:?} origin={:?} ESR={:#x} PC={:#x}",
            frame.kind(),
            frame.origin(),
            frame.syndrome(),
            frame.instruction_pointer()
        );
        return 1;
    }
    if crate::syscall::syscall_entry::handle_svc(frame) {
        return 0;
    }
    let Some(id) = retain_user_trap(frame) else {
        return 1;
    };
    if let Some(abort) = frame.user_abort() {
        let cause = match resolve_user_abort(abort) {
            Ok(()) => return u64::from(!finish_user_trap(frame, id)),
            Err(cause) => cause,
        };
        if crate::syscall::prepare_user_exception(frame, abort.address, cause) {
            return u64::from(!finish_user_trap(frame, id));
        }
        terminate(frame, cause);
    }
    terminate(frame, mnu_abi::MemoryFaultCause::Unresolved)
}
