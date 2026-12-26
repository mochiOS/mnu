use crate::result::handle_kernel_error;
use crate::result::{Kernel, Process};
use crate::util::log::LogLevel;
use crate::{debug, info};
use crate::{init::kinit, task, util, BootInfo, Result};
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicUsize;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::Ordering;

const KERNEL_THREAD_STACK_SIZE: usize = 4096 * 8;
#[cfg(target_arch = "x86_64")]
static AP_IDLE_THREAD_SEQ: AtomicUsize = AtomicUsize::new(0);

#[repr(align(16))]
struct KernelStack {
    _bytes: [u8; KERNEL_THREAD_STACK_SIZE],
}

static mut KERNEL_THREAD_STACK: KernelStack = KernelStack {
    _bytes: [0; KERNEL_THREAD_STACK_SIZE],
};

#[cfg(target_arch = "x86_64")]
fn ap_idle_loop() -> ! {
    crate::smp::mark_current_ap_boot_stack_released();
    idle_loop()
}

fn idle_loop() -> ! {
    if let Some(id) = task::current_thread_id() {
        task::with_thread_mut(id, |thread| thread.mark_idle());
    }

    loop {
        crate::mem::frame::report_pressure();
        crate::arch::interrupts::idle_once(task::schedule_and_switch);
    }
}

#[cfg(target_arch = "x86_64")]
fn spawn_ap_idle_thread() -> Result<(task::ThreadId, usize)> {
    let kernel_stack = task::allocate_kernel_stack(KERNEL_THREAD_STACK_SIZE)
        .ok_or(Kernel::Memory(crate::result::Memory::OutOfMemory))?;
    let seq = AP_IDLE_THREAD_SEQ.fetch_add(1, Ordering::AcqRel) + 1;
    let name = alloc::format!("ap-idle-{}", seq);
    let idle_process = match task::Process::try_new(&name, task::PrivilegeLevel::Core, 0) {
        Ok(process) => process,
        Err(_) => {
            task::free_kernel_stack(kernel_stack);
            return Err(Kernel::Memory(crate::result::Memory::OutOfMemory));
        }
    };
    let idle_pid = idle_process.id();
    if task::add_process(idle_process).is_none() {
        task::free_kernel_stack(kernel_stack);
        return Err(Kernel::Process(Process::MaxProcessesReached));
    }
    let mut thread = task::Thread::new(
        idle_pid,
        &name,
        ap_idle_loop,
        kernel_stack,
        KERNEL_THREAD_STACK_SIZE,
    );
    thread.set_cpu_affinity(Some(crate::percpu::current_cpu_id()));
    let Some(thread_id) = task::add_thread(thread) else {
        task::free_kernel_stack(kernel_stack);
        return Err(Kernel::Process(Process::MaxProcessesReached));
    };
    let slot =
        task::thread_slot_index(thread_id).ok_or(Kernel::Process(Process::ProcessNotFound))?;
    Ok((thread_id, slot))
}

/// カーネルメイン関数
fn kernel_main() -> ! {
    early_serial("kernel: kernel_main entered\n");
    util::log::set_level(LogLevel::Info);
    debug!("mnu kernel started");
    #[cfg(target_arch = "x86_64")]
    if let Some(handoff) = crate::smp::handoff() {
        let kernel_cr3 = crate::percpu::kernel_cr3();
        let secondary_entry = secondary_cpu_entry as *const () as usize as u64;
        let ap_count = handoff.ap_count.load(Ordering::Acquire);
        handoff.kernel_cr3.store(kernel_cr3, Ordering::Release);
        handoff
            .kernel_secondary_entry
            .store(secondary_entry, Ordering::Release);
        handoff.ready.store(1, Ordering::Release);
        info!(
            "SMP handoff released secondary CPUs: kernel_cr3={:#x} ap_count={}",
            kernel_cr3, ap_count
        );
    }
    crate::smp::start_secondary_cpus();
    if let Some(process) = task::current_thread_id()
        .and_then(|thread| task::with_thread(thread, |thread| thread.process_id()))
    {
        if let Err(error) = crate::mem::writeback_worker::start(process) {
            crate::warn!("VM writeback executor unavailable: {:?}", error);
        }
    }
    let mut caps = crate::capability::CapabilitySet::empty();
    for cap in crate::capability::Capability::bootstrap_capabilities() {
        if matches!(
            cap,
            crate::capability::Capability::DmaAllocate
                | crate::capability::Capability::MemoryPhysMap
                | crate::capability::Capability::MemoryPhysTranslate
                | crate::capability::Capability::Unsandboxed
        ) {
            continue;
        }

        caps.insert(*cap);
    }
    let kernel_authorities = crate::capability::KernelAuthoritySet::empty();

    // 起動後の構成はカーネルではなく init が決める。
    info!("Starting init");
    let init_pid = crate::syscall::exec::launch_bootstrap_image(
        caps.clone(),
        kernel_authorities,
        crate::task::PrivilegeLevel::Service,
    );
    early_serial("kernel: init exec returned\n");

    crate::util::log::release_boot_marker(format_args!(
        "init launch result={:#x} threads={} ready={}",
        init_pid,
        task::thread_count(),
        task::count_threads_by_state(task::ThreadState::Ready),
    ));

    crate::info!("init pid = {:#x}", init_pid);

    let init = task::ProcessId::from_u64(init_pid);
    let registered = init_pid != 0 && task::with_process(init, |_| ()).is_some();
    if registered {
        crate::policy::register_init_pid(init_pid);
        crate::util::log::release_boot_marker(format_args!("init registered"));
        if let Some(capabilities) =
            task::with_process(task::ProcessId::from_u64(init_pid), |proc| {
                let spawn = proc
                    .capabilities()
                    .contains(crate::capability::Capability::ProcessSpawn);
                let inspect = proc
                    .capabilities()
                    .contains(crate::capability::Capability::ProcessInspect);

                (spawn, inspect)
            })
        {
            crate::info!(
                "init caps: process.spawn={} process.inspect={}",
                capabilities.0,
                capabilities.1
            );
        }
    } else {
        crate::warn!("Failed to start init (ret={:#x})", init_pid);
    }
    crate::performance::mark_boot(crate::performance::BootMilestone::SystemServicesStarted);
    crate::performance::mark_boot(crate::performance::BootMilestone::Idle);
    info!("Kernel initialization complete. Entering idle loop...");
    crate::util::log::release_boot_marker(format_args!(
        "Kernel initialization complete. Entering idle loop..."
    ));
    if registered && task::resume_process_threads(init) != Some(1) {
        crate::error!("Failed to resume init");
        halt_forever();
    }
    idle_loop()
}

/// カーネルエントリポイント（kernel binary から呼ばれる）
pub fn kernel_entry(boot_info: &'static BootInfo) -> ! {
    early_serial("kernel: start\n");
    crate::performance::mark_boot(crate::performance::BootMilestone::MnuEntry);
    crate::util::console::init();
    if let Err(error) = boot_info.validate() {
        crate::error!("Boot ABI validation failed: {:?}", error);
        halt_forever();
    }
    crate::smp::set_boot_info_addr(boot_info as *const BootInfo as u64);
    crate::percpu::configure_boot_cpu(boot_info);
    match crate::boot_memory::preparation_status() {
        Some(crate::boot_memory::BootMemoryPreparation::Succeeded { reclaimed_bytes }) => {
            crate::info!("Reclaimed {} bootloader bytes", reclaimed_bytes)
        }
        Some(crate::boot_memory::BootMemoryPreparation::Failed) => {
            crate::warn!("Bootloader memory reclamation was skipped")
        }
        None => {}
    }
    let module_installed = unsafe {
        crate::init::boot_data::install(boot_info.initfs_addr, boot_info.initfs_size as usize)
    };
    if module_installed.is_err() {
        early_serial("kernel: boot module registration failed\n");
    }
    #[cfg(target_arch = "x86_64")]
    crate::smp::set_handoff_addr(boot_info.smp_handoff_addr);
    match kinit(boot_info) {
        Ok(_) => {
            early_serial("kernel: kinit completed\n");
        }
        Err(e) => {
            handle_kernel_error(e);
            halt_forever();
        }
    }
    create_kernel_proc().unwrap_or_else(|e| {
        handle_kernel_error(e);
        halt_forever();
    });
    task::start_scheduling();
}

#[unsafe(no_mangle)]
#[cfg(target_arch = "x86_64")]
pub extern "sysv64" fn secondary_cpu_entry(boot_info: *const BootInfo, boot_stack_top: u64) -> ! {
    crate::percpu::enable_multiple_cpus();
    let Some(boot_info) = (unsafe { boot_info.as_ref() }) else {
        halt_forever();
    };
    crate::smp::set_handoff_addr(boot_info.smp_handoff_addr);
    crate::smp::register_current_ap_boot_stack(boot_stack_top);
    info!(
        "Secondary CPU entering kernel: boot_info={:#x} handoff={:#x}",
        boot_info as *const BootInfo as u64, boot_info.smp_handoff_addr
    );
    #[cfg(target_arch = "x86_64")]
    crate::mem::gdt::init();
    crate::interrupt::init_idt();
    info!("Secondary CPU IDT initialized");
    crate::cpu::init();
    info!("Secondary CPU CPU features initialized");
    crate::syscall::syscall_entry::init_syscall_current_cpu();
    info!("Secondary CPU syscall state initialized");
    if crate::smp::enable_local_scheduler_timer() {
        info!("Secondary CPU scheduler timer initialized");
    } else {
        crate::warn!("Secondary CPU scheduler timer unavailable");
    }
    let (idle_thread_id, idle_thread_slot) = match spawn_ap_idle_thread() {
        Ok(v) => v,
        Err(err) => {
            crate::warn!("Failed to create AP idle thread: {:?}", err);
            halt_forever();
        }
    };
    if let Some(handoff) = crate::smp::handoff() {
        let before = handoff.ap_count.fetch_add(1, Ordering::SeqCst);
        info!(
            "Secondary CPU online: ap_count {} -> {}",
            before,
            before + 1
        );
    }
    info!(
        "Secondary CPU switching to idle thread {:?} (slot={})",
        idle_thread_id, idle_thread_slot
    );
    task::set_thread_state(idle_thread_id, task::ThreadState::Running);
    crate::mem::tlb_shootdown::mark_current_cpu_online();
    crate::arch::interrupts::enable();
    unsafe {
        task::context::switch_to_thread_with_slots(None, idle_thread_id, idle_thread_slot);
    }
    crate::warn!("Secondary CPU idle thread switch returned unexpectedly");
    halt_forever();
}

#[used]
#[unsafe(no_mangle)]
#[cfg(target_arch = "x86_64")]
pub static SECONDARY_CPU_ENTRY: unsafe extern "sysv64" fn(*const BootInfo, u64) -> ! =
    secondary_cpu_entry;

/// カーネルメインプロセスの作成
fn create_kernel_proc() -> Result<()> {
    let kernel_process = task::Process::try_new("kernel", task::PrivilegeLevel::Core, 0)
        .map_err(|_| Kernel::Memory(crate::result::Memory::OutOfMemory))?;
    let kernel_pid = kernel_process.id();

    if task::add_process(kernel_process).is_none() {
        return Err(Kernel::Process(Process::MaxProcessesReached));
    }

    let stack_addr = (&raw const KERNEL_THREAD_STACK as *const u8) as u64;
    let mut kernel_thread = task::Thread::new(
        kernel_pid,
        "core",
        kernel_main,
        stack_addr,
        KERNEL_THREAD_STACK_SIZE,
    );
    kernel_thread.set_cpu_affinity(Some(crate::percpu::current_cpu_id()));

    if task::add_thread(kernel_thread).is_none() {
        return Err(Kernel::Process(Process::MaxProcessesReached));
    }

    Ok(())
}

pub fn early_serial(text: &str) {
    let _ = crate::util::console::early_write(text);
}

/// システムを無限ループで停止
fn halt_forever() -> ! {
    loop {
        crate::arch::wait_for_interrupt();
    }
}
