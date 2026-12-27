use core::arch::{asm, global_asm};
use core::ptr;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::arch::memory::paging::{Page, PageTableFlags, PhysFrame, Size4KiB};
use crate::arch::memory::{PhysAddr, VirtAddr};
use spin::Once;
use x86_64::registers::model_specific::{ApicBase, ApicBaseFlags};

use crate::smp::boot_info;
use crate::{BootInfo, SmpHandoff};

const AP_BOOT_STACK_SIZE: usize = 0x2000;
const X2APIC_SIVR_MSR: u32 = 0x80F;
const X2APIC_EOI_MSR: u32 = 0x80B;
const X2APIC_ICR_MSR: u32 = 0x830;
const X2APIC_LVT_TIMER_MSR: u32 = 0x832;
const X2APIC_TIMER_INITIAL_COUNT_MSR: u32 = 0x838;
const X2APIC_TIMER_CURRENT_COUNT_MSR: u32 = 0x839;
const X2APIC_TIMER_DIVIDE_MSR: u32 = 0x83E;
const APIC_SIVR_ENABLE: u64 = 1 << 8;
const APIC_TIMER_VECTOR: u8 = 48;
const APIC_TIMER_PERIODIC: u32 = 1 << 17;
const APIC_TIMER_MASKED: u32 = 1 << 16;
const APIC_TIMER_DIVIDE_BY_16: u32 = 0x3;
const APIC_TIMER_CALIBRATION_TICKS: u64 = 10;
static SMP_HANDOFF_ADDR: AtomicU64 = AtomicU64::new(0);
static TRAMPOLINE_PHYS: AtomicU64 = AtomicU64::new(0);
static TRAMPOLINE_SIZE: AtomicUsize = AtomicUsize::new(0);
static APIC_TIMER_INITIAL_COUNT: AtomicU64 = AtomicU64::new(0);
static AP_BOOT_STACK_STATE: [AtomicU64; crate::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::percpu::MAX_CPUS];
const AP_BOOT_STACK_RELEASED: u64 = 1;

#[derive(Clone, Copy)]
struct ApBootStack {
    first_frame: PhysFrame<Size4KiB>,
    page_count: usize,
    top: u64,
}

#[derive(Clone, Copy)]
struct TrampolineLayout {
    size: usize,
    gdtr_load_off: usize,
    pm32_jump_off: usize,
    pm32_entry_off: usize,
    kernel_cr3_load_off: usize,
    lm64_jump_off: usize,
    lm64_entry_off: usize,
    kernel_cr3_off: usize,
    boot_info_ptr_off: usize,
    kernel_secondary_entry_off: usize,
    stack_top_off: usize,
    gdt_off: usize,
    gdtr_off: usize,
}

static TRAMPOLINE_LAYOUT: Once<TrampolineLayout> = Once::new();

fn allocate_ap_boot_stack() -> Option<ApBootStack> {
    let page_count = AP_BOOT_STACK_SIZE.checked_add(0xfff)? / 0x1000;
    let first_frame = crate::mem::frame::allocate_contiguous_frames(page_count).ok()?;
    let stack_start = first_frame
        .start_address()
        .as_u64()
        .checked_add(crate::mem::paging::physical_memory_offset()?)?;
    // フレームアロケーターでこの AP に page_count 個の連続フレームを確保済み。下でトランポリンを書き換えるまで他 CPU からは見えない。
    unsafe {
        (stack_start as *mut u8).write_bytes(0, AP_BOOT_STACK_SIZE);
    }
    let top = stack_start
        .checked_add(AP_BOOT_STACK_SIZE as u64)
        .map(|top| top & !0xf)?;
    Some(ApBootStack {
        first_frame,
        page_count,
        top,
    })
}

fn free_ap_boot_stack(stack: ApBootStack) {
    let first_phys = stack.first_frame.start_address().as_u64();
    for page_index in 0..stack.page_count {
        let phys = first_phys + (page_index as u64) * 0x1000;
        let frame = PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(phys));
        if let Err(err) = crate::mem::frame::deallocate_frame(frame) {
            crate::warn!(
                "AP boot stack frame release failed at {:#x}: {:?}",
                phys,
                err
            );
        }
    }
}

pub(crate) fn register_current_ap_boot_stack(stack_top: u64) {
    debug_assert_eq!(stack_top & AP_BOOT_STACK_RELEASED, 0);
    AP_BOOT_STACK_STATE[crate::percpu::current_cpu_id()].store(stack_top, Ordering::Release);
}

pub(crate) fn mark_current_ap_boot_stack_released() {
    let cpu_id = crate::percpu::current_cpu_id();
    AP_BOOT_STACK_STATE[cpu_id].fetch_or(AP_BOOT_STACK_RELEASED, Ordering::Release);
}

fn take_released_ap_boot_stack(stack_top: u64) -> bool {
    let released_state = stack_top | AP_BOOT_STACK_RELEASED;
    AP_BOOT_STACK_STATE.iter().any(|state| {
        state
            .compare_exchange(released_state, 0, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    })
}

global_asm!(
    r#"
    .section .data.ap_trampoline, "aw"
    .global __mnu_ap_trampoline_start
    .global __mnu_ap_trampoline_end
    .global __mnu_ap_trampoline_gdtr_load
    .global __mnu_ap_trampoline_pm32_jump
    .global __mnu_ap_trampoline_pm32_entry
    .global __mnu_ap_trampoline_kernel_cr3_load
    .global __mnu_ap_trampoline_lm64_jump
    .global __mnu_ap_trampoline_lm64_entry
    .global __mnu_ap_trampoline_kernel_cr3
    .global __mnu_ap_trampoline_boot_info_ptr
    .global __mnu_ap_trampoline_kernel_secondary_entry
    .global __mnu_ap_trampoline_stack_top
    .global __mnu_ap_trampoline_gdt
    .global __mnu_ap_trampoline_gdtr

__mnu_ap_trampoline_start:
    .code16
    cli
    // Firmware can represent the wake address with different CS:IP pairs.
    // Force the same page-relative CS base used after a startup IPI.
    .byte 0xea
    .word 2f - __mnu_ap_trampoline_start
    .word 0
2:
    cld
    mov ax, cs
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x0fe0
__mnu_ap_trampoline_gdtr_load:
    mov bx, 0x1234
    lgdt [bx]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
__mnu_ap_trampoline_pm32_jump:
    ljmp 0x08, 0x1234

    .code32
__mnu_ap_trampoline_pm32_entry:
__mnu_ap_trampoline_kernel_cr3_load:
    mov ebx, 0x12345678
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x0fe0
    mov eax, dword ptr [ebx]
    // A dormant wake page must not enter paging or branch to AP state.
    test eax, eax
    jnz 3f
4:
    hlt
    jmp 4b
3:
    mov cr3, eax
    mov eax, cr4
    or eax, 1 << 5
    mov cr4, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr
    mov eax, cr0
    or eax, 1 << 31
    mov cr0, eax
__mnu_ap_trampoline_lm64_jump:
    ljmp 0x18, 0x12345678

    .code64
__mnu_ap_trampoline_lm64_entry:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    lea rbx, [rip + __mnu_ap_trampoline_stack_top]
    mov rsp, qword ptr [rbx]
    sub rsp, 8
    mov rdi, qword ptr [rbx - 16]
    mov rsi, qword ptr [rbx]
    mov rax, qword ptr [rbx - 8]
    jmp rax

    .align 8
__mnu_ap_trampoline_kernel_cr3:
    .quad 0
__mnu_ap_trampoline_boot_info_ptr:
    .quad 0
__mnu_ap_trampoline_kernel_secondary_entry:
    .quad 0
__mnu_ap_trampoline_stack_top:
    .quad 0
__mnu_ap_trampoline_gdt:
    .quad 0x0000000000000000
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
    .quad 0x00AF9A000000FFFF
__mnu_ap_trampoline_gdtr:
    .word 0
    .long 0
__mnu_ap_trampoline_gdt_end:
__mnu_ap_trampoline_end:
"#
);

extern "C" {
    static __mnu_ap_trampoline_start: u8;
    static __mnu_ap_trampoline_end: u8;
    static __mnu_ap_trampoline_gdtr_load: u8;
    static __mnu_ap_trampoline_pm32_jump: u8;
    static __mnu_ap_trampoline_pm32_entry: u8;
    static __mnu_ap_trampoline_kernel_cr3_load: u8;
    static __mnu_ap_trampoline_lm64_jump: u8;
    static __mnu_ap_trampoline_lm64_entry: u8;
    static mut __mnu_ap_trampoline_kernel_cr3: u64;
    static mut __mnu_ap_trampoline_boot_info_ptr: u64;
    static mut __mnu_ap_trampoline_kernel_secondary_entry: u64;
    static mut __mnu_ap_trampoline_stack_top: u64;
    static mut __mnu_ap_trampoline_gdt: u8;
    static mut __mnu_ap_trampoline_gdtr: u8;
}

#[inline]
unsafe fn trampoline_start_ptr() -> *const u8 {
    core::ptr::addr_of!(__mnu_ap_trampoline_start)
}

#[inline]
unsafe fn trampoline_end_ptr() -> *const u8 {
    core::ptr::addr_of!(__mnu_ap_trampoline_end)
}

fn trampoline_layout() -> &'static TrampolineLayout {
    TRAMPOLINE_LAYOUT.call_once(|| unsafe {
        let start = trampoline_start_ptr() as usize;
        let end = trampoline_end_ptr() as usize;
        let size = end.saturating_sub(start);
        TrampolineLayout {
            size,
            gdtr_load_off: core::ptr::addr_of!(__mnu_ap_trampoline_gdtr_load) as usize - start,
            pm32_jump_off: core::ptr::addr_of!(__mnu_ap_trampoline_pm32_jump) as usize - start,
            pm32_entry_off: core::ptr::addr_of!(__mnu_ap_trampoline_pm32_entry) as usize - start,
            kernel_cr3_load_off: core::ptr::addr_of!(__mnu_ap_trampoline_kernel_cr3_load) as usize
                - start,
            lm64_jump_off: core::ptr::addr_of!(__mnu_ap_trampoline_lm64_jump) as usize - start,
            lm64_entry_off: core::ptr::addr_of!(__mnu_ap_trampoline_lm64_entry) as usize - start,
            kernel_cr3_off: core::ptr::addr_of!(__mnu_ap_trampoline_kernel_cr3) as usize - start,
            boot_info_ptr_off: core::ptr::addr_of!(__mnu_ap_trampoline_boot_info_ptr) as usize
                - start,
            kernel_secondary_entry_off: core::ptr::addr_of!(
                __mnu_ap_trampoline_kernel_secondary_entry
            ) as usize
                - start,
            stack_top_off: core::ptr::addr_of!(__mnu_ap_trampoline_stack_top) as usize - start,
            gdt_off: core::ptr::addr_of!(__mnu_ap_trampoline_gdt) as usize - start,
            gdtr_off: core::ptr::addr_of!(__mnu_ap_trampoline_gdtr) as usize - start,
        }
    })
}

pub fn set_handoff_addr(addr: u64) {
    SMP_HANDOFF_ADDR.store(addr, Ordering::Release);
}

pub fn handoff() -> Option<&'static SmpHandoff> {
    let addr = SMP_HANDOFF_ADDR.load(Ordering::Acquire);
    if addr == 0 {
        None
    } else {
        Some(unsafe { &*(addr as *const SmpHandoff) })
    }
}

fn cpu_has_x2apic() -> bool {
    let ecx: u32;
    unsafe {
        asm!(
            "xchg {rbx_tmp}, rbx",
            "cpuid",
            "xchg {rbx_tmp}, rbx",
            inout("eax") 1u32 => _,
            inout("ecx") 0u32 => ecx,
            rbx_tmp = inout(reg) 0u64 => _,
            out("edx") _,
            options(nomem, nostack)
        );
    }
    (ecx & (1 << 21)) != 0
}

#[inline]
unsafe fn read_msr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    asm!(
        "rdmsr",
        in("ecx") msr,
        out("eax") lo,
        out("edx") hi,
        options(nomem, nostack)
    );
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn write_msr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    asm!(
        "wrmsr",
        in("ecx") msr,
        in("eax") lo,
        in("edx") hi,
        options(nomem, nostack)
    );
}

#[inline]
unsafe fn x2apic_write(msr: u32, val: u64) {
    write_msr(msr, val);
}

#[inline]
unsafe fn x2apic_read(msr: u32) -> u64 {
    read_msr(msr)
}

#[inline]
unsafe fn xapic_mmio_base() -> Option<*mut u32> {
    let (frame, _) = ApicBase::read();
    let phys = frame.start_address().as_u64();
    let phys_off = crate::mem::paging::physical_memory_offset().unwrap_or(0);
    let virt = phys.checked_add(phys_off)?;
    Some(virt as *mut u32)
}

#[inline]
unsafe fn xapic_write(offset: usize, value: u32) -> Option<()> {
    let base = xapic_mmio_base()?;
    core::ptr::write_volatile(base.add(offset / 4), value);
    Some(())
}

#[inline]
unsafe fn xapic_read(offset: usize) -> Option<u32> {
    let base = xapic_mmio_base()?;
    Some(core::ptr::read_volatile(base.add(offset / 4)))
}

fn apic_mode_is_x2apic() -> bool {
    let (_, flags) = ApicBase::read();
    flags.contains(ApicBaseFlags::X2APIC_ENABLE)
}

pub fn init_local_apic() {
    let x2apic_supported = cpu_has_x2apic();
    let (frame, flags) = ApicBase::read();

    unsafe {
        if x2apic_supported {
            ApicBase::write(
                frame,
                flags | ApicBaseFlags::LAPIC_ENABLE | ApicBaseFlags::X2APIC_ENABLE,
            );
            x2apic_write(X2APIC_SIVR_MSR, APIC_SIVR_ENABLE | 0xff);
            crate::info!("Local APIC initialized in x2APIC mode");
            return;
        }

        ApicBase::write(frame, flags | ApicBaseFlags::LAPIC_ENABLE);
        if crate::mem::paging::physical_memory_offset().is_some() {
            let _ = xapic_write(0xF0, APIC_SIVR_ENABLE as u32 | 0xff);
            crate::info!("Local APIC initialized in xAPIC mode");
        } else {
            crate::warn!(
                "xAPIC mode selected but physical offset is unavailable; deferring MMIO setup"
            );
        }
    }
}

fn local_apic_write(x2apic_msr: u32, xapic_offset: usize, value: u32) -> bool {
    if apic_mode_is_x2apic() {
        unsafe { x2apic_write(x2apic_msr, u64::from(value)) };
        true
    } else {
        unsafe { xapic_write(xapic_offset, value) }.is_some()
    }
}

fn local_apic_read(x2apic_msr: u32, xapic_offset: usize) -> Option<u32> {
    if apic_mode_is_x2apic() {
        Some(unsafe { x2apic_read(x2apic_msr) } as u32)
    } else {
        unsafe { xapic_read(xapic_offset) }
    }
}

pub fn local_apic_eoi() {
    if apic_mode_is_x2apic() {
        unsafe { x2apic_write(X2APIC_EOI_MSR, 0) };
    } else {
        let _ = unsafe { xapic_write(0xB0, 0) };
    }
}

fn calibrate_apic_timer() -> Option<u32> {
    if !local_apic_write(
        X2APIC_LVT_TIMER_MSR,
        0x320,
        APIC_TIMER_MASKED | u32::from(APIC_TIMER_VECTOR),
    ) || !local_apic_write(X2APIC_TIMER_DIVIDE_MSR, 0x3E0, APIC_TIMER_DIVIDE_BY_16)
    {
        return None;
    }

    let initial_tick = crate::interrupt::timer::get_ticks();
    while crate::interrupt::timer::get_ticks() == initial_tick {
        core::hint::spin_loop();
    }
    let start_tick = crate::interrupt::timer::get_ticks();
    if !local_apic_write(X2APIC_TIMER_INITIAL_COUNT_MSR, 0x380, u32::MAX) {
        return None;
    }
    while crate::interrupt::timer::get_ticks().saturating_sub(start_tick)
        < APIC_TIMER_CALIBRATION_TICKS
    {
        core::hint::spin_loop();
    }
    let current = local_apic_read(X2APIC_TIMER_CURRENT_COUNT_MSR, 0x390)?;
    let elapsed = u32::MAX.saturating_sub(current);
    let count = elapsed / APIC_TIMER_CALIBRATION_TICKS as u32;
    (count != 0).then_some(count)
}

fn prepare_secondary_timer() {
    match calibrate_apic_timer() {
        Some(count) => {
            APIC_TIMER_INITIAL_COUNT.store(u64::from(count), Ordering::Release);
            crate::info!("Local APIC timer calibrated: initial_count={}", count);
        }
        None => crate::warn!("Local APIC timer calibration failed; AP preemption unavailable"),
    }
    let _ = local_apic_write(
        X2APIC_LVT_TIMER_MSR,
        0x320,
        APIC_TIMER_MASKED | u32::from(APIC_TIMER_VECTOR),
    );
    let _ = local_apic_write(X2APIC_TIMER_INITIAL_COUNT_MSR, 0x380, 0);
}

pub fn enable_local_scheduler_timer() -> bool {
    let count = APIC_TIMER_INITIAL_COUNT.load(Ordering::Acquire) as u32;
    if count == 0 {
        return false;
    }
    local_apic_write(X2APIC_TIMER_DIVIDE_MSR, 0x3E0, APIC_TIMER_DIVIDE_BY_16)
        && local_apic_write(
            X2APIC_LVT_TIMER_MSR,
            0x320,
            APIC_TIMER_PERIODIC | u32::from(APIC_TIMER_VECTOR),
        )
        && local_apic_write(X2APIC_TIMER_INITIAL_COUNT_MSR, 0x380, count)
}

/// 起動 vCPU 用の仮想 x2APIC タイマーを開始する。
///
/// 仮想タイマーはハイパーバイザーが CPUID で公開した安定した TSC 周波数から直接進める。
pub fn enable_hypervisor_scheduler_timer() -> bool {
    if !crate::hypervisor_guest::is_active() {
        return false;
    }

    let tsc_khz = crate::hypervisor_guest::tsc_frequency_khz();
    if tsc_khz == 0 {
        return false;
    }
    let ticks_per_period = u64::from(tsc_khz)
        .saturating_mul(1000)
        .saturating_div(crate::interrupt::timer::ticks_per_second())
        .saturating_div(16);
    let Ok(initial_count) = u32::try_from(ticks_per_period) else {
        return false;
    };
    if initial_count == 0 {
        return false;
    }

    init_local_apic();
    APIC_TIMER_INITIAL_COUNT.store(u64::from(initial_count), Ordering::Release);
    enable_local_scheduler_timer()
}

#[inline]
fn wait_for_icr_idle_x2apic() {
    loop {
        let icr = unsafe { x2apic_read(X2APIC_ICR_MSR) };
        if (icr & (1 << 12)) == 0 {
            break;
        }
        core::hint::spin_loop();
    }
}

#[inline]
fn wait_for_icr_idle_xapic() {
    loop {
        let icr = unsafe { xapic_read(0x300) };
        if icr.is_some_and(|value| value & (1 << 12) == 0) {
            break;
        }
        core::hint::spin_loop();
    }
}

fn apic_delay_ticks(ticks: u64) {
    let start = crate::interrupt::timer::get_ticks();
    while crate::interrupt::timer::get_ticks().saturating_sub(start) < ticks {
        core::hint::spin_loop();
    }
}

unsafe fn write_icr_x2apic(apic_id: u32, low: u32) {
    x2apic_write(X2APIC_ICR_MSR, ((apic_id as u64) << 32) | (low as u64));
}

unsafe fn write_icr_xapic(apic_id: u32, low: u32) {
    let _ = xapic_write(0x310, apic_id << 24);
    let _ = xapic_write(0x300, low);
}

fn startup_ipi_command(vector: u8) -> u32 {
    0x0000_0600 | u32::from(vector)
}

/// 初期化済みローカル APIC に固定のエッジトリガー割り込みを送る。
pub(crate) fn send_fixed_ipi(apic_id: u32, vector: u8) -> bool {
    if vector < 32 {
        return false;
    }
    let (_, flags) = ApicBase::read();
    if !flags.contains(ApicBaseFlags::LAPIC_ENABLE) {
        return false;
    }
    if apic_mode_is_x2apic() {
        unsafe {
            wait_for_icr_idle_x2apic();
            write_icr_x2apic(apic_id, u32::from(vector));
        }
        true
    } else {
        if apic_id > u8::MAX as u32 || unsafe { xapic_mmio_base() }.is_none() {
            return false;
        }
        unsafe {
            wait_for_icr_idle_xapic();
            write_icr_xapic(apic_id, u32::from(vector));
        }
        true
    }
}

fn init_ipi_command() -> u32 {
    0x0000_4500
}

pub fn start_ap(apic_id: u32, vector: u8) -> bool {
    if apic_mode_is_x2apic() {
        unsafe {
            write_icr_x2apic(apic_id, init_ipi_command());
            wait_for_icr_idle_x2apic();
            apic_delay_ticks(10);
            write_icr_x2apic(apic_id, startup_ipi_command(vector));
            wait_for_icr_idle_x2apic();
            apic_delay_ticks(1);
            write_icr_x2apic(apic_id, startup_ipi_command(vector));
            wait_for_icr_idle_x2apic();
        }
        true
    } else {
        unsafe {
            write_icr_xapic(apic_id, init_ipi_command());
            wait_for_icr_idle_xapic();
            apic_delay_ticks(10);
            write_icr_xapic(apic_id, startup_ipi_command(vector));
            wait_for_icr_idle_xapic();
            apic_delay_ticks(1);
            write_icr_xapic(apic_id, startup_ipi_command(vector));
            wait_for_icr_idle_xapic();
        }
        true
    }
}

unsafe fn write_trampoline_field(base_virt: u64, offset: usize, value: u64) {
    let ptr = (base_virt + offset as u64) as *mut u64;
    ptr::write_unaligned(ptr, value);
}

unsafe fn patch_trampoline_u16(base_virt: u64, instr_offset: usize, value: u16) {
    let ptr = (base_virt + instr_offset as u64 + 1) as *mut u16;
    ptr::write_unaligned(ptr, value);
}

unsafe fn patch_trampoline_u32(base_virt: u64, instr_offset: usize, value: u32) {
    let ptr = (base_virt + instr_offset as u64 + 1) as *mut u32;
    ptr::write_unaligned(ptr, value);
}

unsafe fn patch_gdt_descriptor_base(base_virt: u64, descriptor_offset: usize, base: u32) {
    let desc = (base_virt + descriptor_offset as u64) as *mut u8;
    ptr::write(desc.add(2), (base & 0xFF) as u8);
    ptr::write(desc.add(3), ((base >> 8) & 0xFF) as u8);
    ptr::write(desc.add(4), ((base >> 16) & 0xFF) as u8);
    ptr::write(desc.add(7), ((base >> 24) & 0xFF) as u8);
}

unsafe fn write_trampoline_gdtr(base_virt: u64, gdtr_offset: usize, gdt_phys: u64) {
    let gdtr_ptr = (base_virt + gdtr_offset as u64) as *mut u8;
    ptr::write_unaligned(gdtr_ptr as *mut u16, ((4 * 8) - 1) as u16);
    ptr::write_unaligned(gdtr_ptr.add(2) as *mut u32, gdt_phys as u32);
}

/// Copy and relocate the same 16/32/64-bit transition code for both paths.
/// The caller must own a writable low page. No CPU may be executing from it.
unsafe fn relocate_trampoline(trampoline_phys: u64, capacity: u64) -> Option<u64> {
    let layout = trampoline_layout();
    if trampoline_phys == 0 || trampoline_phys >= 1 << 20 || trampoline_phys % 4096 != 0
        || layout.size == 0 || layout.size as u64 > capacity || layout.size > 0xfe0
    {
        return None;
    }
    let phys_off = crate::mem::paging::physical_memory_offset().unwrap_or(0);
    let trampoline_virt = trampoline_phys.checked_add(phys_off)?;
    let template = core::slice::from_raw_parts(trampoline_start_ptr(), layout.size);
    ptr::copy_nonoverlapping(template.as_ptr(), trampoline_virt as *mut u8, layout.size);
    // cli; ljmp ptr16:16. The offset was resolved by the assembler.
    ptr::write_unaligned((trampoline_virt + 4) as *mut u16, (trampoline_phys >> 4) as u16);
    patch_trampoline_u16(
        trampoline_virt,
        layout.gdtr_load_off,
        layout.gdtr_off as u16,
    );
    patch_trampoline_u16(
        trampoline_virt,
        layout.pm32_jump_off,
        layout.pm32_entry_off as u16,
    );
    patch_trampoline_u32(
        trampoline_virt,
        layout.kernel_cr3_load_off,
        layout.kernel_cr3_off as u32,
    );
    patch_trampoline_u32(
        trampoline_virt,
        layout.lm64_jump_off,
        (trampoline_phys + layout.lm64_entry_off as u64) as u32,
    );
    write_trampoline_gdtr(
        trampoline_virt,
        layout.gdtr_off,
        trampoline_phys + layout.gdt_off as u64,
    );
    patch_gdt_descriptor_base(trampoline_virt, layout.gdt_off + 8, trampoline_phys as u32);
    patch_gdt_descriptor_base(trampoline_virt, layout.gdt_off + 16, trampoline_phys as u32);
    Some(trampoline_virt)
}

fn prepare_resume_page() {
    let Some(resume) = crate::boot_memory::resume_descriptor() else { return };
    let page = u64::from(resume.page);
    // Only the verified, kernel-retained page is used. The trailer remains
    // intact. CR3, stack and entry stay zero until a suspend transaction.
    // No firmware vector or additional executable mapping is published.
    if unsafe { relocate_trampoline(page, mnu_abi::boot::resume::Resume::OFFSET) }.is_none() {
        crate::warn!("S3 bootstrap does not fit its dedicated page");
    }
}

unsafe fn install_trampoline(boot_info: &'static BootInfo) -> Option<()> {
    let trampoline_phys = boot_info.smp_trampoline_addr;
    let layout = trampoline_layout();
    let handoff = handoff()?;
    let kernel_cr3 = handoff.kernel_cr3.load(Ordering::Acquire);
    let entry_ptr = handoff.kernel_secondary_entry.load(Ordering::Acquire);
    if kernel_cr3 == 0 || kernel_cr3 > u32::MAX as u64 || entry_ptr == 0 {
        crate::warn!("Invalid secondary CPU entry or page table");
        return None;
    }
    let trampoline_virt = relocate_trampoline(trampoline_phys, boot_info.smp_trampoline_size)?;
    write_trampoline_field(trampoline_virt, layout.kernel_cr3_off, kernel_cr3);
    write_trampoline_field(trampoline_virt, layout.boot_info_ptr_off, boot_info as *const BootInfo as u64);
    write_trampoline_field(trampoline_virt, layout.kernel_secondary_entry_off, entry_ptr);
    TRAMPOLINE_PHYS.store(trampoline_phys, Ordering::Release);
    TRAMPOLINE_SIZE.store(layout.size, Ordering::Release);

    crate::info!(
        "SMP trampoline installed at {:#x} size={} kernel_cr3={:#x}",
        trampoline_phys,
        layout.size,
        kernel_cr3
    );
    Some(())
}

pub fn start_secondary_cpus() {
    prepare_resume_page();
    let boot_info = match boot_info() {
        Some(info) => info,
        None => {
            crate::warn!("boot_info unavailable; skipping AP startup");
            return;
        }
    };
    let handoff = match handoff() {
        Some(handoff) => handoff,
        None => {
            crate::warn!("SMP handoff unavailable; skipping AP startup");
            return;
        }
    };

    init_local_apic();

    if boot_info.cpu_enabled <= 1 {
        crate::mem::tlb_shootdown::mark_current_cpu_online();
        crate::info!(
            "single CPU detected (enabled={}); skipping AP startup",
            boot_info.cpu_enabled
        );
        return;
    }

    // 起動 CPU は直接起動時に PIT、mBoot 下で仮想 APIC を使用済み。PIT の較正は直接起動の副 CPU だけに必要。
    if !crate::hypervisor_guest::is_active() {
        prepare_secondary_timer();
    }
    crate::mem::tlb_shootdown::mark_current_cpu_online();

    if unsafe { install_trampoline(boot_info) }.is_none() {
        crate::warn!("AP trampoline installation failed; skipping AP startup");
        return;
    }

    let trampoline_phys = TRAMPOLINE_PHYS.load(Ordering::Acquire);
    if trampoline_phys == 0 {
        crate::warn!("AP trampoline not installed");
        return;
    }
    let phys_off = crate::mem::paging::physical_memory_offset().unwrap_or(0);
    let trampoline_virt = trampoline_phys + phys_off;
    let trampoline_size = TRAMPOLINE_SIZE.load(Ordering::Acquire);
    let layout = trampoline_layout();
    let vector = (trampoline_phys >> 12) as u8;

    let trampoline_addr = VirtAddr::new(trampoline_phys);
    let identity_mapped = crate::mem::paging::translate_addr(trampoline_addr)
        .is_some_and(|phys| phys.as_u64() == trampoline_phys);
    if !identity_mapped {
        let trampoline_page = Page::<Size4KiB>::containing_address(trampoline_addr);
        let trampoline_frame =
            PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(trampoline_phys));
        if let Err(err) = crate::mem::paging::map_page(
            trampoline_page,
            trampoline_frame,
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE,
        ) {
            crate::warn!(
                "Failed to identity-map AP trampoline page at {:#x}: {:?}",
                trampoline_phys,
                err
            );
            return;
        }
        crate::info!(
            "Identity-mapped AP trampoline page at {:#x}",
            trampoline_phys
        );
    } else {
        crate::info!(
            "AP trampoline page already identity-mapped at {:#x}",
            trampoline_phys
        );
    }

    let bsp_hardware_id = boot_info.bsp_hardware_id;
    let cpu_count = (boot_info.cpu_id_count as usize).min(crate::MAX_CPU_IDS);
    let expected_ap_count = boot_info.cpu_enabled.saturating_sub(1);
    let mut started = 0usize;

    crate::info!(
        "Starting APIC IPIs: total={} enabled={} vector={:#x} trampoline_size={} expected_ap_count={}",
        boot_info.cpu_total,
        boot_info.cpu_enabled,
        vector,
        trampoline_size,
        expected_ap_count
    );

    for &hardware_id in boot_info.cpu_hardware_ids.iter().take(cpu_count) {
        if hardware_id == bsp_hardware_id {
            continue;
        }
        let Ok(apic_id) = u32::try_from(hardware_id) else {
            crate::warn!("Invalid x86 CPU hardware ID: {:#x}", hardware_id);
            continue;
        };

        let Some(boot_stack) = allocate_ap_boot_stack() else {
            crate::warn!("AP boot stack allocation failed for APIC ID {}", apic_id);
            continue;
        };

        let before = handoff.ap_count.load(Ordering::Acquire);
        crate::info!(
            "Starting APIC IPI for APIC ID {} (before ap_count={})",
            apic_id,
            before
        );

        unsafe {
            write_trampoline_field(trampoline_virt, layout.stack_top_off, boot_stack.top);
        }
        if !start_ap(apic_id, vector) {
            crate::warn!("APIC IPI start failed for APIC ID {}", apic_id);
            free_ap_boot_stack(boot_stack);
            continue;
        }

        if !wait_for_ap(handoff, before, apic_id) {
            // A late AP can still read the shared entry page. Keep its stack
            // and never overwrite the handoff for another AP on this boot.
            crate::util::console::print(format_args!(
                "SMP: APIC ID {} timed out, stopping secondary CPU startup\n",
                apic_id
            ));
            break;
        }
        started += 1;
        reclaim_ap_stack(boot_stack, apic_id);
    }

    if started == expected_ap_count as usize {
        // All APs have consumed their handoff. Disarm the entry before
        // dropping the reference to the last temporary stack.
        unsafe {
            write_trampoline_field(trampoline_virt, layout.kernel_cr3_off, 0);
            write_trampoline_field(trampoline_virt, layout.stack_top_off, 0);
        }
        crate::util::console::print(format_args!("SMP: all secondary CPUs online\n"));
    }
    crate::info!(
        "APIC startup finished: started={} expected={}",
        started,
        expected_ap_count
    );
}

fn wait_for_ap(handoff: &SmpHandoff, before: u64, apic_id: u32) -> bool {
    let start_tick = crate::interrupt::timer::get_ticks();
    loop {
        let after = handoff.ap_count.load(Ordering::Acquire);
        if after > before {
            crate::info!(
                "APIC ID {} came online (ap_count {} -> {})",
                apic_id,
                before,
                after
            );
            return true;
        }
        if crate::interrupt::timer::get_ticks().saturating_sub(start_tick) > 250 {
            crate::warn!(
                "APIC ID {} startup timed out (ap_count stayed at {})",
                apic_id,
                before
            );
            return false;
        }
        core::hint::spin_loop();
    }
}

/// タイムアウト時には AP がまだスタックを使っている可能性があるため保持する。
fn reclaim_ap_stack(boot_stack: ApBootStack, apic_id: u32) {
    let release_start_tick = crate::interrupt::timer::get_ticks();
    loop {
        if take_released_ap_boot_stack(boot_stack.top) {
            free_ap_boot_stack(boot_stack);
            return;
        }
        if crate::interrupt::timer::get_ticks().saturating_sub(release_start_tick) > 250 {
            crate::warn!(
                "APIC ID {} did not release bootstrap stack at {:#x}; retaining it",
                apic_id,
                boot_stack.top
            );
            return;
        }
        core::hint::spin_loop();
    }
}
