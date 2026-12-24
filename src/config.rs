use core::convert::TryFrom;
use spin::Once;

pub const IPC_MESSAGE_CAPACITY: usize = 8 * 1024;

#[derive(Clone, Copy)]
pub struct SchedulerConfig {
    pub default_time_slice_ms: u64,
    pub interactive_min_ms: u64,
    pub interactive_mid_ms: u64,
    pub interactive_max_ms: u64,
    pub normal_ms: u64,
    pub cpu_bound_ms: u64,
    pub background_ms: u64,
    pub low_priority_threshold: u8,
    pub cpu_bias_priority_threshold: u8,
    pub interactive_priority_threshold: u8,
}

impl SchedulerConfig {
    pub fn default_time_slice_ticks(self) -> u64 {
        crate::interrupt::timer::ms_to_ticks_ceil(self.default_time_slice_ms)
    }

    pub fn interactive_min_ticks(self) -> u64 {
        crate::interrupt::timer::ms_to_ticks_ceil(self.interactive_min_ms)
    }

    pub fn interactive_mid_ticks(self) -> u64 {
        crate::interrupt::timer::ms_to_ticks_ceil(self.interactive_mid_ms)
    }

    pub fn interactive_max_ticks(self) -> u64 {
        crate::interrupt::timer::ms_to_ticks_ceil(self.interactive_max_ms)
    }

    pub fn normal_ticks(self) -> u64 {
        crate::interrupt::timer::ms_to_ticks_ceil(self.normal_ms)
    }

    pub fn cpu_bound_ticks(self) -> u64 {
        crate::interrupt::timer::ms_to_ticks_ceil(self.cpu_bound_ms)
    }

    pub fn background_ticks(self) -> u64 {
        crate::interrupt::timer::ms_to_ticks_ceil(self.background_ms)
    }
}

#[derive(Clone, Copy)]
pub struct IpcConfig {
    pub mailbox_cap: usize,
    pub max_msg_size: usize,
}

#[derive(Clone, Copy)]
pub struct MemoryConfig {
    /// 個々のメモリオブジェクトの論理サイズ上限。常駐ページの総量はここでは制限しない。
    pub max_object_pages: usize,
}

#[derive(Clone, Copy)]
pub struct CapabilityConfig {
    pub max_name_len: usize,
}

#[derive(Clone, Copy)]
pub struct ExecConfig {
    pub stack_top_base: u64,
    pub stack_aslr_max_pages: u64,
    pub user_stack_size_pages: usize,
    pub tls_base_min: u64,
    pub tls_aslr_max_pages: u64,
    pub initial_tls_size: u64,
    pub memory_map_base_min: u64,
    pub memory_map_aslr_max_pages: u64,
    pub kernel_thread_stack_size: usize,
}

#[derive(Clone, Copy)]
pub struct CextConfig {
    pub module_load_base_start: u64,
    pub module_load_guard: u64,
    pub max_read_bytes: usize,
}

#[derive(Clone)]
pub struct KernelConfig {
    pub scheduler: SchedulerConfig,
    pub ipc: IpcConfig,
    pub memory: MemoryConfig,
    pub capability: CapabilityConfig,
    pub exec: ExecConfig,
    pub cext: CextConfig,
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            scheduler: SchedulerConfig {
                default_time_slice_ms: 10,
                interactive_min_ms: 4,
                interactive_mid_ms: 6,
                interactive_max_ms: 8,
                normal_ms: 10,
                cpu_bound_ms: 20,
                background_ms: 30,
                low_priority_threshold: 192,
                cpu_bias_priority_threshold: 128,
                interactive_priority_threshold: 31,
            },
            ipc: IpcConfig {
                mailbox_cap: 64,
                max_msg_size: IPC_MESSAGE_CAPACITY,
            },
            memory: MemoryConfig {
                max_object_pages: 65536,
            },
            capability: CapabilityConfig { max_name_len: 512 },
            exec: ExecConfig {
                stack_top_base: 0x0000_7FFF_FFF0_0000,
                stack_aslr_max_pages: 4096,
                user_stack_size_pages: 32,
                tls_base_min: 0x3000_0000,
                tls_aslr_max_pages: 0x4000,
                initial_tls_size: 4096,
                memory_map_base_min: 0x5000_0000,
                memory_map_aslr_max_pages: 0x10000,
                kernel_thread_stack_size: 4096 * 16,
            },
            cext: CextConfig {
                module_load_base_start: 0x0000_6000_0000_0000,
                module_load_guard: 0x20_0000,
                max_read_bytes: 64 * 1024 * 1024,
            },
        }
    }
}

static CONFIG: Once<KernelConfig> = Once::new();

#[inline]
pub fn kernel() -> &'static KernelConfig {
    CONFIG.call_once(|| load_kernel_config(crate::init::boot_data::boot_module_bytes()))
}

pub fn init() {
    let _ = kernel();
}

fn load_kernel_config(module_bytes: &[u8]) -> KernelConfig {
    let mut config = KernelConfig::default();
    let Ok(module) = mnu_abi::boot_module::decode(module_bytes) else {
        return config;
    };
    let Ok(text) = core::str::from_utf8(module.kernel_configuration) else {
        crate::warn!("Boot kernel configuration is not valid UTF-8, using defaults");
        return config;
    };

    for (key, value) in text.lines().filter_map(setting) {
        apply_key_value(&mut config, key, value);
    }

    config
}

fn setting(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }

    let (key, value) = line.split_once('=')?;
    Some((key.trim(), value.trim()))
}

fn parse_u64(value: &str) -> Option<u64> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        value.parse::<u64>().ok()
    }
}

/// 設定先の型に収まらない値は無視し、直前の設定を維持する。
fn assign<T: TryFrom<u64>>(target: &mut T, value: u64) {
    if let Ok(value) = T::try_from(value) {
        *target = value;
    }
}

fn apply_key_value(config: &mut KernelConfig, key: &str, value: &str) {
    let Some(value) = parse_u64(value) else {
        return;
    };

    match key {
        "scheduler.default_time_slice_ms" => {
            assign(&mut config.scheduler.default_time_slice_ms, value)
        }
        "scheduler.interactive_min_ms" => assign(&mut config.scheduler.interactive_min_ms, value),
        "scheduler.interactive_mid_ms" => assign(&mut config.scheduler.interactive_mid_ms, value),
        "scheduler.interactive_max_ms" => assign(&mut config.scheduler.interactive_max_ms, value),
        "scheduler.normal_ms" => assign(&mut config.scheduler.normal_ms, value),
        "scheduler.cpu_bound_ms" => assign(&mut config.scheduler.cpu_bound_ms, value),
        "scheduler.background_ms" => assign(&mut config.scheduler.background_ms, value),
        "scheduler.low_priority_threshold" => {
            assign(&mut config.scheduler.low_priority_threshold, value)
        }
        "scheduler.cpu_bias_priority_threshold" => {
            assign(&mut config.scheduler.cpu_bias_priority_threshold, value)
        }
        "scheduler.interactive_priority_threshold" => {
            assign(&mut config.scheduler.interactive_priority_threshold, value)
        }

        "ipc.mailbox_cap" => assign(&mut config.ipc.mailbox_cap, value),
        "ipc.max_msg_size" => assign(&mut config.ipc.max_msg_size, value),

        "memory.max_object_pages" if value != 0 && value <= (usize::MAX / 4096) as u64 => {
            assign(&mut config.memory.max_object_pages, value)
        }

        "capability.max_name_len" => assign(&mut config.capability.max_name_len, value),

        "exec.stack_top_base" => assign(&mut config.exec.stack_top_base, value),
        "exec.stack_aslr_max_pages" => assign(&mut config.exec.stack_aslr_max_pages, value),
        "exec.user_stack_size_pages" => assign(&mut config.exec.user_stack_size_pages, value),
        "exec.tls_base_min" => assign(&mut config.exec.tls_base_min, value),
        "exec.tls_aslr_max_pages" => assign(&mut config.exec.tls_aslr_max_pages, value),
        "exec.initial_tls_size" => assign(&mut config.exec.initial_tls_size, value),
        "exec.memory_map_base_min" => assign(&mut config.exec.memory_map_base_min, value),
        "exec.memory_map_aslr_max_pages" => {
            assign(&mut config.exec.memory_map_aslr_max_pages, value)
        }
        "exec.kernel_thread_stack_size" => assign(&mut config.exec.kernel_thread_stack_size, value),

        "cext.module_load_base_start" => assign(&mut config.cext.module_load_base_start, value),
        "cext.module_load_guard" => assign(&mut config.cext.module_load_guard, value),
        "cext.max_read_bytes" => assign(&mut config.cext.max_read_bytes, value),
        _ => {}
    }
}
