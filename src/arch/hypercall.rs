//! 特権 CPU による呼び出し経路。番号、Domain の所有権、資源の方針は呼び出し元とハイパーバイザーが担う。

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    IntelVmx,
    AmdSvm,
    ArmEl2,
}

pub use super::selected::hypercall::{invoke, supported, virtual_tsc_frequency_khz};
