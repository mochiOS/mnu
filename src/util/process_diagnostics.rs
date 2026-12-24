//! 固定長の終了履歴。カーソルは読み手が管理し、永続化、命名、ファイル、報告方針は外部に任せる。
use super::diagnostic_buffer::{ByteRing, CursorError, ReadResult};
use crate::interrupt::spinlock::SpinLock;
use mnu_abi::diagnostic::{ExitRecord, EXIT_RECORD_LEN};

static HISTORY: SpinLock<ByteRing<{ EXIT_RECORD_LEN * 64 }>> = SpinLock::new(ByteRing::new());

#[derive(Clone, Copy, Debug)]
pub struct Exception {
    pub timestamp_ns: u64,
    pub vector: u32,
    pub cause: u32,
    pub error_code: u64,
    pub instruction: u64,
    pub stack_pointer: u64,
    pub address: u64,
}

pub fn publish(record: ExitRecord) {
    let _ = HISTORY.lock().append(&record.to_bytes());
}

pub fn read(cursor: u64, output: &mut [u8]) -> Result<ReadResult, CursorError> {
    HISTORY.lock().read(cursor, output)
}
