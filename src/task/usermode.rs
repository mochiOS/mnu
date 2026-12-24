//! タスクの実行開始処理。CPU の復帰フレームと命令は arch/ で扱う。
//! 呼び出し側は現在のプロセスを保持し、メモリへの権限を検証する。

#[cfg(target_arch = "x86_64")]
#[path = "../arch/x86_64/task_usermode.rs"]
mod selected;
#[cfg(target_arch = "aarch64")]
#[path = "../arch/aarch64/task_usermode.rs"]
mod selected;

pub use selected::{jump_to_usermode, resume_usermode};
