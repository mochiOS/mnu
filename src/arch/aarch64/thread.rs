//! プロセスやハンドルの方針から独立した初期レジスタ変換。
use super::exception::SyscallUserContext;

/// 特権制御を受け付けず汎用レジスタ値を変換する。作成フラグ、予約語、メモリ権限は呼び出し側で検証する。
pub(crate) fn initial_context(input: &mnu_abi::ThreadCreateContext) -> (SyscallUserContext, u64) {
    let mut context = SyscallUserContext::empty();
    context.instruction_pointer = input.entry;
    context.stack_pointer = input.stack_pointer;
    context.registers[0] = input.argument;
    context.registers[1..].copy_from_slice(&input.registers.x);
    // EL0t で通常割り込みを許可し FP/SIMD をリセットする。TLS は別途 Thread から設定する。
    (context, input.argument)
}
