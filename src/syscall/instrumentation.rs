//! 性能計測用にシステムコールの割り当て先と遅延指標を分類する。

use super::SyscallNumber;

pub(super) fn allocation_subsystem_for_syscall(
    num: u64,
) -> crate::performance::AllocationSubsystem {
    use crate::performance::AllocationSubsystem;

    if is_ipc_syscall(num) {
        AllocationSubsystem::Ipc
    } else if is_vfs_syscall(num) {
        AllocationSubsystem::Vfs
    } else if is_process_creation_syscall(num) {
        AllocationSubsystem::ProcessCreation
    } else if num == SyscallNumber::ThreadCreate as u64 {
        AllocationSubsystem::ThreadCreation
    } else if num == SyscallNumber::BlockRead as u64
        || num == SyscallNumber::BlockWrite as u64
        || num == SyscallNumber::StorageControl as u64
    {
        AllocationSubsystem::BlockIo
    } else {
        AllocationSubsystem::Syscall
    }
}

fn is_ipc_syscall(num: u64) -> bool {
    num == SyscallNumber::IpcSend as u64
        || num == SyscallNumber::IpcRecv as u64
        || num == SyscallNumber::IpcRecvWait as u64
        || num == SyscallNumber::IpcSendObjectHandles as u64
        || num == SyscallNumber::IpcRecvObjectHandles as u64
        || num == SyscallNumber::IpcCallObjectHandles as u64
        || num == SyscallNumber::IpcReplyObjectHandles as u64
        || num == SyscallNumber::IpcEndpointAlive as u64
        || num == SyscallNumber::IpcEndpointOwner as u64
        || num == SyscallNumber::IpcCreate as u64
        || num == SyscallNumber::IpcCreateHandle as u64
        || num == SyscallNumber::IpcCall as u64
        || num == SyscallNumber::IpcReply as u64
        || num == SyscallNumber::IpcWait as u64
}

fn is_vfs_syscall(num: u64) -> bool {
    num == SyscallNumber::HandleRead as u64
        || num == SyscallNumber::HandleWrite as u64
        || num == SyscallNumber::HandleWriteBounded as u64
        || num == SyscallNumber::HandleReadAt as u64
        || num == SyscallNumber::HandleWriteAt as u64
        || num == SyscallNumber::HandleSeek as u64
}

fn is_process_creation_syscall(num: u64) -> bool {
    num == SyscallNumber::ProcessImageReplace as u64
        || num == SyscallNumber::ProcessImageReplaceBounded as u64
        || num == SyscallNumber::ProcessCreate as u64
}

pub(super) fn vfs_latency_metric(num: u64) -> Option<crate::performance::LatencyMetric> {
    use crate::performance::LatencyMetric;

    match num {
        x if x == SyscallNumber::HandleRead as u64 || x == SyscallNumber::HandleReadAt as u64 => {
            Some(LatencyMetric::VfsRead)
        }
        _ => None,
    }
}
