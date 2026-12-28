//! 小さいIPCフレームでの分割転送。プロトコル固有のヘッダーを除いた上限を使う。

use crate::{PlugKitError, PlugKitResult};
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer {
    unit: usize,
    payload: usize,
    maximum: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Rejected(PlugKitError),
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartialTransfer {
    pub completed: usize,
    pub failure: Failure,
}

impl From<PlugKitError> for PartialTransfer {
    fn from(error: PlugKitError) -> Self {
        Self {
            completed: 0,
            failure: Failure::Rejected(error),
        }
    }
}

impl Transfer {
    pub fn negotiate(
        unit: usize,
        maximum: usize,
        send: usize,
        reply: usize,
        peer: usize,
    ) -> PlugKitResult<Self> {
        let available = 4096.min(send).min(reply).min(peer);
        if unit == 0 || maximum < unit || available < unit {
            return Err(PlugKitError::InvalidSize);
        }
        Ok(Self {
            unit,
            payload: available - available % unit,
            maximum,
        })
    }

    fn check(&self, first: u64, length: usize, capacity: u64) -> PlugKitResult<()> {
        if length == 0 || length > self.maximum || length % self.unit != 0 {
            return Err(PlugKitError::InvalidSize);
        }
        if first
            .checked_add((length / self.unit) as u64)
            .is_none_or(|end| end > capacity)
        {
            return Err(PlugKitError::InvalidOffset);
        }
        Ok(())
    }

    /// 失敗時には要求全体の出力を破棄し、利用者のバッファを変更しない。
    pub fn read(
        &self,
        first: u64,
        capacity: u64,
        output: &mut [u8],
        mut receive: impl FnMut(u64, &mut [u8]) -> Result<usize, Failure>,
    ) -> Result<(), PartialTransfer> {
        self.check(first, output.len(), capacity)?;
        let mut staging = Vec::new();
        staging
            .try_reserve_exact(output.len())
            .map_err(|_| PlugKitError::OutOfMemory)?;
        staging.resize(output.len(), 0);
        let mut completed = 0;
        for part in staging.chunks_mut(self.payload) {
            let offset = first + (completed / self.unit) as u64;
            let count =
                receive(offset, part).map_err(|failure| PartialTransfer { completed, failure })?;
            if count != part.len() {
                return Err(PartialTransfer {
                    completed,
                    failure: Failure::Rejected(PlugKitError::InvalidSize),
                });
            }
            completed += count;
        }
        output.copy_from_slice(&staging);
        Ok(())
    }

    /// 応答を失った区間は未確定のまま返し、自動再送しない。
    pub fn write(
        &self,
        first: u64,
        capacity: u64,
        input: &[u8],
        mut send: impl FnMut(u64, &[u8]) -> Result<(), Failure>,
    ) -> Result<(), PartialTransfer> {
        self.check(first, input.len(), capacity)?;
        let mut completed = 0;
        for part in input.chunks(self.payload) {
            let offset = first + (completed / self.unit) as u64;
            send(offset, part).map_err(|failure| PartialTransfer { completed, failure })?;
            completed += part.len();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn validates_the_full_request_before_sending() {
        assert!(Transfer::negotiate(512, 4096, 511, 4096, 512).is_err());
        let io = Transfer::negotiate(512, 262144, 8128, 8128, 8192).unwrap();
        for (first, length) in [(1, 0), (1, 513), (0, 262656), (512, 512), (u64::MAX, 512)] {
            assert!(
                io.write(first, 512, &vec![0; length], |_, _| unreachable!())
                    .is_err()
            );
        }
        let mut calls = 0;
        io.write(0, 512, &vec![1; 262144], |first, part| {
            assert_eq!(first, calls * 8);
            assert_eq!(part.len(), 4096);
            calls += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(calls, 64);
    }

    #[test]
    fn lost_reply_stops_writes_and_short_reads_do_not_publish_partial_data() {
        let io = Transfer::negotiate(512, 8192, 2016, 1280, 2048).unwrap();
        let mut output = [1; 4096];
        let err = io
            .read(2, 10, &mut output, |first, part| {
                part.fill(2);
                Ok(if first == 4 { 1 } else { part.len() })
            })
            .unwrap_err();
        assert_eq!(err.completed, 1024);
        assert_eq!(output, [1; 4096]);
        let mut calls = 0;
        let err = io
            .write(2, 10, &output, |first, _| {
                calls += 1;
                if first == 4 {
                    Err(Failure::Unknown)
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert_eq!(calls, 2);
        assert_eq!(
            err,
            PartialTransfer {
                completed: 1024,
                failure: Failure::Unknown
            }
        );
    }
}
