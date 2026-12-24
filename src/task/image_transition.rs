//! イメージの取得・置換とスレッド作成を直列化する。
//! ユーザー空間のポリシー、名前、パス、POSIX の状態は扱わない。

use super::ProcessId;
use crate::interrupt::spinlock::SpinLock;
use alloc::collections::BTreeMap;

#[derive(Default)]
struct Activity {
    creators: usize,
    exclusive: bool,
}

static ACTIVITY: SpinLock<BTreeMap<ProcessId, Activity>> = SpinLock::new(BTreeMap::new());

pub(crate) struct ThreadCreation(ProcessId);
pub(crate) struct ImageTransition(ProcessId);

pub(crate) fn begin_thread_creation(process: ProcessId) -> Option<ThreadCreation> {
    let mut activity = ACTIVITY.lock();
    let state = activity.entry(process).or_default();
    if state.exclusive {
        return None;
    }
    state.creators += 1;
    Some(ThreadCreation(process))
}

pub(crate) fn begin_image_transition(process: ProcessId) -> Option<ImageTransition> {
    let mut activity = ACTIVITY.lock();
    let state = activity.entry(process).or_default();
    if state.exclusive || state.creators != 0 {
        return None;
    }
    state.exclusive = true;
    Some(ImageTransition(process))
}

impl Drop for ThreadCreation {
    fn drop(&mut self) {
        let mut activity = ACTIVITY.lock();
        let Some(state) = activity.get_mut(&self.0) else {
            return;
        };
        state.creators -= 1;
        if state.creators == 0 && !state.exclusive {
            activity.remove(&self.0);
        }
    }
}

impl Drop for ImageTransition {
    fn drop(&mut self) {
        ACTIVITY.lock().remove(&self.0);
    }
}
