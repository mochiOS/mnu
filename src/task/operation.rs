//! カーネル内での待機をまたいで実行スレッドが所有する資源。
//!
//! 強制終了時はデストラクタを実行せずにカーネルスタックを破棄するため、
//! 確保した領域はスレッドだけが所有する。ローカルの Scope は他スレッドに渡せない借用で、
//! 通常の復帰時に所有者を切り離す。スレッド終了時は CPU での実行が止まってから、
//! スレッドキューのロック外で所有者を破棄する。

use alloc::boxed::Box;
use core::any::Any;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use mnu_abi::status::Error;

pub(super) struct Owned {
    address: usize,
    _storage: Box<dyn Any + Send>,
}

impl Owned {
    pub(super) fn address(&self) -> usize {
        self.address
    }
}

// 識別用の 1 バイトにより、サイズがゼロのペイロードにも固有の領域を確保する。
struct Slot<T> {
    value: T,
    _identity: u8,
}

#[must_use]
pub(crate) struct Scope<T> {
    owner: super::ThreadId,
    slot: NonNull<Slot<T>>,
}

impl<T: Send + 'static> Scope<T> {
    /// コールバックが待機してもスレッド終了時に唯一の所有者を回収できるようにする。
    /// コールバックは値を借用し、スタック上に所有者を置かない。
    pub(crate) fn with<R>(value: T, body: impl FnOnce(&T) -> R) -> Result<R, Error> {
        let held = Self::new(value)?;
        Ok(body(&held))
    }

    pub(crate) fn new(value: T) -> Result<Self, Error> {
        let owner = super::current_thread_id().ok_or(Error::NotReady)?;
        let mut storage = Box::try_new(Slot {
            value,
            _identity: 0,
        })
        .map_err(|_| Error::ResourceUnavailable)?;
        let slot = NonNull::from(storage.as_mut());
        let owned = Owned {
            address: slot.as_ptr() as usize,
            _storage: storage,
        };
        super::thread::retain_operation(owner, owned)?;
        Ok(Self { owner, slot })
    }
}

impl<T> Deref for Scope<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // 安全性：領域はスレッドが所有し、アドレスは変わらない。Scope は別スレッドに渡せない。
        // 終了処理は CPU の引き渡しを待ち、終了後の実行は再開しないため、実行中に領域は回収されない。
        unsafe { &self.slot.as_ref().value }
    }
}

impl<T> DerefMut for Scope<T> {
    fn deref_mut(&mut self) -> &mut T {
        // 安全性：ペイロードを借用するのは Scope だけ。スレッドの登録表は領域を所有・破棄するだけで、
        // 内容にはアクセスしない。
        unsafe { &mut self.slot.as_mut().value }
    }
}

impl<T> Drop for Scope<T> {
    fn drop(&mut self) {
        // 破棄処理が IPC、仮想メモリ、スケジューラを呼ぶ場合がある。
        // キューのロック中に切り離し、ロックを解放してから破棄する。
        drop(super::thread::release_operation(
            self.owner,
            self.slot.as_ptr() as usize,
        ));
    }
}
