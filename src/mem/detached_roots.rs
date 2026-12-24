//! 未公開のページ表ルートを管理する。検索用の弱参照は寿命を延ばさない。
//! 取得済みの参照は公開や回収をまたいで物理テーブルを保持する。
use super::vm_object::ObjectKey;
use crate::interrupt::spinlock::SpinLock;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

static ROOTS: SpinLock<Vec<Weak<Root>>> = SpinLock::new(Vec::new());
const MAX_ROOTS: usize = 65536;

pub(crate) struct Mapping {
    pub identity: ObjectKey,
    pub start: u64,
    pub length: u64,
    pub offset: u64,
    pub shared: bool,
}

pub(crate) struct Root {
    table: u64,
    _lifetime: Option<super::root_lifetime::Pin>,
    mappings: Vec<Mapping>,
    published: AtomicBool,
}

impl Root {
    /// 複製後にマッピングのロック中に呼ぶ。失敗時の処理を含め、呼び出し直後から物理テーブルを所有する。
    pub(crate) fn new(table: u64, regions: &[crate::task::MemoryRegion]) -> Result<Arc<Self>, ()> {
        let mut root = Self {
            table,
            _lifetime: None,
            mappings: Vec::new(),
            published: AtomicBool::new(false),
        };
        root._lifetime = Some(super::root_lifetime_native::pin(table)?);
        for region in regions {
            root.add_mapping(region)?;
        }
        let root = Arc::try_new(root).map_err(|_| ())?;
        let mut roots = ROOTS.lock();
        roots.retain(|root| root.strong_count() != 0);
        if roots.len() >= MAX_ROOTS {
            return Err(());
        }
        roots.try_reserve(1).map_err(|_| ())?;
        roots.push(Arc::downgrade(&root));
        Ok(root)
    }

    fn add_mapping(&mut self, region: &crate::task::MemoryRegion) -> Result<(), ()> {
        let Some(identity) = region
            .backing()
            .file_object()
            .map(|object| object.object_key())
        else {
            return Ok(());
        };

        self.mappings.try_reserve(1).map_err(|_| ())?;
        self.mappings.push(Mapping {
            identity,
            start: region.start(),
            length: region.len(),
            offset: region.backing().file_offset(),
            shared: region.is_shared(),
        });
        Ok(())
    }

    pub(crate) fn table(&self) -> u64 {
        self.table
    }
    pub(crate) fn mappings(&self) -> &[Mapping] {
        &self.mappings
    }
    pub(crate) fn published(&self) -> bool {
        self.published.load(Ordering::Acquire)
    }

    /// プロセス表のロックで所有権の移譲と登録の間にサイズ変更が入るのを防ぐ。
    /// 以降の失敗時は作成側が後処理を行い、成功時は公開されたプロセスが所有する。
    pub(crate) fn publish(&self) {
        self.published.store(true, Ordering::Release);
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        if self.published() {
            return;
        }
        if let Err(error) = super::paging::destroy_user_page_table(self.table) {
            crate::warn!("Failed to release unpublished VM root: {:?}", error);
        }
    }
}

/// 検索、マッピングの検査、解除の間は呼び出し元がプロセス表をロックする。
/// ロック解除後に参照が保証するのは物理テーブルの寿命だけで、管理情報やエントリーの内容は固定しない。
/// 検索にプロセス番号、記述子、通信先、名前は使わない。
pub(crate) fn snapshot() -> Result<Vec<Arc<Root>>, ()> {
    let mut roots = ROOTS.lock();
    roots.retain(|root| root.strong_count() != 0);
    let mut pins = Vec::new();
    pins.try_reserve_exact(roots.len()).map_err(|_| ())?;
    for root in roots.iter().filter_map(Weak::upgrade) {
        if !root.published() {
            pins.push(root);
        }
    }
    Ok(pins)
}
