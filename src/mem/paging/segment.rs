//! 非アクティブなアドレス空間にファイルの完全なページをまとめて配置する。
use super::{
    frame, release_user_frame, PageTable, PageTableFlags as Flags, PhysAddr, Result, COPY_ON_WRITE,
    COW_WRITE_DISABLED, SHARED_USER_FRAMES,
};
use crate::mem::frame_refs::CodePage;

const RUN: usize = 16;
const PAGE: usize = 4096;

/// 呼び出し側でセグメントの許可と入力検証を済ませ、対象ルートの編集を排他する。
/// 先頭は空きで、既存のユーザーページ、端数、次の末端表は含めない。
pub(super) unsafe fn install(
    l1: &mut PageTable,
    first: usize,
    source: &[u8],
    offset: u64,
    flags: Flags,
    domain: Option<(&[u8; 32], bool)>,
) -> Result<usize> {
    let limit = RUN.min(512 - first).min(source.len() / PAGE);
    let mut count = 1;
    while count < limit && l1[first + count].is_unused() {
        count += 1;
    }
    let pages = source[..count * PAGE].as_chunks::<PAGE>().0;
    let mut storage = [None; RUN];
    let frames = &mut storage[..count];
    let mut shared = [false; RUN];

    let misses = match domain {
        Some(key) => unsafe { reuse_code(pages, frames, &mut shared, offset, key) },
        None => count,
    };

    // 確保とコピー中は所有者をロックしない。各スロットが保持するのは
    // 既存ページの参照か、新しい専用フレームのいずれか一つ。
    if misses != 0 {
        unsafe {
            populate_private(pages, frames, &shared, offset)?;
        }

        if let Some(key) = domain {
            index_private(pages, frames, &mut shared, key);
        }
    }

    // 失敗し得る処理は完了した。弱参照の索引が満杯で登録できなかった
    // フレームも含め、参照を各末端エントリに渡す。
    for (i, phys) in frames.iter().enumerate() {
        let leaf_flags = if shared[i] {
            flags | COPY_ON_WRITE | COW_WRITE_DISABLED
        } else {
            flags
        };
        l1[first + i].set_addr(PhysAddr::new(phys.unwrap()), leaf_flags);
    }
    Ok(count)
}

unsafe fn reuse_code(
    pages: &[[u8; PAGE]],
    frames: &mut [Option<u64>],
    shared: &mut [bool],
    offset: u64,
    (key, builtin): (&[u8; 32], bool),
) -> usize {
    let mut misses = pages.len();
    let mut owners = SHARED_USER_FRAMES.lock();
    for (i, bytes) in pages.iter().enumerate() {
        let page = CodePage::new(bytes, key, builtin);
        frames[i] = owners.reuse_code(&page, |phys, expected| {
            // 安全性: 候補は初期化済みで読み取り専用。所有者ロックが
            // 最後の参照の解放と COW の昇格を防ぐ。
            let resident = unsafe { &*((phys + offset) as *const [u8; PAGE]) };
            resident == expected
        });
        if frames[i].is_some() {
            shared[i] = true;
            misses -= 1;
        }
    }
    misses
}

unsafe fn populate_private(
    pages: &[[u8; PAGE]],
    frames: &mut [Option<u64>],
    shared: &[bool],
    offset: u64,
) -> Result<()> {
    if let Err(error) = frame::allocate_missing(frames) {
        for &phys in frames.iter().flatten() {
            release_user_frame(phys);
        }
        return Err(error);
    }
    for (i, bytes) in pages.iter().enumerate() {
        if shared[i] {
            continue;
        }
        let phys = frames[i].unwrap();
        // 安全性: 新規フレームは非公開で入力と重ならない。
        // 公開する前に全バイトを初期化する。
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), (phys + offset) as *mut u8, PAGE);
        }
    }
    Ok(())
}

fn index_private(
    pages: &[[u8; PAGE]],
    frames: &[Option<u64>],
    shared: &mut [bool],
    (key, builtin): (&[u8; 32], bool),
) {
    let mut owners = SHARED_USER_FRAMES.lock();
    for (i, bytes) in pages.iter().enumerate() {
        if shared[i] {
            continue;
        }
        let page = CodePage::new(bytes, key, builtin);
        shared[i] = owners.index_code(&page, frames[i].unwrap());
    }
}
