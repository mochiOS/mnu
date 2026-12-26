//! 認可済みイメージの実行ページを、スレッド公開前に mBoot へ一括申請する。

use super::{buffer_address, hypercall, transport, Ordering, BACKEND};
use crate::arch::memory::paging::PageTableFlags;
use crate::arch::memory::VirtAddr;
use crate::mem::paging::translate_addr_in_table;
use crate::mem::paging::{release_user_frame, retain_shared_user_frame};
use alloc::vec::Vec;
use core::sync::atomic::AtomicBool;
use mnu_abi::hypervisor::{HYPERCALL_SUCCESS, HYPERCALL_UNSUPPORTED};

const PAGE: u64 = 4096;
const PER_LIST: usize = PAGE as usize / size_of::<u64>();
const MAX_EXEC_PAGES: usize = 2048;
const INFO: u64 = 0x4541_0118;
const SUBMIT: u64 = 0x4541_0119;

const LOOKUP: u64 = 0x4541_011e;
static SIGNED: AtomicBool = AtomicBool::new(false);

enum Image {
    Initial(u64),
    Created([u8; 32]),
}

pub(crate) fn requires_private_code() -> bool {
    SIGNED.load(Ordering::Acquire)
}

pub(crate) fn approve_boot_pages(table: u64) -> bool {
    let Some(link) = transport(BACKEND.load(Ordering::Acquire)) else {
        return true;
    };
    let Some(range) = (unsafe { hypercall::invoke(link, INFO, [0; 3]) }) else {
        return false;
    };
    if range == HYPERCALL_UNSUPPORTED {
        return true;
    }
    if !approve(table, link, Image::Initial(range)) || !super::disk::attach(link) {
        return false;
    }
    SIGNED.store(true, Ordering::Release);
    true
}

pub(crate) fn approve_image_pages(table: u64, digest: [u8; 32]) -> bool {
    if !requires_private_code() {
        return true;
    }
    let Some(link) = transport(BACKEND.load(Ordering::Acquire)) else {
        return false;
    };
    approve(table, link, Image::Created(digest))
}

fn approve(
    table: u64,
    link: super::Transport,
    image: Image,
) -> bool {
    let mut storage = Vec::<u64>::new();
    if storage.try_reserve_exact(1024).is_err() {
        return false;
    }
    storage.resize(1024, 0);
    let offset = storage.as_ptr().align_offset(PAGE as usize);
    let control = &mut storage[offset..offset + 512];
    let Some(buffer) = buffer_address(control.as_mut_ptr() as u64, 4096) else {
        return false;
    };
    let range = match image {
        Image::Initial(range) => range,
        Image::Created(id) => {
            for (item, chunk) in control.iter_mut().zip(id.chunks_exact(8)) {
                *item = u64::from_le_bytes(chunk.try_into().unwrap());
            }
            unsafe { hypercall::invoke(link, LOOKUP, [buffer, 0, 0]) }.unwrap_or(0)
        }
    };

    let slot = range >> 48;
    let first = range & 0x0000_ffff_ffff_f000;
    let count = (range & (PAGE - 1)) as usize;
    if slot > 32
        || (slot == 0) != matches!(image, Image::Initial(_))
        || !(1..=MAX_EXEC_PAGES).contains(&count)
        || first < 0x400000
        || first > (1 << 47) - count as u64 * PAGE
    {
        return false;
    }
    let mut lists = Vec::new();
    let Some(pages) = page_list(control, &mut lists, count) else {
        return false;
    };
    if !collect_pages(table, first, pages) || !retain_pages(pages) {
        return false;
    }

    // mBoot が実行可能にした物理ページは、プロセス終了後も通常 RAM に戻さない。
    let request = [buffer, first, slot << 32 | count as u64];
    if unsafe { hypercall::invoke(link, SUBMIT, request) } != Some(HYPERCALL_SUCCESS) {
        release_pages(pages);
        return false;
    }
    true
}

// 大きな一覧だけ間接参照にする。物理的な連続性は各ページ内で確認する。
fn page_list<'a>(
    control: &'a mut [u64],
    storage: &'a mut Vec<u64>,
    count: usize,
) -> Option<&'a mut [u64]> {
    if count <= PER_LIST {
        return control.get_mut(..count);
    }

    let size = count.div_ceil(PER_LIST) * PER_LIST;
    storage.try_reserve_exact(size + PER_LIST - 1).ok()?;
    storage.resize(size + PER_LIST - 1, 0);
    let offset = storage.as_ptr().align_offset(PAGE as usize);
    let pages = &mut storage[offset..offset + size];
    for (index, list) in pages.chunks_exact(PER_LIST).enumerate() {
        control[index] = buffer_address(list.as_ptr() as u64, PAGE as usize)?;
    }
    Some(&mut pages[..count])
}

fn collect_pages(table: u64, first: u64, pages: &mut [u64]) -> bool {
    for (index, frame) in pages.iter_mut().enumerate() {
        let address = VirtAddr::new(first + index as u64 * PAGE);
        let Some((physical, flags)) = translate_addr_in_table(table, address) else {
            return false;
        };
        if !flags.contains(PageTableFlags::USER_ACCESSIBLE)
            || flags.intersects(PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE)
        {
            return false;
        }
        *frame = physical.as_u64();
    }

    true
}

fn retain_pages(pages: &[u64]) -> bool {
    for (index, &frame) in pages.iter().enumerate() {
        if retain_shared_user_frame(frame).is_err() {
            release_pages(&pages[..index]);
            return false;
        }
    }
    true
}

fn release_pages(pages: &[u64]) {
    for &frame in pages {
        release_user_frame(frame);
    }
}
