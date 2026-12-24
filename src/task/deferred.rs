//! 事前に確保した領域を使い、呼び出し側が選ぶ解放処理の実行環境に所有権を渡す。
//! 追加、取り出し、順序反転ではメモリを確保せず、ペイロードも解放しない。
//! 資源のロック取得やペイロードの破棄に先立ち、処理対象をまとめて切り離す。

use crate::interrupt::spinlock::SpinLock;
use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, Ordering};

struct Node<T> {
    value: Option<T>,
    next: Option<Box<Node<T>>>,
}

pub(crate) struct Ticket<T>(Box<Node<T>>);

impl<T> Ticket<T> {
    /// 遅延解放が必要な資源を公開する前に予約する。失敗時は値の所有権を呼び出し側に返す。
    pub(crate) fn new(value: T) -> Result<Self, T> {
        // 特定の実行環境で解放する必要があるペイロードを確保失敗時に破棄しないよう、
        // 先に空のノードを確保する。
        let node = Box::try_new(Node {
            value: None,
            next: None,
        });
        match node {
            Ok(mut node) => {
                node.value = Some(value);
                Ok(Self(node))
            }
            Err(_) => Err(value),
        }
    }

    pub(crate) fn value(&self) -> &T {
        // この Option を変更するのは構築時と所有権を消費して取り出すときだけ。
        self.0.value.as_ref().unwrap()
    }

    pub(crate) fn value_mut(&mut self) -> &mut T {
        self.0.value.as_mut().unwrap()
    }

    pub(crate) fn into_value(mut self) -> T {
        self.0.value.take().unwrap()
    }

    /// 返された所有者の破棄時は予約済みノードをキューに追加するだけ。
    /// ペイロードの破棄も、その資源のロック取得も行わない。
    pub(crate) fn defer_on_drop(self, queue: &Queue<T>) -> Deferred<'_, T> {
        Deferred {
            ticket: Some(self),
            queue,
        }
    }
}

/// 追加側と回収側は同じロックの下で処理待ちの印を更新する。
/// 並行する追加は今回の回収に含まれるか、次回の回収が必要なことを示す印を残す。
pub(crate) struct Queue<T> {
    pending: SpinLock<Pending<T>>,
    ready: AtomicBool,
}

impl<T> Queue<T> {
    pub(crate) const fn new() -> Self {
        Self {
            pending: SpinLock::new(Pending::new()),
            ready: AtomicBool::new(false),
        }
    }

    pub(crate) fn push(&self, ticket: Ticket<T>) {
        let mut pending = self.pending.lock();
        pending.push(ticket);
        self.ready.store(true, Ordering::Release);
    }

    pub(crate) fn take(&self) -> Pending<T> {
        if !self.ready.load(Ordering::Acquire) {
            return Pending::new();
        }
        let mut pending = self.pending.lock();
        let batch = core::mem::take(&mut *pending);
        self.ready.store(false, Ordering::Release);
        drop(pending);
        batch.reversed()
    }
}

pub(crate) struct Pending<T> {
    head: Option<Box<Node<T>>>,
}

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Pending<T> {
    pub(crate) const fn new() -> Self {
        Self { head: None }
    }

    pub(crate) fn push(&mut self, mut ticket: Ticket<T>) {
        ticket.0.next = self.head.take();
        self.head = Some(ticket.0);
    }

    pub(crate) fn pop(&mut self) -> Option<Ticket<T>> {
        let mut node = self.head.take()?;
        self.head = node.next.take();
        Some(Ticket(node))
    }

    pub(crate) fn reversed(mut self) -> Self {
        let mut reversed = Self::new();
        while let Some(ticket) = self.pop() {
            reversed.push(ticket);
        }
        reversed
    }
}

impl<T> Drop for Pending<T> {
    fn drop(&mut self) {
        // 大量の項目でも、リンクを一つずつ切り離してから破棄する。
        while self.pop().is_some() {}
    }
}

/// キューは所有者より長く存続する。切り離した項目はペイロードが要求する実行環境で回収する。
/// この型で包んでも、借用した PTE の変更記録を元の仮想メモリのロック外で使えるようにはならない。
#[must_use = "dropping transfers cleanup to the queue"]
pub(crate) struct Deferred<'a, T> {
    ticket: Option<Ticket<T>>,
    queue: &'a Queue<T>,
}

impl<T> Deferred<'_, T> {
    pub(crate) fn value_mut(&mut self) -> &mut T {
        self.ticket.as_mut().unwrap().value_mut()
    }

    /// 明示的に完了させると、キューから解放の責任を取り戻す。
    /// ペイロードの資源や仮想メモリを解放できる実行環境でのみ呼び出す。
    pub(crate) fn into_ticket(mut self) -> Ticket<T> {
        self.ticket.take().unwrap()
    }
}

impl<T> Drop for Deferred<'_, T> {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            self.queue.push(ticket);
        }
    }
}
