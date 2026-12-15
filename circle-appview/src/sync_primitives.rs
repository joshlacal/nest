//! Thin concurrency and monotonic clock abstractions for `circle-appview`.
//!
//! Under default builds (`not(feature = "shuttle")`), every type alias resolves
//! directly to `std::sync` / `tokio::sync` / `tokio::spawn` with zero runtime
//! overhead. Under `--features shuttle`, the same production structs run on
//! Shuttle's deterministic scheduler (`shuttle::sync`, `shuttle::future::spawn`,
//! and `BatchSemaphore`-backed async `Mutex`/`RwLock`) so randomized schedule
//! exploration tests the real production code with zero shadow models.

use std::time::Instant;

/// Monotonic clock abstraction so tests and Shuttle schedules can control
/// elapsed-time progression without real sleeps.
pub trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

/// Production monotonic clock backed by [`Instant::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

#[cfg(not(feature = "shuttle"))]
mod imp {
    use std::future::Future;

    pub use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub use std::sync::{Mutex as StdMutex, MutexGuard as StdMutexGuard};
    pub use tokio::sync::{
        Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard, OwnedMutexGuard, RwLock as AsyncRwLock,
        RwLockReadGuard as AsyncRwLockReadGuard, RwLockWriteGuard as AsyncRwLockWriteGuard,
    };

    pub fn spawn<F>(fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        tokio::spawn(fut);
    }
}

#[cfg(feature = "shuttle")]
mod imp {
    use std::cell::UnsafeCell;
    use std::fmt;
    use std::future::Future;
    use std::ops::{Deref, DerefMut};
    use std::sync::Arc;

    use shuttle::future::batch_semaphore::{BatchSemaphore, Fairness};

    pub use shuttle::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    pub use shuttle::sync::{Mutex as StdMutex, MutexGuard as StdMutexGuard};

    const MAX_RWLOCK_READERS: usize = 1024;

    /// Spawn a detached background async task on Shuttle's executor.
    ///
    /// In `shuttle 0.8.1`, dropping a `shuttle::future::JoinHandle` calls
    /// `Task::detach()`, matching `tokio::spawn`'s fire-and-forget semantics
    /// while remaining fully scheduled by Shuttle alongside active tasks.
    pub fn spawn<F>(fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        drop(shuttle::future::spawn(fut));
    }

    #[derive(Debug)]
    pub struct TryLockError;

    impl fmt::Display for TryLockError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("operation would block")
        }
    }

    impl std::error::Error for TryLockError {}

    /// Shuttle-scheduled async mutex mirroring `tokio::sync::Mutex`.
    pub struct AsyncMutex<T> {
        sem: BatchSemaphore,
        data: UnsafeCell<T>,
    }

    // SAFETY: Access to `data` is serialized exclusively by `sem` (1 permit).
    unsafe impl<T: Send> Send for AsyncMutex<T> {}
    unsafe impl<T: Send> Sync for AsyncMutex<T> {}

    impl<T: Default> Default for AsyncMutex<T> {
        fn default() -> Self {
            Self::new(T::default())
        }
    }

    impl<T> AsyncMutex<T> {
        pub const fn new(value: T) -> Self {
            Self {
                sem: BatchSemaphore::const_new(1, Fairness::StrictlyFair),
                data: UnsafeCell::new(value),
            }
        }

        pub async fn lock(&self) -> AsyncMutexGuard<'_, T> {
            self.sem
                .acquire(1)
                .await
                .expect("shuttle AsyncMutex semaphore unexpectedly closed");
            AsyncMutexGuard { mutex: self }
        }

        pub fn try_lock(&self) -> Result<AsyncMutexGuard<'_, T>, TryLockError> {
            self.sem
                .try_acquire(1)
                .map(|()| AsyncMutexGuard { mutex: self })
                .map_err(|_| TryLockError)
        }

        pub async fn lock_owned(self: Arc<Self>) -> OwnedMutexGuard<T> {
            self.sem
                .acquire(1)
                .await
                .expect("shuttle AsyncMutex semaphore unexpectedly closed");
            OwnedMutexGuard { mutex: self }
        }
    }

    pub struct AsyncMutexGuard<'a, T> {
        mutex: &'a AsyncMutex<T>,
    }

    // SAFETY: Transferring exclusive permit ownership to another thread only allows accessing
    // `T` on the destination thread (`T: Send`) and releasing `BatchSemaphore` (`Sync`).
    unsafe impl<T: Send> Send for AsyncMutexGuard<'_, T> {}
    // SAFETY: Shared references `&AsyncMutexGuard<'_, T>` only expose `&T` via `Deref`,
    // which is sound across threads whenever `T: Sync`.
    unsafe impl<T: Sync> Sync for AsyncMutexGuard<'_, T> {}

    impl<T> Deref for AsyncMutexGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &Self::Target {
            // SAFETY: Holding 1 permit guarantees exclusive access.
            unsafe { &*self.mutex.data.get() }
        }
    }

    impl<T> DerefMut for AsyncMutexGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            // SAFETY: Holding 1 permit guarantees exclusive access.
            unsafe { &mut *self.mutex.data.get() }
        }
    }

    impl<T> Drop for AsyncMutexGuard<'_, T> {
        fn drop(&mut self) {
            self.mutex.sem.release(1);
        }
    }

    pub struct OwnedMutexGuard<T> {
        mutex: Arc<AsyncMutex<T>>,
    }

    // SAFETY: `OwnedMutexGuard<T>` carries exclusive access to `data` (`T: Send`) plus an `Arc`
    // to `AsyncMutex<T>` (whose `sem` is `Sync` and `data` is `T: Send`).
    unsafe impl<T: Send> Send for OwnedMutexGuard<T> {}
    // SAFETY: `&OwnedMutexGuard<T>` exposes only `&T` via `Deref`, which is thread-safe when `T: Sync`.
    unsafe impl<T: Sync> Sync for OwnedMutexGuard<T> {}

    impl<T> Deref for OwnedMutexGuard<T> {
        type Target = T;
        fn deref(&self) -> &Self::Target {
            // SAFETY: Holding 1 permit guarantees exclusive access.
            unsafe { &*self.mutex.data.get() }
        }
    }

    impl<T> DerefMut for OwnedMutexGuard<T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            // SAFETY: Holding 1 permit guarantees exclusive access.
            unsafe { &mut *self.mutex.data.get() }
        }
    }

    impl<T> Drop for OwnedMutexGuard<T> {
        fn drop(&mut self) {
            self.mutex.sem.release(1);
        }
    }

    /// Shuttle-scheduled async RwLock mirroring `tokio::sync::RwLock`
    /// (strictly fair, writer-blocking via `BatchSemaphore`).
    pub struct AsyncRwLock<T> {
        sem: BatchSemaphore,
        data: UnsafeCell<T>,
    }

    // SAFETY: `read` acquires 1 permit (shared `&T`), `write` acquires all
    // `MAX_RWLOCK_READERS` permits (exclusive `&mut T`).
    unsafe impl<T: Send> Send for AsyncRwLock<T> {}
    unsafe impl<T: Send + Sync> Sync for AsyncRwLock<T> {}

    impl<T: Default> Default for AsyncRwLock<T> {
        fn default() -> Self {
            Self::new(T::default())
        }
    }

    impl<T> AsyncRwLock<T> {
        pub const fn new(value: T) -> Self {
            Self {
                sem: BatchSemaphore::const_new(MAX_RWLOCK_READERS, Fairness::StrictlyFair),
                data: UnsafeCell::new(value),
            }
        }

        pub async fn read(&self) -> AsyncRwLockReadGuard<'_, T> {
            self.sem
                .acquire(1)
                .await
                .expect("shuttle AsyncRwLock semaphore unexpectedly closed");
            AsyncRwLockReadGuard { lock: self }
        }

        pub async fn write(&self) -> AsyncRwLockWriteGuard<'_, T> {
            self.sem
                .acquire(MAX_RWLOCK_READERS)
                .await
                .expect("shuttle AsyncRwLock semaphore unexpectedly closed");
            AsyncRwLockWriteGuard { lock: self }
        }
    }

    pub struct AsyncRwLockReadGuard<'a, T> {
        lock: &'a AsyncRwLock<T>,
    }

    // SAFETY: Moving a read guard across threads only exposes `&T` (never `&mut T` or dropping `T`),
    // which is sound when `T: Sync`, and releases 1 permit on `BatchSemaphore` (`Sync`).
    unsafe impl<T: Sync> Send for AsyncRwLockReadGuard<'_, T> {}
    // SAFETY: Sharing `&AsyncRwLockReadGuard<'_, T>` across threads only exposes `&T` (`T: Sync`).
    unsafe impl<T: Sync> Sync for AsyncRwLockReadGuard<'_, T> {}

    impl<T> Deref for AsyncRwLockReadGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &Self::Target {
            // SAFETY: Holding 1 permit prevents any writer from acquiring all permits.
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T> Drop for AsyncRwLockReadGuard<'_, T> {
        fn drop(&mut self) {
            self.lock.sem.release(1);
        }
    }

    pub struct AsyncRwLockWriteGuard<'a, T> {
        lock: &'a AsyncRwLock<T>,
    }

    // SAFETY: Holding all `MAX_RWLOCK_READERS` permits guarantees zero concurrent readers or
    // writers exist, so moving exclusive `&mut T` access across threads only requires `T: Send`
    // plus `BatchSemaphore: Sync` on drop.
    unsafe impl<T: Send> Send for AsyncRwLockWriteGuard<'_, T> {}
    // SAFETY: Sharing `&AsyncRwLockWriteGuard<'_, T>` only exposes `&T` (`T: Sync`).
    unsafe impl<T: Sync> Sync for AsyncRwLockWriteGuard<'_, T> {}

    impl<T> Deref for AsyncRwLockWriteGuard<'_, T> {
        type Target = T;
        fn deref(&self) -> &Self::Target {
            // SAFETY: Holding all permits guarantees exclusive access.
            unsafe { &*self.lock.data.get() }
        }
    }

    impl<T> DerefMut for AsyncRwLockWriteGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            // SAFETY: Holding all permits guarantees exclusive access.
            unsafe { &mut *self.lock.data.get() }
        }
    }

    impl<T> Drop for AsyncRwLockWriteGuard<'_, T> {
        fn drop(&mut self) {
            self.lock.sem.release(MAX_RWLOCK_READERS);
        }
    }
}

pub use imp::*;
