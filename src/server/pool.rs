//! Bounded worker pool with a bounded waiting queue (PLAN.md §5).
//!
//! Public surface (PLAN.md §8):
//! - `Pool::new(workers, waiting)`
//! - `Pool::try_submit(Connection)`
//! - `Pool::drain(timeout)`
//!
//! The accept loop submits connections to a bounded `sync_channel` (the waiting
//! queue). When the queue is full, `try_submit` fails and the accept loop stops
//! accepting, letting the TCP backlog apply backpressure — it never spawns an
//! overflow thread or blocks the accept thread on a TLS handshake (PLAN.md §5).
//! Each worker thread has a 1 MiB stack.

use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

/// A unit of work submitted to the pool: a fully accepted connection to serve.
pub type Job = Box<dyn FnOnce() + Send + 'static>;

/// A bounded worker pool with a bounded waiting queue.
pub struct Pool {
    tx: SyncSender<Job>,
    handles: Vec<JoinHandle<()>>,
}

impl Pool {
    /// Spawn `workers` threads (1 MiB stack each) fed by a waiting queue of
    /// capacity `waiting`.
    pub fn new(workers: usize, waiting: usize) -> Pool {
        let (tx, rx) = std::sync::mpsc::sync_channel(waiting);
        let rx = Arc::new(Mutex::new(rx));
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let rx = Arc::clone(&rx);
            handles.push(
                thread::Builder::new()
                    .name("mebsuta-worker".to_string())
                    .stack_size(1024 * 1024)
                    .spawn(move || worker_loop(rx))
                    .expect("spawn mebsuta worker thread"),
            );
        }
        Pool { tx, handles }
    }

    /// Submit a job, returning `Err` with the job back when the waiting queue is
    /// full (backpressure: the caller drops the connection) or the pool is
    /// draining (all senders dropped).
    pub fn try_submit(&self, job: Job) -> Result<(), TrySendError<Job>> {
        self.tx.try_send(job)
    }

    /// A clone of the submission sender, for accept threads that feed the pool
    /// while the owning thread retains the join handles for `drain`.
    pub fn sender(&self) -> SyncSender<Job> {
        self.tx.clone()
    }

    /// Stop accepting new work and wait for in-flight jobs to finish. The 15 s
    /// grace timeout is milestone 6; systemd's `TimeoutStopSec` is the outer
    /// guard for now.
    pub fn drain(self) {
        drop(self.tx);
        for handle in self.handles {
            let _ = handle.join();
        }
    }
}

/// A worker's lifetime: pull jobs from the shared queue and run them until the
/// sender is dropped.
fn worker_loop(rx: Arc<Mutex<Receiver<Job>>>) {
    loop {
        let job = {
            // The lock is released before `job()` runs so other workers can
            // keep receiving while this one serves a connection.
            match rx.lock().unwrap().recv() {
                Ok(job) => job,
                Err(_) => break,
            }
        };
        job();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    #[test]
    fn runs_all_submitted_jobs() {
        let pool = Pool::new(4, 8);
        let counter = Arc::new(AtomicUsize::new(0));
        for _ in 0..100 {
            let c = Arc::clone(&counter);
            let mut job = Some(Box::new(move || {
                c.fetch_add(1, Ordering::SeqCst);
            }) as Job);
            // The queue is bounded, so a burst submission must wait out the
            // backpressure rather than dropping jobs.
            loop {
                match pool.try_submit(job.take().unwrap()) {
                    Ok(()) => break,
                    Err(TrySendError::Full(j)) => {
                        job = Some(j);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(TrySendError::Disconnected(_)) => panic!("pool disconnected"),
                }
            }
        }
        pool.drain();
        assert_eq!(counter.load(Ordering::SeqCst), 100);
    }

    #[test]
    fn queue_is_bounded() {
        // One worker, queue capacity 1. Block the worker inside a gated job so
        // it cannot drain the queue, fill the single buffer slot, then prove the
        // next submission is refused (Full) — the bounded-queue backpressure.
        let pool = Pool::new(1, 1);
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let gate = Arc::new(std::sync::Mutex::new(()));
        let guard = gate.lock().unwrap();

        let g = Arc::clone(&gate);
        pool.try_submit(Box::new(move || {
            started_tx.send(()).unwrap();
            let _guard = g.lock().unwrap();
        }))
        .unwrap();

        // Deterministically wait until the worker is inside job 1 (blocked on
        // the gate), so the channel buffer is the only remaining capacity.
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("worker must start the gated job");

        pool.try_submit(Box::new(|| {})).unwrap(); // fills the single slot
        assert!(
            pool.try_submit(Box::new(|| {})).is_err(),
            "submission must be refused while the worker is busy and the queue is full"
        );

        drop(guard);
        pool.drain();
    }

    #[test]
    fn drain_waits_for_inflight() {
        let pool = Pool::new(1, 1);
        let done = Arc::new(AtomicUsize::new(0));
        let d = Arc::clone(&done);
        pool.try_submit(Box::new(move || {
            std::thread::sleep(Duration::from_millis(50));
            d.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
        pool.drain();
        assert_eq!(done.load(Ordering::SeqCst), 1);
    }
}
