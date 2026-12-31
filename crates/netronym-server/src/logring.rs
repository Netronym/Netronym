//! The last log lines kept in memory, for the watchdog's dump and the support package (they work
//! without `[log] dir`).

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant};

/// Lines kept.
pub const CAPACITY: usize = 2000;
/// Bytes kept of one line.
const MAX_LINE: usize = 2048;

fn ring() -> &'static Mutex<VecDeque<String>> {
    static RING: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(CAPACITY)))
}

fn truncated(line: &str) -> &str {
    if line.len() <= MAX_LINE {
        return line;
    }
    let mut end = MAX_LINE;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}

fn push_into(ring: &mut VecDeque<String>, line: &str) {
    while ring.len() >= CAPACITY {
        ring.pop_front();
    }
    ring.push_back(truncated(line).to_owned());
}

fn newest(ring: &VecDeque<String>, max: usize) -> Vec<String> {
    ring.iter()
        .skip(ring.len().saturating_sub(max))
        .cloned()
        .collect()
}

/// Adds a line (without its newline), dropping the oldest when full.
pub fn push(line: &str) {
    let mut g: MutexGuard<'_, _> = ring().lock().unwrap_or_else(PoisonError::into_inner);
    push_into(&mut g, line);
}

/// The newest `max` lines, newest last.
pub fn lines(max: usize) -> Vec<String> {
    newest(&ring().lock().unwrap_or_else(PoisonError::into_inner), max)
}

/// Like [`lines`], but gives up after `wait` when another thread holds the ring (the watchdog
/// must never block on it).
pub fn try_lines(max: usize, wait: Duration) -> Option<Vec<String>> {
    let deadline = Instant::now() + wait;
    loop {
        match ring().try_lock() {
            Ok(g) => return Some(newest(&g, max)),
            Err(TryLockError::Poisoned(p)) => return Some(newest(&p.into_inner(), max)),
            Err(TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_newest_lines_in_order() {
        let mut r = VecDeque::new();
        for i in 0..CAPACITY + 5 {
            push_into(&mut r, &format!("line {i}"));
        }
        assert_eq!(r.len(), CAPACITY);
        assert_eq!(r.front().unwrap(), "line 5");
        let last = newest(&r, 2);
        assert_eq!(
            last,
            [
                format!("line {}", CAPACITY + 3),
                format!("line {}", CAPACITY + 4)
            ]
        );
        assert_eq!(newest(&r, usize::MAX).len(), CAPACITY);
    }

    #[test]
    fn long_lines_are_cut_on_a_character_boundary() {
        let line = "é".repeat(MAX_LINE);
        let cut = truncated(&line);
        assert!(cut.len() <= MAX_LINE && cut.len() >= MAX_LINE - 1);
        assert!(line.starts_with(cut));
        assert_eq!(truncated("short"), "short");
    }

    #[test]
    fn the_shared_ring_takes_lines() {
        push("logring test line");
        assert!(lines(CAPACITY).iter().any(|l| l == "logring test line"));
        assert!(try_lines(1, Duration::from_millis(200)).is_some());
    }
}
