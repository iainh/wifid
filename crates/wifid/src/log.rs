//! Logging to stderr. Under systemd each line carries a `<N>` syslog
//! priority prefix, which journald turns into the entry's priority.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

pub const ERROR: u8 = 3;
pub const WARN: u8 = 4;
pub const INFO: u8 = 6;
pub const DEBUG: u8 = 7;

static LEVEL: AtomicU8 = AtomicU8::new(INFO);
static JOURNAL: AtomicBool = AtomicBool::new(false);

/// Reads WIFID_LOG (error, warn, info, debug) and whether stderr is the journal.
pub fn init() {
    let level = match std::env::var("WIFID_LOG").as_deref() {
        Ok("error") => ERROR,
        Ok("warn") => WARN,
        Ok("debug") => DEBUG,
        _ => INFO,
    };
    LEVEL.store(level, Ordering::Relaxed);
    JOURNAL.store(std::env::var_os("JOURNAL_STREAM").is_some(), Ordering::Relaxed);
}

pub fn enabled(level: u8) -> bool {
    level <= LEVEL.load(Ordering::Relaxed)
}

pub fn write(level: u8, args: std::fmt::Arguments) {
    if !enabled(level) {
        return;
    }
    let mut err = std::io::stderr().lock();
    let _ = if JOURNAL.load(Ordering::Relaxed) {
        writeln!(err, "<{level}>{args}")
    } else {
        let tag = match level {
            ERROR => "error",
            WARN => "warn",
            INFO => "info",
            _ => "debug",
        };
        writeln!(err, "{tag}: {args}")
    };
}

macro_rules! error {
    ($($t:tt)*) => { $crate::log::write($crate::log::ERROR, format_args!($($t)*)) };
}
macro_rules! warning {
    ($($t:tt)*) => { $crate::log::write($crate::log::WARN, format_args!($($t)*)) };
}
macro_rules! info {
    ($($t:tt)*) => { $crate::log::write($crate::log::INFO, format_args!($($t)*)) };
}
macro_rules! debug {
    ($($t:tt)*) => { $crate::log::write($crate::log::DEBUG, format_args!($($t)*)) };
}
pub(crate) use {debug, error, info, warning as warn};
