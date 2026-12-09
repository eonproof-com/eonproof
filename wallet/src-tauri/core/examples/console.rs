//! A wallet without a window, for scripts and tests.
//!
//!   cargo run --example console -- DIR
//!
//! Reads one command a line from standard input, as the command's name and
//! then its arguments in JSON (`unlock {"name":"Main","password":"..."}`),
//! and prints each answer on a line: `{"ok": ...}` or `{"error": "..."}`.
//! The commands are the ones a wallet's screens use (see `dispatch.rs`).
//! DIR is where this wallet keeps its files. A wallet stays unlocked until
//! the input ends, so a password given here is for throwaway wallets only.

use eonproof_wallet_core::{App, dispatch};
use std::io::{BufRead, Write};

fn main() {
    let Some(dir) = std::env::args().nth(1) else {
        eprintln!("usage: console DIR");
        std::process::exit(2);
    };
    if let Err(problem) = std::fs::create_dir_all(&dir) {
        eprintln!("error: {dir}: {problem}");
        std::process::exit(1);
    }
    let app = match App::open(dir.into()) {
        Ok(app) => app,
        Err(problem) => {
            eprintln!("error: {problem}");
            std::process::exit(1);
        }
    };
    let mut out = std::io::stdout();
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (command, args) = line.split_once(' ').unwrap_or((line, ""));
        let _ = writeln!(out, "{}", dispatch::call_text(&app, command, args));
        let _ = out.flush();
    }
    eonproof_wallet_core::stop_builtin(&app);
}
