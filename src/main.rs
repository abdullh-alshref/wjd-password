//! `wjd` command-line entry point.

/// Restore the default SIGPIPE disposition on Unix so piping output into a
/// command that exits early (for example `wjd --help | head`) terminates
/// quietly instead of panicking inside Rust's `println!` machinery.
#[cfg(unix)]
fn reset_sigpipe() {
    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    // SAFETY: called once before spawning any threads with constant arguments;
    // restoring the OS default handler is async-signal-safe and well-defined.
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

#[cfg(not(unix))]
fn reset_sigpipe() {}

fn main() {
    reset_sigpipe();
    wjd_password::ui::init_terminal();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = wjd_password::cli::run(args);
    std::process::exit(code);
}
