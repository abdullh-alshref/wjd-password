//! `wjd` command-line entry point.

fn main() {
    wjd_password::ui::init_terminal();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = wjd_password::cli::run(args);
    std::process::exit(code);
}
