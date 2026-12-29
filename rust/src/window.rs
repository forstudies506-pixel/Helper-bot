//! The app for Windows: the same program without a black window behind it.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    let server = std::env::args().nth(1).is_some_and(|a| a == helperbot::app::SERVER);
    std::process::exit(if server { helperbot::app::serve() } else { helperbot::app::launch() });
}
