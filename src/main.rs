#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

mod cli;
mod core;
mod diagnostics;
mod i18n;
mod net;
mod system;
mod ui;

fn main() {
    let has_args = std::env::args_os().nth(1).is_some();

    let result = if has_args {
        cli::run()
    } else {
        system::uac::hide_console_if_standalone();
        ui::launch_gui()
    };

    if let Err(e) = result {
        eprintln!("Error: {:#}", e);
        std::process::exit(1);
    }
}
