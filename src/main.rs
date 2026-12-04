mod modes;
mod runtime;
mod watchlist_ctl;

use magnetar::cli::{Cli, CliExit};
use magnetar::ipc::{default_socket_path, fetch_snapshot};
use std::io::{self, IsTerminal};

fn main() {
    if let Err(err) = run() {
        eprintln!("{err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = match Cli::parse() {
        Ok(cli) => cli,
        Err(CliExit::Help(text)) => {
            println!("{text}");
            return Ok(());
        }
        Err(CliExit::Error(message)) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };

    if let Some(command) = cli.command.clone() {
        return watchlist_ctl::run_watchlist_command(command, cli.db_path.clone());
    }

    if is_interactive_terminal() {
        let socket_path = default_socket_path();
        match fetch_snapshot(&socket_path) {
            Ok(_) => modes::run_viewer(&socket_path),
            Err(err) if daemon_unavailable(&err) => {
                eprintln!("info: daemon unavailable; running capture in user TUI mode");
                modes::run_user_tui(cli)
            }
            Err(err) => Err(err.into()),
        }
    } else {
        eprintln!("info: starting magnetar daemon mode");
        modes::run_daemon(cli)
    }
}

fn is_interactive_terminal() -> bool {
    io::stdin().is_terminal() && io::stdout().is_terminal()
}

pub(crate) fn daemon_unavailable(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
    )
}
