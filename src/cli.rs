use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct Cli {
    pub interface: Option<String>,
    pub db_path: Option<PathBuf>,
    pub command: Option<Command>,
}

/// Outcome of a failed `Cli::parse`: `--help` is a success the caller prints to stdout and
/// exits 0; everything else is an error printed to stderr with a non-zero exit.
pub enum CliExit {
    Help(String),
    Error(String),
}

impl From<String> for CliExit {
    fn from(message: String) -> Self {
        CliExit::Error(message)
    }
}

#[derive(Debug, Clone)]
pub enum Command {
    WatchlistAdd {
        target: String,
        label: String,
        protocol: Option<String>,
        direction: Option<String>,
    },
    WatchlistList {
        label: Option<String>,
    },
    WatchlistRm {
        id: u32,
    },
}

impl Cli {
    pub fn parse() -> Result<Self, CliExit> {
        let mut cli = Self::default();
        let mut args = env::args().skip(1).peekable();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--interface" | "-i" => {
                    cli.interface = Some(
                        args.next()
                            .ok_or_else(|| "--interface requires a value".to_string())?,
                    );
                }
                "--db" => {
                    cli.db_path = Some(PathBuf::from(
                        args.next()
                            .ok_or_else(|| "--db requires a value".to_string())?,
                    ));
                }
                "--help" | "-h" => return Err(CliExit::Help(Self::help())),
                "watchlist" => {
                    cli.command = Some(parse_watchlist(&mut args)?);
                }
                other => {
                    return Err(CliExit::Error(format!(
                        "unknown argument: {other}\n\n{}",
                        Self::help()
                    )));
                }
            }
        }

        Ok(cli)
    }

    pub fn help() -> String {
        "Usage: magnetar [--interface IFACE] [--db PATH]\n\
         \n\
         Watchlist management:\n\
           magnetar [--db PATH] watchlist add <target> <label> [--protocol tcp|udp] [--direction in|out]\n\
           magnetar [--db PATH] watchlist list [--label watched|trusted|ignored]\n\
           magnetar [--db PATH] watchlist rm <id>\n\
         \n\
         <target> formats:\n\
           example.com        exact domain\n\
           .example.com       domain suffix (matches apex and subdomains)\n\
           1.2.3.4            exact IP\n\
           10.0.0.0/8         CIDR (v4 or v6)\n\
         \n\
         <label>: watched | trusted | ignored"
            .to_string()
    }
}

fn parse_watchlist<I: Iterator<Item = String>>(
    args: &mut std::iter::Peekable<I>,
) -> Result<Command, String> {
    let sub = args
        .next()
        .ok_or_else(|| "watchlist requires a subcommand: add, list, or rm".to_string())?;
    match sub.as_str() {
        "add" => {
            let target = args
                .next()
                .ok_or_else(|| "watchlist add requires <target>".to_string())?;
            let label = args
                .next()
                .ok_or_else(|| "watchlist add requires <label>".to_string())?;
            let mut protocol = None;
            let mut direction = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--protocol" => {
                        protocol = Some(
                            args.next()
                                .ok_or_else(|| "--protocol requires a value".to_string())?,
                        );
                    }
                    "--direction" => {
                        direction = Some(
                            args.next()
                                .ok_or_else(|| "--direction requires a value".to_string())?,
                        );
                    }
                    other => {
                        return Err(format!("unexpected argument to watchlist add: {other}"));
                    }
                }
            }
            Ok(Command::WatchlistAdd {
                target,
                label,
                protocol,
                direction,
            })
        }
        "list" => {
            let mut label = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--label" => {
                        label = Some(
                            args.next()
                                .ok_or_else(|| "--label requires a value".to_string())?,
                        );
                    }
                    other => {
                        return Err(format!("unexpected argument to watchlist list: {other}"));
                    }
                }
            }
            Ok(Command::WatchlistList { label })
        }
        "rm" => {
            let id_str = args
                .next()
                .ok_or_else(|| "watchlist rm requires an id".to_string())?;
            let id: u32 = id_str
                .parse()
                .map_err(|err| format!("invalid id '{id_str}': {err}"))?;
            if id == 0 {
                return Err("invalid id 0".to_string());
            }
            if let Some(extra) = args.next() {
                return Err(format!("unexpected argument to watchlist rm: {extra}"));
            }
            Ok(Command::WatchlistRm { id })
        }
        other => Err(format!("unknown watchlist subcommand: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        let mut iter = args.iter().map(|s| s.to_string()).peekable();
        parse_watchlist(&mut iter)
    }

    #[test]
    fn watchlist_add_parses_direction_in() {
        let cmd = parse(&["add", "example.com", "watched", "--direction", "in"]).unwrap();
        match cmd {
            Command::WatchlistAdd {
                target,
                label,
                protocol,
                direction,
            } => {
                assert_eq!(target, "example.com");
                assert_eq!(label, "watched");
                assert!(protocol.is_none());
                assert_eq!(direction.as_deref(), Some("in"));
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn watchlist_add_parses_direction_out() {
        let cmd = parse(&["add", "1.2.3.4", "trusted", "--direction", "out"]).unwrap();
        match cmd {
            Command::WatchlistAdd { direction, .. } => {
                assert_eq!(direction.as_deref(), Some("out"));
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn watchlist_add_combines_protocol_and_direction() {
        let cmd = parse(&[
            "add",
            "example.com",
            "watched",
            "--protocol",
            "tcp",
            "--direction",
            "out",
        ])
        .unwrap();
        match cmd {
            Command::WatchlistAdd {
                protocol,
                direction,
                ..
            } => {
                assert_eq!(protocol.as_deref(), Some("tcp"));
                assert_eq!(direction.as_deref(), Some("out"));
            }
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn watchlist_add_direction_default_is_none() {
        let cmd = parse(&["add", "example.com", "watched"]).unwrap();
        match cmd {
            Command::WatchlistAdd { direction, .. } => assert!(direction.is_none()),
            _ => panic!("unexpected command"),
        }
    }

    #[test]
    fn watchlist_add_direction_requires_value() {
        let err = parse(&["add", "example.com", "watched", "--direction"]).unwrap_err();
        assert!(err.contains("--direction requires a value"));
    }
}
