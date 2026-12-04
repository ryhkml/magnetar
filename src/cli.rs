use std::env;
use std::ffi::OsString;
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
    /// Parse `argv`.
    ///
    /// Read as `OsString`: `env::args()` panics on an argument that is not valid UTF-8, and
    /// `--db` takes a path, which on Linux is an arbitrary byte string. Only the path keeps
    /// its raw bytes; everything else has to be UTF-8 to mean anything and is rejected with a
    /// message rather than a panic.
    pub fn parse() -> Result<Self, CliExit> {
        let mut cli = Self::default();
        let mut args = env::args_os().skip(1).peekable();

        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--interface" | "-i") => {
                    cli.interface = Some(next_text(&mut args, "--interface")?);
                }
                Some("--db") => {
                    cli.db_path = Some(PathBuf::from(
                        args.next()
                            .ok_or_else(|| "--db requires a value".to_string())?,
                    ));
                }
                Some("--help" | "-h") => return Err(CliExit::Help(Self::help())),
                Some("watchlist") => {
                    cli.command = Some(parse_watchlist(&mut args)?);
                }
                _ => {
                    return Err(CliExit::Error(format!(
                        "unknown argument: {}\n\n{}",
                        arg.to_string_lossy(),
                        Self::help()
                    )));
                }
            }
        }

        Ok(cli)
    }

    #[must_use]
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

/// Take the next argument as text, rejecting bytes that are not valid UTF-8.
fn next_text<I: Iterator<Item = OsString>>(
    args: &mut std::iter::Peekable<I>,
    flag: &str,
) -> Result<String, String> {
    let value = args
        .next()
        .ok_or_else(|| format!("{flag} requires a value"))?;
    value.into_string().map_err(|value| {
        format!(
            "{flag} value is not valid UTF-8: {}",
            value.to_string_lossy()
        )
    })
}

fn parse_watchlist<I: Iterator<Item = OsString>>(
    args: &mut std::iter::Peekable<I>,
) -> Result<Command, String> {
    let sub = next_text(args, "watchlist")?;
    match sub.as_str() {
        "add" => {
            let target = next_text(args, "watchlist add <target>")?;
            let label = next_text(args, "watchlist add <label>")?;
            let mut protocol = None;
            let mut direction = None;
            while let Some(arg) = args.next() {
                match arg.to_string_lossy().as_ref() {
                    "--protocol" => {
                        protocol = Some(next_text(args, "--protocol")?);
                    }
                    "--direction" => {
                        direction = Some(next_text(args, "--direction")?);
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
                match arg.to_string_lossy().as_ref() {
                    "--label" => {
                        label = Some(next_text(args, "--label")?);
                    }
                    other => {
                        return Err(format!("unexpected argument to watchlist list: {other}"));
                    }
                }
            }
            Ok(Command::WatchlistList { label })
        }
        "rm" => {
            let id_str = next_text(args, "watchlist rm <id>")?;
            let id: u32 = id_str
                .parse()
                .map_err(|err| format!("invalid id '{id_str}': {err}"))?;
            if id == 0 {
                return Err("invalid id 0".to_string());
            }
            if let Some(extra) = args.next() {
                return Err(format!(
                    "unexpected argument to watchlist rm: {}",
                    extra.to_string_lossy()
                ));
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
        let mut iter = args.iter().map(OsString::from).peekable();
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
    fn non_utf8_argument_is_rejected_without_panicking() {
        use std::os::unix::ffi::OsStringExt;
        let mut iter = [
            OsString::from("add"),
            OsString::from_vec(vec![0xff, 0xfe]),
            OsString::from("watched"),
        ]
        .into_iter()
        .peekable();

        let err = parse_watchlist(&mut iter).unwrap_err();

        assert!(err.contains("not valid UTF-8"), "got: {err}");
    }

    #[test]
    fn watchlist_add_direction_requires_value() {
        let err = parse(&["add", "example.com", "watched", "--direction"]).unwrap_err();
        assert!(err.contains("--direction requires a value"));
    }
}
