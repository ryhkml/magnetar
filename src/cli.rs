use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct Cli {
    pub interface: Option<String>,
    pub db_path: Option<PathBuf>,
    pub command: Option<Command>,
}

#[derive(Debug, Clone)]
pub enum Command {
    WatchlistAdd {
        target: String,
        label: String,
        protocol: Option<String>,
    },
    WatchlistList {
        label: Option<String>,
    },
    WatchlistRm {
        id: u32,
    },
}

impl Cli {
    pub fn parse() -> Result<Self, String> {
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
                "--help" | "-h" => return Err(Self::help()),
                "watchlist" => {
                    cli.command = Some(parse_watchlist(&mut args)?);
                }
                other => return Err(format!("unknown argument: {other}\n\n{}", Self::help())),
            }
        }

        Ok(cli)
    }

    pub fn help() -> String {
        "Usage: magnetar [--interface IFACE] [--db PATH]\n\
         \n\
         Watchlist management:\n\
           magnetar [--db PATH] watchlist add <target> <label> [--protocol tcp|udp]\n\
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
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--protocol" => {
                        protocol = Some(
                            args.next()
                                .ok_or_else(|| "--protocol requires a value".to_string())?,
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
