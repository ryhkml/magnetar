use std::env;
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct Cli {
    pub interface: Option<String>,
    pub db_path: Option<PathBuf>,
}

impl Cli {
    pub fn parse() -> Result<Self, String> {
        let mut cli = Self::default();
        let mut args = env::args().skip(1);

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
                other => return Err(format!("unknown argument: {other}\n\n{}", Self::help())),
            }
        }

        Ok(cli)
    }

    pub fn help() -> String {
        "Usage: magnetar [--interface IFACE] [--db PATH]".to_string()
    }
}
