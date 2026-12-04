use crate::daemon_unavailable;
use crate::runtime::CaptureRuntime;
use magnetar::attribution::EndpointKind;
use magnetar::cli::Command;
use magnetar::ipc::{
    IpcEditResponse, IpcRequest, default_socket_path, fetch_snapshot, send_watchlist_remove,
    send_watchlist_set,
};
use magnetar::storage::Storage;
use magnetar::tracker::{TrafficRow, parse_ip_endpoint};
use magnetar::watchlist::{
    Label, RuleDirection, RuleTarget, WatchlistEngine, WatchlistRuleSnapshot, parse_protocol,
    parse_target,
};
use std::fmt::Write as _;
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(crate) fn add_watchlist_label_for_row(
    runtime: &mut CaptureRuntime,
    row: &TrafficRow,
    label: Label,
    direction: Option<RuleDirection>,
) -> Result<String, String> {
    let target = watchlist_target_for_row(row)?;
    set_watchlist_rule(runtime, &target, label, None, direction)
}

pub(crate) fn remove_watchlist_rule_for_row(
    runtime: &mut CaptureRuntime,
    row: &TrafficRow,
) -> Result<String, String> {
    let Some(matched) = row.watchlist_label else {
        return Err("Selected row has no watchlist rule".to_string());
    };
    remove_watchlist_rule(runtime, matched.rule_id)
}

pub(crate) fn add_watchlist_label_via_ipc(
    socket_path: &Path,
    row: &TrafficRow,
    label: Label,
    direction: Option<RuleDirection>,
) -> Result<String, String> {
    let target = watchlist_target_for_row(row)?;
    edit_response_message(send_watchlist_set(
        socket_path,
        &target,
        label,
        None,
        direction,
    ))
}

pub(crate) fn remove_watchlist_rule_via_ipc(
    socket_path: &Path,
    row: &TrafficRow,
) -> Result<String, String> {
    let Some(matched) = row.watchlist_label else {
        return Err("Selected row has no watchlist rule".to_string());
    };
    edit_response_message(send_watchlist_remove(socket_path, matched.rule_id))
}

pub(crate) fn handle_watchlist_ipc_request(
    runtime: &mut CaptureRuntime,
    request: IpcRequest,
) -> IpcEditResponse {
    match request {
        IpcRequest::WatchlistSet {
            target_kind,
            target_value,
            label,
            protocol,
            direction,
        } => {
            let target = match RuleTarget::from_storage(&target_kind, &target_value) {
                Ok(target) => target,
                Err(err) => return edit_error(format!("Invalid watchlist target: {err}")),
            };
            match set_watchlist_rule(runtime, &target, label, protocol, direction) {
                Ok(message) => edit_ok(message),
                Err(message) => edit_error(message),
            }
        }
        IpcRequest::WatchlistRemove { rule_id } => match remove_watchlist_rule(runtime, rule_id) {
            Ok(message) => edit_ok(message),
            Err(message) => edit_error(message),
        },
        IpcRequest::Snapshot => edit_error("Invalid watchlist edit request".to_string()),
    }
}

fn set_watchlist_rule(
    runtime: &mut CaptureRuntime,
    target: &RuleTarget,
    label: Label,
    protocol: Option<magnetar::packet::IpProtocol>,
    direction: Option<RuleDirection>,
) -> Result<String, String> {
    let id = runtime
        .storage
        .set_watchlist_rule(target, label, protocol, direction)
        .map_err(|err| format!("Failed to set watchlist rule: {err}"))?;
    reload_watchlist(runtime)?;
    let direction_suffix = direction
        .map(|direction| format!(" {}", direction.as_str()))
        .unwrap_or_default();
    Ok(format!(
        "Set {}{} rule #{} for {}",
        label.as_str(),
        direction_suffix,
        id.get(),
        target.value_str()
    ))
}

fn remove_watchlist_rule(
    runtime: &mut CaptureRuntime,
    rule_id: NonZeroU32,
) -> Result<String, String> {
    let removed = runtime
        .storage
        .remove_watchlist_rule(rule_id)
        .map_err(|err| format!("Failed to remove watchlist rule: {err}"))?;
    if !removed {
        return Err(format!("No rule with id {}", rule_id.get()));
    }
    reload_watchlist(runtime)?;
    Ok(format!("Removed rule #{}", rule_id.get()))
}

fn edit_response_message(response: io::Result<IpcEditResponse>) -> Result<String, String> {
    let response =
        response.map_err(|err| format!("Failed to edit watchlist through daemon: {err}"))?;
    if response.ok {
        Ok(response.message)
    } else {
        Err(response.message)
    }
}

fn edit_ok(message: String) -> IpcEditResponse {
    IpcEditResponse { ok: true, message }
}

fn edit_error(message: String) -> IpcEditResponse {
    IpcEditResponse { ok: false, message }
}

fn reload_watchlist(runtime: &mut CaptureRuntime) -> Result<(), String> {
    let engine = WatchlistEngine::from_rules(
        runtime
            .storage
            .list_watchlist_rules()
            .map_err(|err| format!("Failed to reload watchlist rules: {err}"))?,
    );
    runtime.tracker.replace_watchlist(Arc::new(engine));
    Ok(())
}

fn watchlist_target_for_row(row: &TrafficRow) -> Result<RuleTarget, String> {
    match row.endpoint.kind {
        EndpointKind::Domain if row.is_group => {
            RuleTarget::from_storage("domain_suffix", &row.display_name)
                .map_err(|err| format!("Invalid domain group target: {err}"))
        }
        EndpointKind::Domain => RuleTarget::from_storage("exact_domain", &row.endpoint.name)
            .map_err(|err| format!("Invalid domain target: {err}")),
        EndpointKind::Ip => {
            let ip = parse_ip_endpoint(&row.endpoint.name)
                .map(|endpoint| endpoint.addr)
                .ok_or_else(|| format!("Invalid IP target '{}'", row.display_name))?;
            Ok(RuleTarget::ExactIp(ip))
        }
        EndpointKind::Dns => Err("DNS traffic rows cannot be labeled".to_string()),
    }
}

pub(crate) fn run_watchlist_command(
    command: Command,
    db_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Command::WatchlistAdd {
            target,
            label,
            protocol,
            direction,
        } => {
            let parsed_target = parse_target(&target).map_err(io::Error::other)?;
            let parsed_label = Label::parse(&label).ok_or_else(|| {
                io::Error::other(format!(
                    "invalid label '{label}' (use watched, trusted, or ignored)"
                ))
            })?;
            let parsed_protocol = match protocol {
                Some(value) => Some(parse_protocol(&value).map_err(io::Error::other)?),
                None => None,
            };
            let parsed_direction = match direction {
                Some(value) => Some(RuleDirection::parse(&value).ok_or_else(|| {
                    io::Error::other(format!("invalid direction '{value}' (use in or out)"))
                })?),
                None => None,
            };
            if db_path.is_none()
                && let Some(response) = try_daemon_watchlist_set(
                    &parsed_target,
                    parsed_label,
                    parsed_protocol,
                    parsed_direction,
                )?
            {
                print_edit_response(response);
                return Ok(());
            }

            let mut storage = Storage::open(db_path)?;
            let id = storage.set_watchlist_rule(
                &parsed_target,
                parsed_label,
                parsed_protocol,
                parsed_direction,
            )?;
            println!(
                "set rule #{} {} {} {}",
                id.get(),
                parsed_target.kind_str(),
                parsed_target.value_str(),
                parsed_label.as_str()
            );
        }
        Command::WatchlistList { label } => {
            let filter = match label {
                Some(value) => Some(Label::parse(&value).ok_or_else(|| {
                    io::Error::other(format!(
                        "invalid label '{value}' (use watched, trusted, or ignored)"
                    ))
                })?),
                None => None,
            };
            // `add` and `rm` already route through the daemon when no `--db` is given.
            // Without the same branch here, `list` would read (and create) the caller's own
            // database and report "no rules" for every rule the daemon holds.
            let daemon_rules = if db_path.is_none() {
                try_daemon_watchlist_rules()?
            } else {
                None
            };
            let rules = match daemon_rules {
                Some(rules) => rules,
                None => Storage::open(db_path)?
                    .list_watchlist_rules()?
                    .iter()
                    .map(WatchlistRuleSnapshot::from)
                    .collect(),
            };
            print_rules(
                rules
                    .into_iter()
                    .filter(|rule| filter.is_none_or(|label| rule.label == Some(label)))
                    .collect(),
            );
        }
        Command::WatchlistRm { id } => {
            let id = NonZeroU32::new(id).ok_or_else(|| io::Error::other("invalid id 0"))?;
            if db_path.is_none()
                && let Some(response) = try_daemon_watchlist_remove(id)?
            {
                print_edit_response(response);
                return Ok(());
            }

            let storage = Storage::open(db_path)?;
            if storage.remove_watchlist_rule(id)? {
                println!("removed rule #{}", id.get());
            } else {
                eprintln!("no rule with id {}", id.get());
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

fn try_daemon_watchlist_set(
    target: &RuleTarget,
    label: Label,
    protocol: Option<magnetar::packet::IpProtocol>,
    direction: Option<RuleDirection>,
) -> Result<Option<IpcEditResponse>, Box<dyn std::error::Error>> {
    let socket_path = default_socket_path();
    match fetch_snapshot(&socket_path) {
        Ok(snapshot) if snapshot.watchlist_editing => Ok(Some(send_watchlist_set(
            &socket_path,
            target,
            label,
            protocol,
            direction,
        )?)),
        Ok(_) => Err(io::Error::other(
            "daemon does not support watchlist editing; stop daemon or upgrade it",
        )
        .into()),
        Err(err) if daemon_unavailable(&err) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn try_daemon_watchlist_rules()
-> Result<Option<Vec<WatchlistRuleSnapshot>>, Box<dyn std::error::Error>> {
    match fetch_snapshot(&default_socket_path()) {
        Ok(snapshot) if snapshot.watchlist_editing => Ok(Some(snapshot.watchlist_rules)),
        Ok(_) => Err(io::Error::other(
            "daemon does not support watchlist editing; stop daemon or upgrade it",
        )
        .into()),
        Err(err) if daemon_unavailable(&err) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn try_daemon_watchlist_remove(
    rule_id: NonZeroU32,
) -> Result<Option<IpcEditResponse>, Box<dyn std::error::Error>> {
    let socket_path = default_socket_path();
    match fetch_snapshot(&socket_path) {
        Ok(snapshot) if snapshot.watchlist_editing => {
            Ok(Some(send_watchlist_remove(&socket_path, rule_id)?))
        }
        Ok(_) => Err(io::Error::other(
            "daemon does not support watchlist editing; stop daemon or upgrade it",
        )
        .into()),
        Err(err) if daemon_unavailable(&err) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn print_edit_response(response: IpcEditResponse) {
    if response.ok {
        println!("{}", response.message);
    } else {
        eprintln!("{}", response.message);
        std::process::exit(1);
    }
}

fn print_rules(rules: Vec<WatchlistRuleSnapshot>) {
    if rules.is_empty() {
        println!("no rules");
        return;
    }
    print!("{}", format_rules_table(&rules));
}

fn format_rules_table(rules: &[WatchlistRuleSnapshot]) -> String {
    let mut table = String::new();
    let _ = writeln!(
        table,
        "{:>4}  {:<14}  {:<40}  {:<8}  {:<5}  DIR",
        "ID", "KIND", "TARGET", "LABEL", "PROTO"
    );
    for rule in rules {
        let _ = writeln!(
            table,
            "{:>4}  {:<14}  {:<40}  {:<8}  {:<5}  {}",
            rule.id.get(),
            rule.target_kind,
            rule.target_value,
            rule.label.map_or("-", Label::as_str),
            rule.protocol.as_deref().unwrap_or("-"),
            rule.direction.map_or("-", RuleDirection::as_str),
        );
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use magnetar::attribution::{AttributionSource, Endpoint};
    use magnetar::packet::IpProtocol;
    use std::time::SystemTime;

    fn row(kind: EndpointKind, name: &str, is_group: bool) -> TrafficRow {
        TrafficRow {
            endpoint: Endpoint {
                kind,
                name: name.to_string(),
                source: if kind == EndpointKind::Ip {
                    AttributionSource::RawIp
                } else {
                    AttributionSource::TlsSni
                },
                protocol: IpProtocol::Tcp,
            },
            display_name: name.to_string(),
            depth: if is_group { 0 } else { 1 },
            is_group,
            download_total: 100,
            upload_total: 20,
            download_rate: 0.0,
            upload_rate: 0.0,
            last_seen: SystemTime::UNIX_EPOCH,
            watchlist_label: None,
            watchlist_label_in: None,
            watchlist_label_out: None,
        }
    }

    #[test]
    fn child_domain_row_maps_to_exact_domain_rule_target() {
        let target =
            watchlist_target_for_row(&row(EndpointKind::Domain, "api.example.com", false)).unwrap();

        assert_eq!(target.kind_str(), "exact_domain");
        assert_eq!(target.value_str(), "api.example.com");
    }

    #[test]
    fn ip_rows_map_to_exact_ip_rule_targets() {
        let child =
            watchlist_target_for_row(&row(EndpointKind::Ip, "192.0.2.10:443", false)).unwrap();
        let group = watchlist_target_for_row(&row(EndpointKind::Ip, "192.0.2.10", true)).unwrap();

        assert_eq!(child, RuleTarget::ExactIp("192.0.2.10".parse().unwrap()));
        assert_eq!(group, RuleTarget::ExactIp("192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn domain_group_row_maps_to_domain_suffix_rule_target() {
        let target =
            watchlist_target_for_row(&row(EndpointKind::Domain, "example.com", true)).unwrap();

        assert_eq!(target, RuleTarget::DomainSuffix("example.com".to_string()));
    }

    #[test]
    fn dns_rows_are_not_label_targets() {
        assert_eq!(
            watchlist_target_for_row(&row(EndpointKind::Dns, "dns_traffic", false)).unwrap_err(),
            "DNS traffic rows cannot be labeled"
        );
    }

    #[test]
    fn format_rules_table_displays_direction_column() {
        let table = format_rules_table(&[
            WatchlistRuleSnapshot {
                id: NonZeroU32::new(1).unwrap(),
                target_kind: "exact_domain".to_string(),
                target_value: "example.com".to_string(),
                label: Some(Label::Watched),
                protocol: Some("tcp".to_string()),
                direction: Some(RuleDirection::In),
            },
            WatchlistRuleSnapshot {
                id: NonZeroU32::new(2).unwrap(),
                target_kind: "exact_domain".to_string(),
                target_value: "example.com".to_string(),
                label: Some(Label::Trusted),
                protocol: None,
                direction: Some(RuleDirection::Out),
            },
        ]);

        assert!(table.contains("DIR"));
        assert!(table.contains("tcp    in"));
        assert!(table.contains("-      out"));
    }
}
