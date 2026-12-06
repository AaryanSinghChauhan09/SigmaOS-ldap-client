//! SigmaOS-ldap-client — CLI over the persistent client store.
//!
//! Commands:
//!   client add <id> <name> [kind] [detail]
//!   client list
//!   event add <id> <subject> [detail] [timestamp]
//!   event list
//!   stats
//!
//! Store location: `--store PATH`, `$SIGMAOS_LDAP_CLIENT_STORE`, else
//! `$XDG_STATE_HOME/sigmaos/ldap-client.db`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ldap_client::{Client, Event, LdapClient};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-ldap-client: {msg}");
    ExitCode::FAILURE
}

fn usage() -> ! {
    eprintln!(
        "usage: sigmaos-ldap-client [--store PATH] <command>\n\
         \n\
         commands:\n\
         \x20 client add <id> <name> [kind] [detail]\n\
         \x20 client list\n\
         \x20 event add <id> <subject> [detail] [timestamp]\n\
         \x20 event list\n\
         \x20 stats"
    );
    std::process::exit(2);
}

fn store_path(args: &[String]) -> Result<(PathBuf, Vec<String>), ExitCode> {
    let mut path = std::env::var("SIGMAOS_LDAP_CLIENT_STORE")
        .map(PathBuf::from)
        .ok()
        .or_else(|| {
            std::env::var("XDG_STATE_HOME")
                .ok()
                .map(|d| PathBuf::from(d).join("sigmaos/ldap-client.db"))
        })
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local/state/sigmaos/ldap-client.db"))
        })
        .unwrap_or_else(|| PathBuf::from("ldap-client.db"));
    let mut rest = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--store" {
            match it.next() {
                Some(p) => path = PathBuf::from(p),
                None => return Err(fail("--store requires a path")),
            }
        } else {
            rest.push(a.clone());
        }
    }
    Ok((path, rest))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        usage();
    }
    let (path, rest) = match store_path(&args) {
        Ok(v) => v,
        Err(code) => return code,
    };
    let mut store = match LdapClient::load_from(&path) {
        Ok(s) => s,
        Err(e) => return fail(format!("cannot load {}: {e}", path.display())),
    };
    let (cmd, rest) = match rest.split_first() {
        Some((c, sub)) => (c.as_str(), sub),
        None => usage(),
    };

    let mut dirty = false;
    match cmd {
        "client" => match rest.first().map(String::as_str) {
            Some("add") => {
                let (id, name) = match (rest.get(1), rest.get(2)) {
                    (Some(i), Some(n)) => (i.clone(), n.clone()),
                    _ => usage(),
                };
                let kind = rest.get(3).cloned().unwrap_or_else(|| "default".into());
                let detail = rest.get(4).cloned().unwrap_or_default();
                match store.add_client(Client {
                    id,
                    name,
                    kind,
                    detail,
                }) {
                    Ok(()) => dirty = true,
                    Err(e) => return fail(e),
                }
            }
            Some("list") => {
                for it in store.clients() {
                    println!("{}\t{}\t{}\t{}", it.id, it.name, it.kind, it.detail);
                }
            }
            _ => usage(),
        },
        "event" => match rest.first().map(String::as_str) {
            Some("add") => {
                let (id, subject) = match (rest.get(1), rest.get(2)) {
                    (Some(i), Some(s)) => (i.clone(), s.clone()),
                    _ => usage(),
                };
                let detail = rest.get(3).cloned().unwrap_or_default();
                let timestamp = match rest.get(4) {
                    Some(t) => match t.parse::<u64>() {
                        Ok(v) => v,
                        Err(_) => return fail(format!("invalid timestamp: {t}")),
                    },
                    None => now(),
                };
                match store.add_event(Event {
                    id,
                    subject,
                    detail,
                    timestamp,
                }) {
                    Ok(()) => dirty = true,
                    Err(e) => return fail(e),
                }
            }
            Some("list") => {
                for e in store.events() {
                    println!("{}\t{}\t{}\t{}", e.id, e.subject, e.timestamp, e.detail);
                }
            }
            _ => usage(),
        },
        "stats" => {
            println!("clients: {}", store.client_count());
            println!("events: {}", store.event_count());
        }
        _ => usage(),
    }

    if dirty {
        if let Err(e) = store.save_to(&path) {
            return fail(format!("cannot save {}: {e}", path.display()));
        }
    }
    ExitCode::SUCCESS
}
