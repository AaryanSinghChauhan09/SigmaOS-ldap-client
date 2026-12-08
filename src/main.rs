#![forbid(unsafe_code)]
//! SigmaOS-ldap-client — LDAP client CLI.
//!
//! Commands:
//!   conf [show|get|set]        ldap.conf management
//!   uris / base / tls          common directives
//!   parse-ldif <file>          parse + summarize LDIF
//!   render-ldif <file>         canonical re-render of LDIF
//!   check-ldif <file>          validate LDIF structure
//!   filter <string>            parse RFC4515 filter, print AST
//!   make-filter <attr> <val>   build (attr=value) filter
//!   search [opts]              run ldapsearch (needs openldap tools)
//!   modify <ldif>              run ldapmodify -f
//!   add <ldif>                 run ldapadd -f
//!   whoami                     run ldapwhoami
//!   dn-check <dn>              validate DN syntax
//!
//! Env: SIGMAOS_LDAP_CONF, SIGMAOS_LDAPRC, SIGMAOS_LDAPSEARCH etc.

use std::fs;
use std::process::ExitCode;

use ldap_client::{
    base_dn, ldapadd_argv, ldapmodify_argv, ldapsearch_argv, ldapwhoami_argv, load_conf,
    parse_conf, parse_filter, parse_ldif, render_conf, render_ldif, run_tool, system_conf,
    tls_reqcert, uris, valid_dn, Filter,
};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-ldap: {msg}");
    ExitCode::from(1)
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: sigmaos-ldap <conf|uris|base|tls|parse-ldif|render-ldif|check-ldif|filter|make-filter|search|modify|add|whoami|dn-check> ..."
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    match cmd.as_str() {
        "conf" => {
            let sub = args.get(1).map(String::as_str).unwrap_or("show");
            match sub {
                "show" => match load_conf() {
                    Ok(c) => {
                        for (k, v) in &c.directives {
                            println!("{k} {v}");
                        }
                        ExitCode::SUCCESS
                    }
                    Err(e) => fail(e),
                },
                "get" => {
                    let Some(k) = args.get(2) else {
                        return usage();
                    };
                    match load_conf() {
                        Ok(c) => match c.get(k) {
                            Some(v) => {
                                println!("{v}");
                                ExitCode::SUCCESS
                            }
                            None => fail(format!("no directive {k}")),
                        },
                        Err(e) => fail(e),
                    }
                }
                "set" => {
                    let (Some(k), Some(v)) = (args.get(2), args.get(3)) else {
                        return usage();
                    };
                    let path = system_conf();
                    let mut c = match fs::read_to_string(&path) {
                        Ok(t) => parse_conf(&t),
                        Err(_) => ldap_client::LdapConf::default(),
                    };
                    c.set(k, v);
                    if path.exists() {
                        let _ = fs::copy(&path, path.with_extension("bak"));
                    }
                    let tmp = path.with_extension("tmp");
                    match fs::write(&tmp, render_conf(&c)).and_then(|_| fs::rename(&tmp, &path)) {
                        Ok(()) => {
                            println!("set {k} {v}");
                            ExitCode::SUCCESS
                        }
                        Err(e) => fail(format!("write: {e}")),
                    }
                }
                _ => usage(),
            }
        }
        "uris" => match load_conf() {
            Ok(c) => {
                for u in uris(&c) {
                    println!("{u}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "base" => match load_conf() {
            Ok(c) => match base_dn(&c) {
                Some(b) => {
                    println!("{b}");
                    ExitCode::SUCCESS
                }
                None => fail("no BASE configured"),
            },
            Err(e) => fail(e),
        },
        "tls" => match load_conf() {
            Ok(c) => {
                for k in [
                    "tls_cacert",
                    "tls_cert",
                    "tls_key",
                    "tls_reqcert",
                    "tls_ciphersuite",
                ] {
                    if let Some(v) = c.get(k) {
                        println!("{k} {v}");
                    }
                }
                match tls_reqcert(&c) {
                    Some(r) => println!("tls_reqcert={r}"),
                    None => println!("tls_reqcert=(default try)"),
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        "parse-ldif" | "render-ldif" | "check-ldif" => {
            let Some(f) = args.get(1) else {
                return usage();
            };
            let text = match fs::read_to_string(f) {
                Ok(t) => t,
                Err(e) => return fail(format!("read {f}: {e}")),
            };
            let recs = parse_ldif(&text);
            match cmd.as_str() {
                "parse-ldif" => {
                    println!("{} records", recs.len());
                    for r in &recs {
                        let nattrs: usize = r
                            .attrs
                            .iter()
                            .map(|(k, _)| k.clone())
                            .collect::<std::collections::BTreeSet<_>>()
                            .len();
                        println!(
                            "  dn: {} ({} attrs, changetype={})",
                            r.dn,
                            nattrs,
                            r.changetype.as_deref().unwrap_or("-")
                        );
                    }
                }
                "render-ldif" => print!("{}", render_ldif(&recs)),
                "check-ldif" => {
                    let mut problems = Vec::new();
                    for (i, r) in recs.iter().enumerate() {
                        if !valid_dn(&r.dn) {
                            problems.push(format!("record {}: bad dn {:?}", i + 1, r.dn));
                        }
                        for (k, _) in &r.attrs {
                            if k.is_empty() {
                                problems.push(format!("record {}: empty attr name", i + 1));
                            }
                        }
                    }
                    if problems.is_empty() {
                        println!("LDIF OK: {} records", recs.len());
                    } else {
                        for p in &problems {
                            eprintln!("problem: {p}");
                        }
                        return ExitCode::from(1);
                    }
                }
                _ => unreachable!(),
            }
            ExitCode::SUCCESS
        }
        "filter" => {
            let Some(f) = args.get(1) else {
                return usage();
            };
            match parse_filter(f) {
                Ok(flt) => {
                    println!("{:#?}", flt);
                    println!("rendered: {}", flt.render());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("filter parse: {e}")),
            }
        }
        "make-filter" => {
            let (Some(a), Some(v)) = (args.get(1), args.get(2)) else {
                return usage();
            };
            let f = Filter::Equality {
                attr: a.clone(),
                value: v.clone(),
            };
            println!("{}", f.render());
            ExitCode::SUCCESS
        }
        "search" => {
            let base = args.get(1).cloned();
            let filter = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| "(objectClass=*)".into());
            let attrs: Vec<String> = args.iter().skip(3).cloned().collect();
            let b = match base.or_else(|| load_conf().ok().and_then(|c| base_dn(&c))) {
                Some(b) => b,
                None => return fail("no base DN (arg or BASE directive)"),
            };
            let argv = ldapsearch_argv(&b, "sub", &filter, &attrs);
            println!("$ {}", argv.join(" "));
            match run_tool(&argv) {
                Ok(st) => {
                    if st.success() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(st.code().unwrap_or(1) as u8)
                    }
                }
                Err(e) => fail(format!("ldapsearch: {e}")),
            }
        }
        "modify" | "add" => {
            let Some(f) = args.get(1) else {
                return usage();
            };
            let argv = if cmd == "modify" {
                ldapmodify_argv(Some(f))
            } else {
                ldapadd_argv(Some(f))
            };
            println!("$ {}", argv.join(" "));
            match run_tool(&argv) {
                Ok(st) => {
                    if st.success() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(st.code().unwrap_or(1) as u8)
                    }
                }
                Err(e) => fail(format!("{cmd}: {e}")),
            }
        }
        "whoami" => {
            let argv = ldapwhoami_argv();
            println!("$ {}", argv.join(" "));
            match run_tool(&argv) {
                Ok(st) => {
                    if st.success() {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(st.code().unwrap_or(1) as u8)
                    }
                }
                Err(e) => fail(format!("ldapwhoami: {e}")),
            }
        }
        "dn-check" => {
            let Some(d) = args.get(1) else {
                return usage();
            };
            if valid_dn(d) {
                println!("OK: {d}");
                ExitCode::SUCCESS
            } else {
                fail(format!("invalid DN: {d}"))
            }
        }
        _ => usage(),
    }
}
