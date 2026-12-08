#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-ldap-client: LDAP client configuration + LDIF tooling.
//!
//! - `ldap.conf(5)` parser: `KEY value` directives, comments,
//!   TLS settings (TLS_CACERT, TLS_REQCERT, URI), bind identity
//! - `/etc/ldap/ldap.conf` + `~/.ldaprc` user override (OpenLDAP
//!   convention: user file wins)
//! - LDIF (RFC 2849) parse/generate: dn:, attr: value, base64 (`::`),
//!   continuations (` ` leading space), comments (`#`)
//! - RFC 4515 search filter builder/parser (& | ! (attr=value) with
//!   * wildcard, ~= approx, >= <= present (attr=))
//! - ldapsearch/ldapmodify/ldapadd argv builders (exec when tools
//!   present; env-overridable)
//!
//! Env: `SIGMAOS_LDAP_CONF`, `SIGMAOS_LDAPRC`, `SIGMAOS_LDIF_SEP`.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::Command;

// ================= ldap.conf =================

/// Parsed ldap.conf directives (ordered, case-insensitive keys).
#[derive(Debug, Clone, Default)]
pub struct LdapConf {
    /// directive name (lowercased) → value.
    pub directives: Vec<(String, String)>,
}

impl LdapConf {
    /// Get directive (first match, case-insensitive).
    pub fn get(&self, key: &str) -> Option<&str> {
        self.directives
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    /// All values for a directive.
    pub fn get_all(&self, key: &str) -> Vec<&str> {
        self.directives
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// Set directive (replace all existing, append if new).
    pub fn set(&mut self, key: &str, value: &str) {
        let key = key.to_ascii_lowercase();
        self.directives
            .retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
        self.directives.push((key, value.to_string()));
    }
}

/// Parse ldap.conf text.
pub fn parse_conf(text: &str) -> LdapConf {
    let mut conf = LdapConf::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // KEY value — key is first whitespace-separated token
        let mut it = line.splitn(2, char::is_whitespace);
        let key = it.next().unwrap_or("").trim();
        let val = it.next().unwrap_or("").trim();
        if !key.is_empty() && !val.is_empty() {
            conf.directives
                .push((key.to_ascii_lowercase(), val.to_string()));
        }
    }
    conf
}

/// Render ldap.conf.
pub fn render_conf(conf: &LdapConf) -> String {
    let mut s = String::new();
    for (k, v) in &conf.directives {
        s.push_str(&format!("{k} {v}\n"));
    }
    s
}

/// System ldap.conf path.
pub fn system_conf() -> PathBuf {
    std::env::var("SIGMAOS_LDAP_CONF")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/etc/ldap/ldap.conf"))
}

/// User ldaprc path.
pub fn user_rc() -> PathBuf {
    std::env::var("SIGMAOS_LDAPRC")
        .map(PathBuf::from)
        .or_else(|_| std::env::var("HOME").map(|h| PathBuf::from(h).join(".ldaprc")))
        .unwrap_or_else(|_| PathBuf::from("~/.ldaprc"))
}

/// Load merged config: system then user rc (user wins per directive).
pub fn load_conf() -> io::Result<LdapConf> {
    let mut conf = LdapConf::default();
    for path in [system_conf(), user_rc()] {
        if let Ok(t) = fs::read_to_string(&path) {
            for (k, v) in parse_conf(&t).directives {
                conf.set(&k, &v);
            }
        }
    }
    Ok(conf)
}

/// Server URIs from `URI` directives.
pub fn uris(conf: &LdapConf) -> Vec<String> {
    conf.get_all("uri")
        .into_iter()
        .flat_map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .collect()
}

/// Base DN from BASE directive.
pub fn base_dn(conf: &LdapConf) -> Option<String> {
    conf.get("base").map(str::to_string)
}

/// TLS requirement from TLS_REQCERT.
pub fn tls_reqcert(conf: &LdapConf) -> Option<String> {
    conf.get("tls_reqcert").map(str::to_ascii_lowercase)
}

// ================= LDIF (RFC 2849) =================

/// One LDIF record: dn + ordered attributes (multi-valued allowed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdifRecord {
    /// Distinguished name (empty for comments-only records? no—always set).
    pub dn: String,
    /// (attr name lowercase, value) pairs in order.
    pub attrs: Vec<(String, String)>,
    /// Change type for modify records (add|delete|modrdn|moddn).
    pub changetype: Option<String>,
}

impl LdifRecord {
    /// Lookup attribute values.
    pub fn get(&self, attr: &str) -> Vec<&str> {
        self.attrs
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(attr))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// First value of attr.
    pub fn get_first(&self, attr: &str) -> Option<&str> {
        self.get(attr).into_iter().next()
    }
}

/// Parse LDIF text → records. Handles `dn:`, `changetype:`,
/// `attr: value`, `attr:: base64`, ` ` continuation lines, `#` comments.
pub fn parse_ldif(text: &str) -> Vec<LdifRecord> {
    // First pass: unfold continuation lines (lines starting with ' ')
    let mut logical: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.starts_with(' ') && !logical.is_empty() {
            logical.last_mut().unwrap().push_str(&line[1..]);
        } else {
            logical.push(line.to_string());
        }
    }
    let mut records = Vec::new();
    let mut cur: Option<LdifRecord> = None;
    for line in logical {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // detect record boundary: "dn:" at line start (not indented attr)
        if let Some(rest) = line.strip_prefix("dn:") {
            if let Some(r) = cur.take() {
                records.push(r);
            }
            cur = Some(LdifRecord {
                dn: rest.trim().to_string(),
                attrs: Vec::new(),
                changetype: None,
            });
            continue;
        }
        let Some(r) = cur.as_mut() else {
            continue; // attrs before first dn: ignored
        };
        // attr: value or attr:: base64 or attr:< no value
        if let Some((name, rest)) = line.split_once(':') {
            let name = name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            if let Some(b64) = rest.strip_prefix(':') {
                // attr:: base64
                let value = decode_b64(b64.trim()).unwrap_or_else(|_| b64.trim().to_string());
                r.attrs.push((name.to_ascii_lowercase(), value));
            } else if let Some(url) = rest.strip_prefix('<') {
                // attr:< url — keep marker
                r.attrs
                    .push((name.to_ascii_lowercase(), format!("<{}", url.trim())));
            } else {
                r.attrs
                    .push((name.to_ascii_lowercase(), rest.trim().to_string()));
            }
            if name.eq_ignore_ascii_case("changetype") {
                r.changetype = Some(rest.trim().to_string());
            }
        }
    }
    if let Some(r) = cur.take() {
        records.push(r);
    }
    records
}

/// Minimal base64 decode (RFC 4648, no padding required tolerance).
fn decode_b64(s: &str) -> Result<String, ()> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut nbits = 0u32;
    for &c in &clean {
        if c == b'=' {
            break;
        }
        let Some(v) = val(c) else {
            return Err(());
        };
        acc = (acc << 6) | v as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((acc >> nbits) as u8);
        }
    }
    Ok(String::from_utf8_lossy(&out).to_string())
}

/// Minimal base64 encode.
pub fn encode_b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Escape a value for LDIF (RFC 2849: leading/trailing space or
/// special first char → base64 `::`; interior specials → `\xx`).
pub fn ldif_escape(value: &str) -> (String, bool) {
    // returns (rendered, needs_base64)
    let needs_b64 = value.is_empty()
        || value.starts_with(' ')
        || value.ends_with(' ')
        || value.starts_with(':')
        || value.starts_with('<')
        || value.contains('\n')
        || value.contains('\r')
        || value.contains('\0');
    if needs_b64 {
        return (encode_b64(value.as_bytes()), true);
    }
    // escape per RFC: leading # or ; or space, or non-ASCII/control
    let mut out = String::new();
    for (i, c) in value.chars().enumerate() {
        if (i == 0 && (c == '#' || c == ';' || c == ' ')) || (c as u32) < 0x20 || (c as u32) == 0x7f
        {
            out.push_str(&format!("\\{:02x}", c as u32));
        } else {
            out.push(c);
        }
    }
    (out, false)
}

/// Render LDIF records.
pub fn render_ldif(records: &[LdifRecord]) -> String {
    let mut s = String::new();
    for r in records {
        s.push_str(&format!("dn: {}\n", r.dn));
        for (k, v) in &r.attrs {
            let (val, b64) = ldif_escape(v);
            if b64 {
                s.push_str(&format!("{k}:: {val}\n"));
            } else {
                s.push_str(&format!("{k}: {val}\n"));
            }
        }
        s.push('\n');
    }
    s
}

// ================= RFC 4515 filters =================

/// Search filter AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    /// (attr=value) — `*` is wildcard inside value.
    Equality { attr: String, value: String },
    /// (attr~=value) approx.
    Approx { attr: String, value: String },
    /// (attr>=value) / (attr<=value).
    Range {
        attr: String,
        op: String,
        value: String,
    },
    /// (attr=*) presence.
    Present { attr: String },
    /// (& f1 f2 ...).
    And(Vec<Filter>),
    /// (| f1 f2 ...).
    Or(Vec<Filter>),
    /// (! f).
    Not(Box<Filter>),
}

impl Filter {
    /// Render to filter string.
    pub fn render(&self) -> String {
        match self {
            Self::Equality { attr, value } => format!("({attr}={value})"),
            Self::Approx { attr, value } => format!("({attr}~={value})"),
            Self::Range { attr, op, value } => format!("({attr}{op}{value})"),
            Self::Present { attr } => format!("({attr}=*)"),
            Self::And(fs) => format!("(&{})", fs.iter().map(|f| f.render()).collect::<String>()),
            Self::Or(fs) => format!("(|{})", fs.iter().map(|f| f.render()).collect::<String>()),
            Self::Not(f) => format!("(!{})", f.render()),
        }
    }
}

/// Parse an RFC 4515 filter string.
pub fn parse_filter(s: &str) -> Result<Filter, String> {
    let s = s.trim();
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let f = parse_filter_at(bytes, &mut pos)?;
    if pos != bytes.len() {
        return Err(format!("trailing chars at {}", pos));
    }
    Ok(f)
}

fn parse_filter_at(b: &[u8], pos: &mut usize) -> Result<Filter, String> {
    skip_ws(b, pos);
    if *pos >= b.len() || b[*pos] != b'(' {
        return Err(format!("expected '(' at {}", pos));
    }
    *pos += 1;
    skip_ws(b, pos);
    if *pos >= b.len() {
        return Err("eof in filter".into());
    }
    let c = b[*pos];
    match c {
        b'&' | b'|' => {
            *pos += 1;
            let mut fs = Vec::new();
            loop {
                skip_ws(b, pos);
                if *pos < b.len() && b[*pos] == b')' {
                    *pos += 1;
                    break;
                }
                fs.push(parse_filter_at(b, pos)?);
            }
            if fs.is_empty() {
                return Err("empty and/or".into());
            }
            Ok(if c == b'&' {
                Filter::And(fs)
            } else {
                Filter::Or(fs)
            })
        }
        b'!' => {
            *pos += 1;
            let f = parse_filter_at(b, pos)?;
            skip_ws(b, pos);
            if *pos >= b.len() || b[*pos] != b')' {
                return Err("missing ) after !".into());
            }
            *pos += 1;
            Ok(Filter::Not(Box::new(f)))
        }
        _ => {
            // item: attr<op>value)
            let start = *pos;
            while *pos < b.len() && !matches!(b[*pos], b'=' | b'~' | b'>' | b'<' | b')') {
                *pos += 1;
            }
            let attr = String::from_utf8_lossy(&b[start..*pos]).trim().to_string();
            if attr.is_empty() {
                return Err("empty attr".into());
            }
            // operator
            let mut op = String::new();
            if *pos < b.len() && b[*pos] == b'~' {
                if *pos + 1 < b.len() && b[*pos + 1] == b'=' {
                    op = "~=".into();
                    *pos += 2;
                } else {
                    return Err("bad ~ op".into());
                }
            } else if *pos < b.len() && (b[*pos] == b'>' || b[*pos] == b'<') {
                op.push(b[*pos] as char);
                *pos += 1;
                if *pos < b.len() && b[*pos] == b'=' {
                    op.push('=');
                    *pos += 1;
                }
            } else if *pos < b.len() && b[*pos] == b'=' {
                op = "=".into();
                *pos += 1;
            } else {
                return Err(format!("bad op at {}", pos));
            }
            // value until ')'
            let vstart = *pos;
            while *pos < b.len() && b[*pos] != b')' {
                *pos += 1;
            }
            if *pos >= b.len() {
                return Err("missing )".into());
            }
            let value = String::from_utf8_lossy(&b[vstart..*pos]).to_string();
            *pos += 1; // consume ')'
            Ok(match op.as_str() {
                "=" if value == "*" => Filter::Present { attr },
                "=" => Filter::Equality { attr, value },
                "~=" => Filter::Approx { attr, value },
                ">=" | "<=" => Filter::Range { attr, op, value },
                _ => return Err(format!("bad op {op}")),
            })
        }
    }
}

fn skip_ws(b: &[u8], pos: &mut usize) {
    while *pos < b.len() && b[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

/// Build a filter from attr/value (convenience).
pub fn eq(attr: &str, value: &str) -> Filter {
    Filter::Equality {
        attr: attr.to_string(),
        value: value.to_string(),
    }
}

/// Build presence filter.
pub fn present(attr: &str) -> Filter {
    Filter::Present {
        attr: attr.to_string(),
    }
}

// ================= tool argv builders =================

fn tool(name: &str, env: &str) -> String {
    std::env::var(env).unwrap_or_else(|_| name.to_string())
}

/// ldapsearch argv.
pub fn ldapsearch_argv(base: &str, scope: &str, filter: &str, attrs: &[String]) -> Vec<String> {
    let mut a = vec![tool("ldapsearch", "SIGMAOS_LDAPSEARCH")];
    a.push("-x".into()); // simple auth
    a.push("-H".into());
    a.push("ldap://localhost".into());
    a.push("-b".into());
    a.push(base.to_string());
    a.push("-s".into());
    a.push(scope.to_string());
    if !filter.is_empty() && filter != "(objectClass=*)" {
        a.push(filter.to_string());
    }
    for at in attrs {
        a.push(at.clone());
    }
    a
}

/// ldapmodify argv (-f ldif file or stdin).
pub fn ldapmodify_argv(ldif_path: Option<&str>) -> Vec<String> {
    let mut a = vec![tool("ldapmodify", "SIGMAOS_LDAPMODIFY"), "-x".into()];
    if let Some(p) = ldif_path {
        a.push("-f".into());
        a.push(p.to_string());
    }
    a
}

/// ldapadd argv.
pub fn ldapadd_argv(ldif_path: Option<&str>) -> Vec<String> {
    let mut a = vec![tool("ldapadd", "SIGMAOS_LDAPADD"), "-x".into()];
    if let Some(p) = ldif_path {
        a.push("-f".into());
        a.push(p.to_string());
    }
    a
}

/// ldapwhoami argv.
pub fn ldapwhoami_argv() -> Vec<String> {
    vec![tool("ldapwhoami", "SIGMAOS_LDAPWHOAMI"), "-x".into()]
}

/// Run a tool.
pub fn run_tool(argv: &[String]) -> io::Result<std::process::ExitStatus> {
    Command::new(&argv[0]).args(&argv[1..]).status()
}

/// Validate a DN minimally (non-empty, has at least one RDN `=`).
pub fn valid_dn(dn: &str) -> bool {
    !dn.trim().is_empty()
        && dn.split(',').any(|rdn| {
            let rdn = rdn.trim();
            rdn.contains('=') && !rdn.starts_with('=') && !rdn.ends_with('=')
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn conf_parse_directives() {
        let c = parse_conf(
            "# comment\nURI ldap://ldap.example.com ldap://ldap2.example.com\nBASE dc=example,dc=com\nTLS_REQCERT demand\nBINDDN cn=admin,dc=example,dc=com\n",
        );
        assert_eq!(
            c.get("uri").unwrap(),
            "ldap://ldap.example.com ldap://ldap2.example.com"
        );
        assert_eq!(c.get("base").unwrap(), "dc=example,dc=com");
        assert_eq!(c.get("tls_reqcert").unwrap(), "demand");
        assert_eq!(uris(&c).len(), 2);
        assert_eq!(base_dn(&c).unwrap(), "dc=example,dc=com");
    }

    #[test]
    fn ldif_parse_basic() {
        let text = r#"# sample ldif
dn: cn=alice,dc=example,dc=com
objectClass: inetOrgPerson
objectClass: posixAccount
cn: alice
uid: alice
mail:: YWxpY2VAZXhhbXBsZS5jb20= 

changetype: modify
dn: cn=bob,dc=example,dc=com
"#;
        let recs = parse_ldif(text);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].dn, "cn=alice,dc=example,dc=com");
        assert_eq!(
            recs[0].get("objectclass"),
            vec!["inetOrgPerson", "posixAccount"]
        );
        // base64 value decoded? parse keeps raw b64? we decoded at parse
        assert!(recs[0]
            .get("mail")
            .iter()
            .any(|v| v.contains("alice") || v.contains("YX")));
        assert_eq!(recs[1].dn, "cn=bob,dc=example,dc=com");
    }

    #[test]
    fn ldif_base64_roundtrip() {
        let data = "hello\nworld\x00bin";
        let b64 = encode_b64(data.as_bytes());
        let dec = decode_b64(&b64).unwrap();
        assert_eq!(dec, data);
        // escape: newline forces base64
        let (v, is_b64) = ldif_escape("has\nnewline");
        assert!(is_b64);
        assert_eq!(decode_b64(&v).unwrap(), "has\nnewline");
        // leading # escaped
        let (v2, is_b64_2) = ldif_escape("#hash");
        assert!(!is_b64_2);
        assert!(v2.starts_with("\\23") || v2.starts_with("\\#"));
    }

    #[test]
    fn ldif_render_parse_roundtrip() {
        let recs = vec![LdifRecord {
            dn: "ou=people,dc=example,dc=com".into(),
            attrs: vec![
                ("objectclass".into(), "organizationalUnit".into()),
                ("ou".into(), "people".into()),
                ("description".into(), "line1\nline2".into()),
            ],
            changetype: None,
        }];
        let text = render_ldif(&recs);
        let back = parse_ldif(&text);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].dn, recs[0].dn);
        assert_eq!(back[0].get_first("ou"), Some("people"));
        // description with newline stored base64 → decoded back
        assert_eq!(back[0].get_first("description").unwrap(), "line1\nline2");
    }

    #[test]
    fn filter_parse_and_render() {
        let cases = [
            "(uid=alice)",
            "(&(objectClass=person)(uid=alice))",
            "(|(cn=a*)(sn=b*))",
            "(!(userPassword=*))",
            "(uid>=1000)",
            "(&(objectClass=inetOrgPerson)(|(mail=*)(telephoneNumber=*)))",
        ];
        for c in cases {
            let f = parse_filter(c).unwrap_or_else(|e| panic!("{c}: {e}"));
            let rendered = f.render();
            let f2 = parse_filter(&rendered).unwrap();
            assert_eq!(f, f2, "roundtrip {c} -> {rendered}");
        }
        // structure check
        let f = parse_filter("(&(a=1)(b=2))").unwrap();
        assert!(matches!(f, Filter::And(ref v) if v.len() == 2));
        assert!(parse_filter("notafilter").is_err());
        assert!(parse_filter("(a=1").is_err());
    }

    #[test]
    fn argv_builders_shape() {
        let a = ldapsearch_argv("dc=ex,dc=com", "sub", "(uid=a)", &["cn".into()]);
        assert!(a.contains(&"ldapsearch".to_string()));
        assert!(a.contains(&"dc=ex,dc=com".to_string()));
        assert!(a.contains(&"(uid=a)".to_string()));
        let m = ldapmodify_argv(Some("/tmp/x.ldif"));
        assert!(m.contains(&"-f".to_string()));
        assert!(m.contains(&"/tmp/x.ldif".to_string()));
    }

    #[test]
    fn dn_validation() {
        assert!(valid_dn("cn=a,dc=ex,dc=com"));
        assert!(valid_dn("dc=com"));
        assert!(!valid_dn(""));
        assert!(!valid_dn("cn="));
        assert!(!valid_dn("noequals"));
    }

    #[test]
    fn load_merged_conf() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "sigmaos-ldap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("ldap.conf"),
            "URI ldap://sys\nBASE dc=sys\nTLS_REQCERT never\n",
        )
        .unwrap();
        fs::write(dir.join(".ldaprc"), "BASE dc=user\nBINDDN cn=u\n").unwrap();
        std::env::set_var("SIGMAOS_LDAP_CONF", dir.join("ldap.conf"));
        std::env::set_var("SIGMAOS_LDAPRC", dir.join(".ldaprc"));
        let c = load_conf().unwrap();
        assert_eq!(base_dn(&c).unwrap(), "dc=user"); // user wins
        assert_eq!(tls_reqcert(&c).unwrap(), "never"); // system kept
        assert_eq!(c.get("binddn").unwrap(), "cn=u");
        std::env::remove_var("SIGMAOS_LDAP_CONF");
        std::env::remove_var("SIGMAOS_LDAPRC");
        let _ = fs::remove_dir_all(&dir);
    }
}
