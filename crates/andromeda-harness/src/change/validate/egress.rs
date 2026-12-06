//! V9 (T08 §4.7): the hosts a generation's harness manifests declare, and
//! the ones a change adds. The same list is what `andromedad` hands T02's
//! `harness_egress_hosts` for the current generation (T02 §4.11), so a
//! host is only ever reachable unasked after a person approved the change
//! that listed it.

use andromeda_core::HostPattern;
use serde_json::{Map, Value};

use super::tree::Tree;
use super::{ChannelHosts, ModelRegistry, ModelsText};
use crate::ToolManifest;
use crate::change::ChangeError;
use crate::store::Domain;

/// The text form of a pattern, as `ChangeClassification.adds_egress` and
/// T02's host lists write it: `host` or `.suffix`.
#[must_use]
pub fn host_text(pattern: &HostPattern) -> String {
    let wire = serde_json::to_value(pattern).unwrap_or_default();
    wire.get("host")
        .or_else(|| wire.get("suffix"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Whether `old` lets through everything `new` names: the same pattern,
/// or a suffix that `new` (a host or a narrower suffix) lies under. A
/// suffix never covers its bare domain (T02 §4.11).
fn covers(old: &str, new: &str) -> bool {
    if old == new {
        return true;
    }
    let Some(suffix) = old.strip_prefix('.') else {
        return false;
    };
    new.strip_prefix('.')
        .unwrap_or(new)
        .ends_with(&format!(".{suffix}"))
}

/// The patterns of `new` that no pattern of `old` covers, in text form,
/// sorted and without repeats.
pub(crate) fn added(old: &[HostPattern], new: &[HostPattern]) -> Vec<String> {
    let old: Vec<String> = old.iter().map(host_text).collect();
    let mut out: Vec<String> = new
        .iter()
        .map(host_text)
        .filter(|n| !old.iter().any(|o| covers(o, n)))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Sort by text and drop repeats.
pub(crate) fn normalized(mut hosts: Vec<HostPattern>) -> Vec<HostPattern> {
    hosts.sort_by_key(host_text);
    hosts.dedup_by_key(|h| host_text(h));
    hosts
}

/// The host of a URL whose host reads one way only. The scheme is
/// `http`, `https`, `ws` or `wss` (any case) followed by `//`; the port,
/// if any, is digits; the host passes [`HostPattern::exact`] (letters,
/// digits, `-` and `.`, or an IP address). So an authority with user
/// information, a backslash, percent-encoding, whitespace or a control
/// character, which parsers read differently (a WHATWG parser drops the
/// newline in `evil.co\nm`), has no host here. Anything else is `None`: a
/// host this crate cannot read exactly is refused, not guessed.
#[must_use]
pub fn url_host(url: &str) -> Option<HostPattern> {
    let (scheme, rest) = url.split_once("://")?;
    if !["http", "https", "ws", "wss"]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(scheme))
    {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, tail) = inner.split_once(']')?;
        if tail.is_empty() {
            (host, None)
        } else {
            (host, Some(tail.strip_prefix(':')?))
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => (host, Some(port)),
            Some(_) => return None,
            None => (authority, None),
        }
    };
    // Digits only: Rust's parser would take `+443`, a URL parser would not.
    if let Some(port) = port
        && (port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err())
    {
        return None;
    }
    if host.is_empty() {
        return None;
    }
    HostPattern::exact(host).ok()
}

/// Whether a string is meant as a URL a WHATWG parser would follow: it
/// starts with a web scheme and a colon, with or without `//`.
pub(crate) fn looks_like_url(text: &str) -> bool {
    let lower = text.trim_start().to_ascii_lowercase();
    ["http:", "https:", "ws:", "wss:"]
        .iter()
        .any(|s| lower.starts_with(s))
}

/// The server table of a LISA MCP configuration: `mcpServers` of
/// `mcp.json`; a plugin's `.mcp.json` may also be the table itself.
pub(crate) fn mcp_servers(value: &Value, plugin: bool) -> Result<&Map<String, Value>, String> {
    let Some(top) = value.as_object() else {
        return Err("must be a JSON object".into());
    };
    match top.get("mcpServers") {
        Some(Value::Object(servers)) => Ok(servers),
        Some(_) => Err("mcpServers must be an object".into()),
        None if plugin => Ok(top),
        None => Err("must have an mcpServers object".into()),
    }
}

/// The hosts of an MCP server table: every server with a `url`. A server
/// that is HTTP by its `type` must have one, and every URL must read as
/// one host.
pub(crate) fn mcp_hosts(servers: &Map<String, Value>) -> Result<Vec<HostPattern>, String> {
    let mut hosts = Vec::new();
    for (name, server) in servers {
        let Some(server) = server.as_object() else {
            return Err(format!("server {name:?} must be an object"));
        };
        match server.get("url") {
            Some(Value::String(url)) => {
                hosts.push(url_host(url).ok_or_else(|| {
                    format!("server {name:?}: cannot tell which host {url:?} reaches")
                })?);
            }
            Some(_) => return Err(format!("server {name:?}: url must be a string")),
            None => {
                let remote = server
                    .get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| !t.eq_ignore_ascii_case("stdio"));
                if remote {
                    return Err(format!("server {name:?} is remote but has no url"));
                }
            }
        }
    }
    Ok(hosts)
}

/// The channel table of `channels.json`.
pub(crate) fn channels(value: &Value) -> Result<&Map<String, Value>, String> {
    match value.as_object().and_then(|top| top.get("channels")) {
        Some(Value::Object(channels)) => Ok(channels),
        _ => Err("must be an object with a channels object".into()),
    }
}

/// The default [`ChannelHosts`] until T11 publishes LISA's channel table:
/// the hosts of every URL in a channel's configuration. A channel with no
/// URL is refused rather than counted as reaching nothing: a new channel
/// must show up as new egress (T08 §4.2), and T02 lets a Ring 2 change
/// with none through unasked.
#[derive(Debug, Clone, Copy, Default)]
pub struct ChannelUrls;

impl ChannelHosts for ChannelUrls {
    fn hosts(&self, name: &str, config: &Value) -> Result<Vec<HostPattern>, String> {
        let mut hosts = Vec::new();
        let mut stack = vec![config];
        while let Some(value) = stack.pop() {
            match value {
                Value::String(text) if looks_like_url(text) => {
                    hosts.push(url_host(text).ok_or_else(|| {
                        format!("channel {name:?}: cannot tell which host {text:?} reaches")
                    })?);
                }
                Value::Array(items) => stack.extend(items),
                Value::Object(map) => stack.extend(map.values()),
                _ => {}
            }
        }
        if hosts.is_empty() {
            return Err(format!(
                "channel {name:?} names no URL, so the hosts it reaches are unknown"
            ));
        }
        Ok(hosts)
    }
}

/// A generation's model files, read from `tree`. A file that is not UTF-8
/// reads as absent here; V5 refuses it on the side that changes.
pub(crate) struct ModelsOwned {
    pub providers: Option<String>,
    pub routes: Option<String>,
}

impl ModelsOwned {
    pub(crate) fn of(tree: &Tree<'_>) -> Result<Self, ChangeError> {
        let text = |path| -> Result<Option<String>, ChangeError> {
            Ok(tree
                .read(Domain::Andromeda, path)?
                .and_then(|b| String::from_utf8(b).ok()))
        };
        Ok(Self {
            providers: text("models/providers.toml")?,
            routes: text("models/routes.toml")?,
        })
    }

    pub(crate) fn text(&self) -> ModelsText<'_> {
        ModelsText {
            providers: self.providers.as_deref(),
            routes: self.routes.as_deref(),
        }
    }
}

/// Every host the tree's manifests declare: provider upstreams, channels,
/// tools' `requires.network` and `mcp_http` servers, and HTTP MCP servers
/// in `mcp.json` and plugins' `.mcp.json`. A manifest that does not parse
/// contributes nothing (fewer hosts is the closed side); V5 refuses such a
/// manifest in a change.
pub(crate) fn tree_hosts(
    tree: &Tree<'_>,
    models: &dyn ModelRegistry,
    channel_hosts: &dyn ChannelHosts,
) -> Result<Vec<HostPattern>, ChangeError> {
    let mut hosts = Vec::new();
    let files = ModelsOwned::of(tree)?;
    if (files.providers.is_some() || files.routes.is_some())
        && let Ok(facts) = models.compile(files.text())
    {
        hosts.extend(facts.hosts);
    }
    for (name, manifest) in tools(tree)? {
        if let Ok(manifest) = ToolManifest::parse(&name, &manifest) {
            hosts.extend(manifest.facts().adds_egress);
        }
    }
    if let Some(value) = json(tree, "channels.json")?
        && let Ok(table) = channels(&value)
    {
        for (name, config) in table {
            if let Ok(found) = channel_hosts.hosts(name, config) {
                hosts.extend(found);
            }
        }
    }
    for path in mcp_files(tree) {
        if let Some(value) = json(tree, &path)?
            && let Ok(servers) = mcp_servers(&value, path != "mcp.json")
            && let Ok(found) = mcp_hosts(servers)
        {
            hosts.extend(found);
        }
    }
    Ok(normalized(hosts))
}

/// Every `tools/<name>/tool.toml` of the tree with its text (lossy: a
/// manifest that is not UTF-8 will not parse).
pub(crate) fn tools(tree: &Tree<'_>) -> Result<Vec<(String, String)>, ChangeError> {
    let mut out = Vec::new();
    let paths: Vec<String> = tree
        .under(Domain::Andromeda, "tools/")
        .filter(|p| {
            let parts: Vec<&str> = p.split('/').collect();
            parts.len() == 3 && parts[2] == "tool.toml"
        })
        .map(str::to_owned)
        .collect();
    for path in paths {
        let name = path.split('/').nth(1).unwrap_or_default().to_owned();
        let bytes = tree.read(Domain::Andromeda, &path)?.unwrap_or_default();
        out.push((name, String::from_utf8_lossy(&bytes).into_owned()));
    }
    Ok(out)
}

/// `mcp.json` and every plugin's `.mcp.json` in the LISA domain.
pub(crate) fn mcp_files(tree: &Tree<'_>) -> Vec<String> {
    let mut out: Vec<String> = tree
        .under(Domain::Lisa, "plugins/")
        .filter(|p| {
            let parts: Vec<&str> = p.split('/').collect();
            parts.len() == 3 && parts[2] == ".mcp.json"
        })
        .map(str::to_owned)
        .collect();
    if tree.contains(Domain::Lisa, "mcp.json") {
        out.insert(0, "mcp.json".to_owned());
    }
    out
}

/// A LISA-domain JSON file, `None` when absent or not JSON.
pub(crate) fn json(tree: &Tree<'_>, path: &str) -> Result<Option<Value>, ChangeError> {
    Ok(tree
        .read(Domain::Lisa, path)?
        .and_then(|b| serde_json::from_slice(&b).ok()))
}

#[cfg(test)]
mod tests {
    use super::{added, url_host};
    use andromeda_core::HostPattern;

    #[test]
    fn urls_read_one_host_or_none() {
        let host = |u: &str| url_host(u).map(|h| super::host_text(&h));
        assert_eq!(
            host("https://API.Example.com/v1").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            host("HTTPS://example.com:8443?x").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            host("wss://[2001:db8::1]:443/").as_deref(),
            Some("2001:db8::1")
        );
        for refused in [
            "https://good.com@evil.com/",
            "https://good.com\\@evil.com/",
            "https://evil.co\nm/",
            "https://evil%2ecom/",
            "https:evil.com",
            "ftp://example.com/",
            "https://example.com:99999/",
            "https://example.com:/",
            "https:///x",
            "https://[::1]x/",
            "https://127.1/",
            "https://exämple.com/",
            "https://example.com:+443/",
            "https://exa\tmple.com/",
            "https://exa\u{7f}mple.com/",
            "https://user:pass@example.com/",
            " https://example.com/",
        ] {
            assert_eq!(host(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_suffix_covers_what_lies_under_it_and_nothing_else() {
        let p = |s: &str| {
            if s.starts_with('.') {
                HostPattern::suffix(s).unwrap()
            } else {
                HostPattern::exact(s).unwrap()
            }
        };
        let old = [p(".example.com"), p("api.test.org")];
        let new = [
            p("a.example.com"),
            p(".b.example.com"),
            p("example.com"),
            p("api.test.org"),
            p(".test.org"),
            p("other.net"),
        ];
        assert_eq!(added(&old, &new), [".test.org", "example.com", "other.net"]);
    }
}
