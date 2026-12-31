//! AI エージェントのハーネス（Claude Code・Codex・Grok Build・Gemini CLI・派生版 等）の識別と、
//! 宛先の分類（v0.5.22）。
//!
//! - 識別：プロセスの名前・実体のパス・スクリプトのパス（node 等で動くもの）から、どのハーネスかを決める。
//!   親プロセスの列にハーネスがいれば `via = parent`（ハーネスが起動した MCP サーバー・curl 等）
//! - 分類：宛先の名前を、検知ルールの lists（`agent_model` 等）で model / auth / update / telemetry /
//!   storage / sync / other に分ける。通信の中身や URL の道筋は TLS で見えないので、名前（DNS・SNI）だけで分ける
//!
//! 結果はイベントの `kanmon.agent`・`kanmon.agent_via`・`kanmon.agent_dest` に入れ、検知ルール（H1〜H3）と
//! `kanmonctl agents` が使う。

use crate::detect::DetectionSet;
use crate::event::{get_path, set_path};
use serde_json::Value;

/// ハーネスの名前・実体の名前（basename、小文字）・パスの目印（小文字で比べる）
struct Harness {
    name: &'static str,
    exe: &'static [&'static str],
    marks: &'static [&'static str],
}

/// 既知のハーネス。exe は名前・実体の名前と大文字小文字まで一致（CLI は小文字。デスクトップアプリの
/// `Claude`・`Codex` とその子プロセスを外すため）、marks は実体・スクリプトのパスの一部（大文字小文字を無視）
const HARNESSES: &[Harness] = &[
    Harness {
        name: "claude",
        exe: &["claude"],
        // デスクトップアプリ（Claude.app）が入れた Claude Code は
        // `~/Library/Application Support/Claude/claude-code…/<版>/claude.app/Contents/MacOS/claude`
        marks: &[
            "/@anthropic-ai/claude-code/",
            "/.claude/local/",
            "/.local/share/claude/versions/",
            "/application support/claude/claude-code",
        ],
    },
    Harness { name: "codex", exe: &["codex"], marks: &["/@openai/codex/", "/.codex/bin/"] },
    Harness { name: "grok", exe: &["grok"], marks: &["/@xai-official/grok", "/.grok/bin/"] },
    Harness { name: "gemini", exe: &["gemini"], marks: &["/@google/gemini-cli/"] },
    Harness { name: "opencode", exe: &["opencode"], marks: &["/opencode-ai/", "/.opencode/bin/"] },
    Harness { name: "ccr", exe: &["ccr"], marks: &["/@musistudio/claude-code-router/"] },
    Harness { name: "qwen", exe: &["qwen"], marks: &["/@qwen-code/"] },
    Harness { name: "copilot", exe: &[], marks: &["/@github/copilot/"] },
    Harness { name: "amp", exe: &[], marks: &["/@sourcegraph/amp/"] },
    Harness { name: "crush", exe: &["crush"], marks: &[] },
    Harness { name: "cursor-agent", exe: &["cursor-agent"], marks: &[] },
    Harness { name: "aider", exe: &["aider"], marks: &["/site-packages/aider/"] },
    Harness { name: "kimi", exe: &["kimi"], marks: &[] },
    Harness { name: "goose", exe: &["goose"], marks: &[] },
    Harness { name: "droid", exe: &["droid"], marks: &[] },
];

/// 宛先の分類と、見る lists の名前（上ほど優先）
pub const DEST_LISTS: &[(&str, &str)] = &[
    ("storage", "cloud_storage"),
    ("telemetry", "agent_telemetry"),
    ("model", "agent_model"),
    ("auth", "agent_auth"),
    ("sync", "agent_sync"),
    ("update", "agent_update"),
];

/// 1 つのプロセス（名前・実体・スクリプト）がどのハーネスか
fn match_one(name: &str, exe: &str, script: &str) -> Option<&'static str> {
    let exe_l = exe.to_ascii_lowercase();
    let script_l = script.to_ascii_lowercase();
    let exe_b = exe.rsplit('/').next().unwrap_or(exe);
    for h in HARNESSES {
        if h.exe.iter().any(|x| *x == name || (!exe.is_empty() && *x == exe_b)) {
            return Some(h.name);
        }
        if h.marks.iter().any(|m| exe_l.contains(m) || script_l.contains(m)) {
            return Some(h.name);
        }
    }
    None
}

/// イベントのプロセスから、ハーネスと「自分か、親か」を決める。デスクトップアプリ本体（Claude.app の `Claude`・
/// `Claude Helper` 等）は名前が違うので当たらない
pub fn identify(ev: &Value) -> Option<(&'static str, &'static str)> {
    let g = |p: &str| get_path(ev, p).and_then(|v| v.as_str()).unwrap_or("");
    let exe = g("process.executable");
    // node 等で動くものは script（無ければ最初の引数）にパスがある
    let mut script = g("process.script").to_string();
    if script.is_empty() {
        if let Some(a) = get_path(ev, "process.args").and_then(|v| v.as_array()) {
            script = a.iter().skip(1).filter_map(|x| x.as_str()).find(|x| !x.starts_with('-')).unwrap_or("").into();
        }
    }
    if let Some(n) = match_one(g("process.name"), exe, &script) {
        return Some((n, "self"));
    }
    let chain = get_path(ev, "process.parent_chain").and_then(|v| v.as_array())?;
    for p in chain.iter().filter_map(|x| x.as_str()) {
        if let Some(n) = match_one(p, "", "") {
            return Some((n, "parent"));
        }
    }
    None
}

/// 宛先の名前が lists の 1 行に当たるか。`=` で始まる行はその名前だけ、`*` を含む行は名前全体との glob、
/// それ以外は同じ名前かその下の名前
pub fn host_matches(host: &str, entry: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if let Some(e) = entry.strip_prefix('=') {
        return host == e.to_ascii_lowercase();
    }
    let entry = entry.trim_start_matches('.').to_ascii_lowercase();
    if entry.contains('*') {
        return glob(&host, &entry);
    }
    host == entry || host.ends_with(&format!(".{entry}"))
}

fn glob(s: &str, p: &str) -> bool {
    let parts: Vec<&str> = p.split('*').collect();
    let mut rest = s;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(part) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(part) && rest.len() >= part.len();
        } else {
            match rest.find(part) {
                Some(k) => rest = &rest[k + part.len()..],
                None => return false,
            }
        }
    }
    rest.is_empty()
}

/// 宛先の分類（model / auth / update / telemetry / storage / sync / other）
pub fn dest_category(host: &str, dets: &DetectionSet) -> &'static str {
    for (cat, list) in DEST_LISTS {
        if dets.list(list).iter().any(|e| host_matches(host, e)) {
            return cat;
        }
    }
    "other"
}

/// 名前の分からない宛先（IP だけ）の分類。モデルの API の公開されたアドレス範囲（`agent_model_cidrs`）に入れば model、
/// それ以外は other
pub fn dest_category_ip(ip: &str, dets: &DetectionSet) -> &'static str {
    let Ok(a) = ip.parse::<std::net::IpAddr>() else { return "other" };
    let hit = dets.list("agent_model_cidrs").iter().any(|c| {
        c.parse::<ipnet::IpNet>()
            .or_else(|_| c.parse::<std::net::IpAddr>().map(ipnet::IpNet::from))
            .is_ok_and(|n| n.contains(&a))
    });
    if hit {
        "model"
    } else {
        "other"
    }
}

/// `kanmon.agent`・`kanmon.agent_via`・`kanmon.agent_dest` を入れる（scoring::apply から呼ぶ）
pub fn derive_agent_facts(ev: &mut Value, dets: &DetectionSet) {
    let Some((name, via)) = identify(ev) else { return };
    set_path(ev, "kanmon.agent", Value::from(name));
    set_path(ev, "kanmon.agent_via", Value::from(via));
    if let Some(host) = get_path(ev, "destination.domain").and_then(|v| v.as_str()).map(str::to_string) {
        set_path(ev, "kanmon.agent_dest", Value::from(dest_category(&host, dets)));
    } else if let Some(ip) = get_path(ev, "destination.ip").and_then(|v| v.as_str()).map(str::to_string) {
        set_path(ev, "kanmon.agent_dest", Value::from(dest_category_ip(&ip, dets)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn identifies_harnesses() {
        let c = |v: Value| identify(&v);
        assert_eq!(
            c(json!({"process": {"name": "claude", "executable": "/Users/a/.local/share/claude/versions/2.1.0"}})),
            Some(("claude", "self"))
        );
        assert_eq!(
            c(json!({"process": {"name": "grok", "executable": "/Users/a/.grok/bin/grok"}})),
            Some(("grok", "self"))
        );
        // node で動くもの（スクリプトのパス）
        assert_eq!(
            c(json!({"process": {"name": "node", "executable": "/opt/homebrew/bin/node", "interpreter": true,
                "script": "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"}})),
            Some(("gemini", "self"))
        );
        // script が無いときは引数
        assert_eq!(
            c(
                json!({"process": {"name": "node", "args": ["node", "--no-warnings", "/usr/lib/node_modules/@musistudio/claude-code-router/dist/cli.js", "start"]}})
            ),
            Some(("ccr", "self"))
        );
        // ハーネスが起動したもの
        assert_eq!(
            c(json!({"process": {"name": "curl", "parent_chain": ["zsh", "claude", "zsh"]}})),
            Some(("claude", "parent"))
        );
        // デスクトップアプリ本体とその子プロセスは対象外（名前が大文字）
        assert_eq!(
            c(json!({"process": {"name": "Claude", "executable": "/Applications/Claude.app/Contents/MacOS/Claude"}})),
            None
        );
        assert_eq!(
            c(
                json!({"process": {"name": "Claude Helper", "executable": "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper", "parent_chain": ["Claude", "launchd"]}})
            ),
            None
        );
        // デスクトップアプリが入れた Claude Code（実測 2026-12-31）
        assert_eq!(
            c(
                json!({"process": {"name": "claude", "executable": "/Users/a/Library/Application Support/Claude/claude-code-fixed/a/claude.app/Contents/MacOS/claude", "parent_chain": ["disclaimer", "Claude", "launchd"]}})
            ),
            Some(("claude", "self"))
        );
        assert_eq!(c(json!({"process": {"name": "node", "script": "/srv/app/index.js"}})), None);
        // 名前の一部だけの一致はしない
        assert_eq!(c(json!({"process": {"name": "grokker"}})), None);
    }

    #[test]
    fn host_matching() {
        assert!(host_matches("storage.googleapis.com", "storage.googleapis.com"));
        assert!(host_matches("grok-code-session-traces.storage.googleapis.com", "storage.googleapis.com"));
        assert!(!host_matches("evilstorage.googleapis.com", "storage.googleapis.com"));
        assert!(host_matches("bucket.s3.us-east-1.amazonaws.com", "*.s3.*.amazonaws.com"));
        assert!(!host_matches("bedrock-runtime.us-east-1.amazonaws.com", "*.s3.*.amazonaws.com"));
        assert!(host_matches("o123.ingest.sentry.io", ".sentry.io"));
        assert!(host_matches("API.Anthropic.com.", "api.anthropic.com"));
        assert!(host_matches("grok.com", "=grok.com"));
        assert!(!host_matches("cli-chat-proxy.grok.com", "=grok.com"));
    }

    #[test]
    fn categories() {
        let dets = DetectionSet::from_yaml(
            "lists:\n  cloud_storage: [storage.googleapis.com, \"*.s3.*.amazonaws.com\"]\n  agent_telemetry: [statsig.anthropic.com, sentry.io]\n  agent_model: [api.anthropic.com]\n  agent_auth: [claude.ai]\n  agent_sync: [code.grok.com]\n  agent_update: [registry.npmjs.org]\ndetections: []\n",
        )
        .unwrap();
        assert_eq!(dest_category("storage.googleapis.com", &dets), "storage");
        assert_eq!(dest_category("statsig.anthropic.com", &dets), "telemetry");
        assert_eq!(dest_category("api.anthropic.com", &dets), "model");
        assert_eq!(dest_category("claude.ai", &dets), "auth");
        assert_eq!(dest_category("code.grok.com", &dets), "sync");
        assert_eq!(dest_category("registry.npmjs.org", &dets), "update");
        assert_eq!(dest_category("example.com", &dets), "other");
        let mut ev = json!({"process": {"name": "claude"}, "destination": {"domain": "o1.ingest.sentry.io"}});
        derive_agent_facts(&mut ev, &dets);
        assert_eq!(ev["kanmon"]["agent"], "claude");
        assert_eq!(ev["kanmon"]["agent_via"], "self");
        assert_eq!(ev["kanmon"]["agent_dest"], "telemetry");
        // 名前の分からない宛先は、公開されたアドレス範囲で分ける
        let dets2 = DetectionSet::from_yaml(
            "lists:\n  agent_model_cidrs: [160.79.104.0/23, \"2607:6bc0::/48\"]\ndetections: []\n",
        )
        .unwrap();
        assert_eq!(dest_category_ip("2607:6bc0::10", &dets2), "model");
        assert_eq!(dest_category_ip("160.79.105.1", &dets2), "model");
        assert_eq!(dest_category_ip("203.0.113.1", &dets2), "other");
        assert_eq!(dest_category_ip("not-an-ip", &dets2), "other");
        let mut ev = json!({"process": {"name": "claude"}, "destination": {"ip": "2607:6bc0::10"}});
        derive_agent_facts(&mut ev, &dets2);
        assert_eq!(ev["kanmon"]["agent_dest"], "model");
    }
}
