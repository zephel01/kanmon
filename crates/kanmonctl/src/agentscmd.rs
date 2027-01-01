//! `kanmonctl agents`：AI エージェントのハーネスごとに、つないだ宛先を分類（モデル・テレメトリ・ストレージ 等）して、
//! 回数と送った量を出す（v0.5.22）。
//!
//! events.jsonl（切り替え済みのものを含む）の connect と bytes_report を読む。古いイベント（kanmon.agent が無い）も、
//! その場でハーネスを識別し、宛先を検知ルールの lists で分類するので、導入前のログでも見られる。
//! テレメトリをオフにした前と後を `--since`・`--until` で比べる使い方を想定している。

use anyhow::{Context, Result};
use chrono::{DateTime, FixedOffset, Local, Utc};
use kanmon_core::agent::{dest_category, dest_category_ip, identify};
use kanmon_core::detect::DetectionSet;
use kanmon_core::event::get_path;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::BufRead;
use std::path::Path;

/// 分類の表示の順と見出し
const CATS: &[(&str, &str)] = &[
    ("storage", "ストレージ（上げる先）"),
    ("telemetry", "テレメトリ"),
    ("sync", "同期・共有"),
    ("other", "その他（分類にない宛先）"),
    ("model", "モデル"),
    ("auth", "ログイン"),
    ("update", "更新・配布"),
];

#[derive(Default)]
pub struct Row {
    pub conns: u64,
    pub out: u64,
    pub last: Option<DateTime<FixedOffset>>,
    /// 子プロセス（ハーネスが起動したもの）からの分
    pub via_parent: u64,
    /// CNAME の向き先（最後に見たもの。v0.5.24）
    pub cname: Option<String>,
}

/// `--apps` で数える AI のデスクトップアプリ（`<名前>.app/Contents/` の名前。大文字小文字まで一致）
const AI_APPS: &[&str] = &["Claude", "ChatGPT", "Codex", "Cursor", "Perplexity", "Gemini", "Copilot"];

/// デスクトップアプリの名前（`/Applications/Claude.app/Contents/...` → `Claude（アプリ）`）。AI_APPS にあるものだけ
pub fn app_of(v: &Value) -> Option<String> {
    let exe = get_path(v, "process.executable").and_then(|x| x.as_str())?;
    let i = exe.find(".app/Contents/")?;
    let name = exe[..i].rsplit('/').next()?;
    AI_APPS.contains(&name).then(|| format!("{name}（アプリ）"))
}

/// ハーネス → 分類 → 宛先 → 集計
pub type Table = BTreeMap<String, BTreeMap<&'static str, BTreeMap<String, Row>>>;

/// 1 件のイベントを集計に足す。対象外なら false
pub fn add(t: &mut Table, v: &Value, dets: &DetectionSet, only: Option<&str>, apps: bool) -> bool {
    let kind = get_path(v, "network.kind").and_then(|x| x.as_str()).unwrap_or("");
    if kind != "connect" && kind != "bytes_report" {
        return false;
    }
    let (agent, via): (String, &str) = match identify(v) {
        Some((a, via)) => (a.to_string(), via),
        None if apps => match app_of(v) {
            Some(a) => (a, "self"),
            None => return false,
        },
        None => return false,
    };
    if only.is_some_and(|o| !agent.to_ascii_lowercase().starts_with(&o.to_ascii_lowercase())) {
        return false;
    }
    let host = get_path(v, "destination.domain")
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .or_else(|| get_path(v, "destination.ip").and_then(|x| x.as_str()).map(|ip| format!("{ip}（名前不明）")))
        .unwrap_or_else(|| "?".into());
    let cat = match host.strip_suffix("（名前不明）") {
        Some(ip) => dest_category_ip(ip, dets),
        None => dest_category(&host, dets),
    };
    let ts = get_path(v, "@timestamp").and_then(|x| x.as_str()).and_then(|x| DateTime::parse_from_rfc3339(x).ok());
    let r = t.entry(agent).or_default().entry(cat).or_default().entry(host).or_default();
    if let Some(c) =
        get_path(v, "destination.cname").and_then(|x| x.as_array()).and_then(|a| a.last()).and_then(|x| x.as_str())
    {
        r.cname = Some(c.to_string());
    }
    if kind == "connect" {
        r.conns += 1;
        if via == "parent" {
            r.via_parent += 1;
        }
    } else {
        r.out += get_path(v, "kanmon.bytes.out").and_then(|x| x.as_u64()).unwrap_or(0);
    }
    if ts > r.last {
        r.last = ts;
    }
    true
}

pub fn human(n: u64) -> String {
    const U: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut x = n as f64;
    let mut i = 0;
    while x >= 1024.0 && i < U.len() - 1 {
        x /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{x:.1} {}", U[i])
    }
}

/// 表を文字にする
pub fn render(t: &Table) -> String {
    let mut out = String::new();
    if t.is_empty() {
        out.push_str("AI エージェントのハーネスの通信は見つかりませんでした\n");
        return out;
    }
    for (agent, cats) in t {
        let conns: u64 = cats.values().flat_map(|m| m.values()).map(|r| r.conns).sum();
        let sent: u64 = cats.values().flat_map(|m| m.values()).map(|r| r.out).sum();
        out.push_str(&format!("━━ {agent}（接続 {conns} 回・送信 {}）\n", human(sent)));
        for (cat, title) in CATS {
            let Some(m) = cats.get(cat) else { continue };
            let mark = match *cat {
                "storage" => "  ⚠ ",
                "telemetry" | "sync" | "other" => "  △ ",
                _ => "    ",
            };
            out.push_str(&format!("{mark}{title}\n"));
            let mut rows: Vec<_> = m.iter().collect();
            rows.sort_by(|a, b| b.1.out.cmp(&a.1.out).then(b.1.conns.cmp(&a.1.conns)));
            for (host, r) in rows {
                let last =
                    r.last.map(|t| t.with_timezone(&Local).format("%m-%d %H:%M").to_string()).unwrap_or_default();
                let child = if r.via_parent > 0 {
                    format!("（うち子プロセス {}）", r.via_parent)
                } else {
                    String::new()
                };
                let cn = r.cname.as_ref().map(|c| format!(" → CNAME {c}")).unwrap_or_default();
                out.push_str(&format!(
                    "        {host}{cn}  接続 {}{child}・送信 {}・最後 {last}\n",
                    r.conns,
                    human(r.out)
                ));
            }
        }
        out.push('\n');
    }
    out.push_str("※ 送信は 10 分ごとに 1MB 以上送ったときだけ数えています（kanmond の送信量の報告）。\n");
    out.push_str("※ 見えるのは宛先の名前と量だけです。通信の中身や URL の道筋は見えません。\n");
    out
}

pub fn run(
    file: &Path,
    dets: &DetectionSet,
    since: DateTime<Utc>,
    until: Option<DateTime<Utc>>,
    only: Option<&str>,
    apps: bool,
) -> Result<()> {
    let since_day = since.with_timezone(&Local).date_naive();
    let paths = kanmon_core::rotate::files_since(file, since_day);
    if paths.is_empty() {
        anyhow::bail!("{} がありません", file.display());
    }
    let mut t = Table::new();
    for p in paths {
        let r = match kanmon_core::rotate::open_reader(&p) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut gz = p.clone().into_os_string();
                gz.push(".gz");
                match kanmon_core::rotate::open_reader(Path::new(&gz)) {
                    Ok(r) => r,
                    Err(_) => continue,
                }
            }
            Err(e) => return Err(e).with_context(|| format!("open {}", p.display())),
        };
        for line in r.lines() {
            let Ok(line) = line else { break };
            // 速さのため、ハーネスに関係しそうな行だけ JSON として読む
            if !line.contains("\"connect\"") && !line.contains("\"bytes_report\"") {
                continue;
            }
            let Ok(mut v) = serde_json::from_str::<Value>(&line) else { continue };
            kanmon_core::event::migrate_legacy(&mut v);
            let ts = get_path(&v, "@timestamp")
                .and_then(|x| x.as_str())
                .and_then(|x| DateTime::parse_from_rfc3339(x).ok())
                .map(|x| x.with_timezone(&Utc));
            let Some(ts) = ts else { continue };
            if ts < since || until.is_some_and(|u| ts >= u) {
                continue;
            }
            add(&mut t, &v, dets, only, apps);
        }
    }
    let until_s = until.map(|u| u.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string()).unwrap_or("今".into());
    println!("{} 〜 {}\n", since.with_timezone(&Local).format("%Y-%m-%d %H:%M"), until_s);
    print!("{}", render(&t));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dets() -> DetectionSet {
        DetectionSet::from_yaml(
            "lists:\n  cloud_storage: [storage.googleapis.com]\n  agent_telemetry: [statsig.anthropic.com]\n  agent_model: [api.anthropic.com]\ndetections: []\n",
        )
        .unwrap()
    }

    #[test]
    fn groups_by_agent_and_category() {
        let d = dets();
        let mut t = Table::new();
        let c = |dom: &str| {
            json!({"@timestamp": "2026-12-31T10:00:00+09:00", "network": {"kind": "connect"},
                "process": {"name": "claude"}, "destination": {"domain": dom}})
        };
        assert!(add(&mut t, &c("api.anthropic.com"), &d, None, false));
        assert!(add(&mut t, &c("api.anthropic.com"), &d, None, false));
        assert!(add(&mut t, &c("statsig.anthropic.com"), &d, None, false));
        let b = json!({"@timestamp": "2026-12-31T10:05:00+09:00", "network": {"kind": "bytes_report"},
            "process": {"name": "grok"}, "destination": {"domain": "x.storage.googleapis.com"},
            "kanmon": {"bytes": {"out": 31457280}}});
        assert!(add(&mut t, &b, &d, None, false));
        // ハーネス以外・connect と bytes_report 以外は数えない
        assert!(!add(&mut t, &json!({"network": {"kind": "connect"}, "process": {"name": "curl"}}), &d, None, false));
        assert!(!add(&mut t, &json!({"network": {"kind": "dns"}, "process": {"name": "claude"}}), &d, None, false));
        // 絞り込み
        assert!(!add(&mut t, &c("api.anthropic.com"), &d, Some("grok"), false));
        assert_eq!(t["claude"]["model"]["api.anthropic.com"].conns, 2);
        assert_eq!(t["claude"]["telemetry"]["statsig.anthropic.com"].conns, 1);
        assert_eq!(t["grok"]["storage"]["x.storage.googleapis.com"].out, 31457280);
        let s = render(&t);
        assert!(s.contains("━━ claude（接続 3 回・送信 0 B）"), "{s}");
        assert!(s.contains("⚠ ストレージ"), "{s}");
        assert!(s.contains("30.0 MB"), "{s}");
    }

    #[test]
    fn apps_and_cname() {
        let d = dets();
        let mut t = Table::new();
        let e = json!({"@timestamp": "2026-12-31T10:00:00+09:00", "network": {"kind": "connect"},
            "process": {"name": "Claude Helper", "executable": "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"},
            "destination": {"domain": "s-cdn.anthropic.com", "cname": ["b-0.hexagon-cdn.com"]}});
        // --apps が無ければ数えない
        assert!(!add(&mut t, &e, &d, None, false));
        assert!(add(&mut t, &e, &d, None, true));
        assert_eq!(t["Claude（アプリ）"]["other"]["s-cdn.anthropic.com"].cname.as_deref(), Some("b-0.hexagon-cdn.com"));
        assert!(render(&t).contains("s-cdn.anthropic.com → CNAME b-0.hexagon-cdn.com"));
        // AI 以外のアプリは数えない
        let c = json!({"network": {"kind": "connect"}, "process": {"name": "Google Chrome", "executable": "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}, "destination": {"domain": "x.example"}});
        assert!(!add(&mut t, &c, &d, None, true));
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human(512), "512 B");
        assert_eq!(human(1536), "1.5 KB");
        assert_eq!(human(5 << 30), "5.0 GB");
    }
}
