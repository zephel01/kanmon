//! ローカル LLM のモデルの検査（v0.5.11）の、OS に依らない部分。
//!
//! kanmond はモデルの置き場を見張り、新しい GGUF・Ollama のモデルが増えて書き込みが落ち着いたら、
//! ファイルの持ち主のユーザーで hf-model-audit（別のツール）を呼ぶ。ここには次を置く（純関数）。
//! - hf-model-audit の JSON の読み取り（外から来る値として形を確かめる）
//! - パスの分類（Hugging Face のキャッシュ・Ollama・LM Studio・llama.cpp）とリポジトリ名の取り出し
//! - Ollama のマニフェストから、モデル本体の層（GGUF）の digest を取る
//! - ダウンロード中の名前の除外、書き込みが落ち着いたかの判定

use anyhow::{anyhow, bail, Result};
use serde_json::Value;

/// hf-model-audit の出力の上限
pub const REPORT_MAX: usize = 1 << 20;

/// 検査の 1 件の所見
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub severity: String,
    pub check: String,
    pub title: String,
    pub target: String,
}

/// hf-model-audit のレポート 1 件
#[derive(Debug, Clone, PartialEq)]
pub struct Report {
    pub command: String,
    pub target: String,
    /// CRITICAL / WARN / OK
    pub verdict: String,
    pub findings: Vec<Finding>,
}

const SEVERITIES: &[&str] = &["CRITICAL", "WARN", "OK", "INFO"];

fn severity_rank(s: &str) -> u8 {
    match s {
        "CRITICAL" => 3,
        "WARN" => 2,
        "OK" => 1,
        _ => 0,
    }
}

fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn valid_check_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_'))
}

fn parse_one(v: &Value) -> Result<Report> {
    let text = |k: &str, max: usize| v.get(k).and_then(Value::as_str).map(|s| clean(s, max)).unwrap_or_default();
    let verdict = text("verdict", 16);
    if !["CRITICAL", "WARN", "OK"].contains(&verdict.as_str()) {
        bail!("verdict が読めません");
    }
    let arr = v.get("findings").and_then(Value::as_array).ok_or_else(|| anyhow!("findings がありません"))?;
    let mut findings = vec![];
    for f in arr.iter().take(500) {
        let sev = f.get("severity").and_then(Value::as_str).unwrap_or("");
        let check = f.get("check").and_then(Value::as_str).unwrap_or("");
        if !SEVERITIES.contains(&sev) || !valid_check_id(check) {
            continue;
        }
        findings.push(Finding {
            severity: sev.to_string(),
            check: check.to_string(),
            title: f.get("title").and_then(Value::as_str).map(|s| clean(s, 200)).unwrap_or_default(),
            target: f.get("target").and_then(Value::as_str).map(|s| clean(s, 300)).unwrap_or_default(),
        });
    }
    Ok(Report { command: text("command", 32), target: text("target", 1000), verdict, findings })
}

/// hf-model-audit の `--json` の出力を読む。対象が複数なら配列（`scan-dir` 等）
pub fn parse_reports(text: &str) -> Result<Vec<Report>> {
    if text.len() > REPORT_MAX {
        bail!("出力が大きすぎます");
    }
    let v: Value = serde_json::from_str(text.trim())?;
    match &v {
        Value::Array(a) => a.iter().take(1000).map(parse_one).collect(),
        Value::Object(_) => Ok(vec![parse_one(&v)?]),
        _ => bail!("形が違います"),
    }
}

/// `host` のレポートから、Ollama のテンプレート・既知の悪性モデルの所見だけを残す
/// （`host` はほかの検査もするので、モデル以外の所見は kanmon では使わない）
pub fn ollama_only(mut r: Report) -> Report {
    r.findings.retain(|f| f.check.starts_with("host.ollama"));
    r.verdict = r
        .findings
        .iter()
        .map(|f| f.severity.as_str())
        .max_by_key(|s| severity_rank(s))
        .filter(|s| severity_rank(s) >= 2)
        .unwrap_or("OK")
        .to_string();
    r
}

/// 重い順の所見（WARN 以上）
pub fn notable(r: &Report) -> Vec<&Finding> {
    let mut v: Vec<&Finding> = r.findings.iter().filter(|f| severity_rank(&f.severity) >= 2).collect();
    v.sort_by_key(|f| std::cmp::Reverse(severity_rank(&f.severity)));
    v
}

/// 重い所見が「読めない」だけか（中身が怪しいのではなく、権限などで調べられなかった）
pub fn unreadable_only(r: &Report) -> bool {
    let n = notable(r);
    !n.is_empty() && n.iter().all(|f| f.check == "gguf.io_error")
}

/// モデルの置き場の種類
#[derive(Debug, Clone, PartialEq)]
pub struct Place {
    /// hf_cache / ollama / lmstudio / llamacpp / custom
    pub source: &'static str,
    /// Hugging Face の owner/name（分かるとき）
    pub repo: Option<String>,
}

/// パスから置き場の種類とリポジトリ名を取る
pub fn classify(path: &str) -> Place {
    if let Some(i) = path.find("/models--") {
        let rest = &path[i + "/models--".len()..];
        let dir = rest.split('/').next().unwrap_or("");
        let repo = dir.split_once("--").map(|(o, n)| format!("{o}/{n}")).filter(|r| !r.contains(".."));
        if path.contains("/hub/") || path.contains("/huggingface/") {
            return Place { source: "hf_cache", repo };
        }
    }
    if path.contains("/.ollama/models/") {
        return Place { source: "ollama", repo: None };
    }
    if path.contains("/.lmstudio/models/") || path.contains("/lm-studio/models/") {
        // LM Studio は models/<owner>/<name>/<file>.gguf
        let after = path.split("/models/").nth(1).unwrap_or("");
        let parts: Vec<&str> = after.split('/').collect();
        let repo = (parts.len() >= 3).then(|| format!("{}/{}", parts[0], parts[1]));
        return Place { source: "lmstudio", repo };
    }
    if path.contains("/llama.cpp/") {
        return Place { source: "llamacpp", repo: None };
    }
    Place { source: "custom", repo: None }
}

/// ダウンロード中・作業中の名前（検査しない）
pub fn is_partial(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [".incomplete", "-partial", ".partial", ".downloading", ".part", ".tmp", ".lock"].iter().any(|s| n.ends_with(s))
        || n.contains("-partial-")
}

/// 書き込みが落ち着いたか：前回と大きさ・更新時刻が同じで、最後の更新から `settle_s` 秒たった
pub fn settled(prev: Option<(u64, i64)>, cur: (u64, i64), now: i64, settle_s: i64) -> bool {
    prev == Some(cur) && now - cur.1 >= settle_s
}

/// Ollama のマニフェスト（JSON）から、モデル本体（GGUF）の層の digest（`sha256:…`）を取る
pub fn ollama_model_layers(manifest: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(manifest) else { return vec![] };
    v.get("layers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|l| l.get("mediaType").and_then(Value::as_str) == Some("application/vnd.ollama.image.model"))
        .filter_map(|l| l.get("digest").and_then(Value::as_str))
        .filter(|d| {
            d.strip_prefix("sha256:").is_some_and(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        })
        .map(str::to_string)
        .collect()
}

/// digest（`sha256:…`）から blob のファイル名（`sha256-…`）
pub fn ollama_blob_name(digest: &str) -> String {
    digest.replacen(':', "-", 1)
}

/// マニフェストのパス（`…/manifests/registry.ollama.ai/library/llama3/latest`）からモデル名（`llama3:latest`）
pub fn ollama_model_name(rel: &str) -> String {
    let parts: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        [.., "library", name, tag] => format!("{name}:{tag}"),
        [.., ns, name, tag] => format!("{ns}/{name}:{tag}"),
        _ => rel.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports() {
        let one = r#"{"command":"gguf","target":"/m/x.gguf","verdict":"CRITICAL","findings":[
            {"severity":"CRITICAL","check":"gguf.trailing.payload","title":"末尾に実行ファイル\u0007","detail":"","evidence":[],"target":""},
            {"severity":"INFO","check":"gguf.summary","title":"v3","detail":"","evidence":[],"target":""},
            {"severity":"WARN","check":"Bad ID!","title":"x"},
            {"severity":"WARN","check":"gguf.template.suspicious","title":"要確認"}],"extra":{}}"#;
        let r = parse_reports(one).unwrap();
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].verdict, "CRITICAL");
        assert_eq!(r[0].findings.len(), 3);
        assert_eq!(r[0].findings[0].title, "末尾に実行ファイル");
        let n: Vec<&str> = notable(&r[0]).iter().map(|f| f.check.as_str()).collect();
        assert_eq!(n, vec!["gguf.trailing.payload", "gguf.template.suspicious"]);
        assert!(!unreadable_only(&r[0]));
        let io = parse_reports(
            r#"{"verdict":"WARN","findings":[{"severity":"WARN","check":"gguf.io_error","title":"読めない"}]}"#,
        )
        .unwrap();
        assert!(unreadable_only(&io[0]));
        let arr = format!("[{one},{one}]");
        assert_eq!(parse_reports(&arr).unwrap().len(), 2);
        assert!(parse_reports(r#"{"verdict":"MAYBE","findings":[]}"#).is_err());
        assert!(parse_reports(r#"{"verdict":"OK"}"#).is_err());
        assert!(parse_reports("not json").is_err());
        assert!(parse_reports(&" ".repeat(REPORT_MAX + 1)).is_err());
    }

    #[test]
    fn host_report_keeps_ollama() {
        let h = r#"{"command":"host","target":"mac","verdict":"WARN","findings":[
            {"severity":"WARN","check":"host.agent_autoapprove","title":"自動承認"},
            {"severity":"OK","check":"host.clean","title":"なし"}]}"#;
        let r = ollama_only(parse_reports(h).unwrap().remove(0));
        assert_eq!((r.verdict.as_str(), r.findings.len()), ("OK", 0));
        let h2 = r#"{"command":"host","target":"mac","verdict":"CRITICAL","findings":[
            {"severity":"CRITICAL","check":"host.cron","title":"cron"},
            {"severity":"WARN","check":"host.ollama_template","title":"テンプレート"}]}"#;
        let r = ollama_only(parse_reports(h2).unwrap().remove(0));
        assert_eq!((r.verdict.as_str(), r.findings.len()), ("WARN", 1));
    }

    #[test]
    fn places() {
        let p = classify("/Users/u/.cache/huggingface/hub/models--Qwen--Qwen3-8B-GGUF/snapshots/abc/q4.gguf");
        assert_eq!(p, Place { source: "hf_cache", repo: Some("Qwen/Qwen3-8B-GGUF".into()) });
        assert_eq!(classify("/Users/u/.ollama/models/blobs/sha256-ab").source, "ollama");
        let l = classify("/Users/u/.lmstudio/models/lmstudio-community/Qwen3-GGUF/q4.gguf");
        assert_eq!(l, Place { source: "lmstudio", repo: Some("lmstudio-community/Qwen3-GGUF".into()) });
        assert_eq!(classify("/Users/u/Library/Caches/llama.cpp/x.gguf").source, "llamacpp");
        assert_eq!(classify("/data/models/x.gguf").source, "custom");
    }

    #[test]
    fn partial_and_settled() {
        assert!(is_partial("abc.incomplete"));
        assert!(is_partial("sha256-ab-partial-0"));
        assert!(is_partial("q4.gguf.downloading"));
        assert!(!is_partial("q4_k_m.gguf"));
        assert!(settled(Some((10, 100)), (10, 100), 300, 120));
        assert!(!settled(Some((10, 100)), (10, 100), 150, 120));
        assert!(!settled(Some((9, 100)), (10, 100), 300, 120));
        assert!(!settled(None, (10, 100), 300, 120));
    }

    #[test]
    fn ollama() {
        let h = "a".repeat(64);
        let m = format!(
            r#"{{"layers":[{{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:{h}"}},
               {{"mediaType":"application/vnd.ollama.image.template","digest":"sha256:{h}"}},
               {{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:../../etc"}}]}}"#
        );
        assert_eq!(ollama_model_layers(&m), vec![format!("sha256:{h}")]);
        assert_eq!(ollama_blob_name(&format!("sha256:{h}")), format!("sha256-{h}"));
        assert!(ollama_model_layers("{").is_empty());
        assert_eq!(ollama_model_name("registry.ollama.ai/library/llama3/latest"), "llama3:latest");
        assert_eq!(ollama_model_name("hf.co/bartowski/Qwen-GGUF/Q4_K_M"), "bartowski/Qwen-GGUF:Q4_K_M");
    }
}
