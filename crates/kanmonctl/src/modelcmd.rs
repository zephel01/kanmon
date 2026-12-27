//! `kanmonctl model`：ローカル LLM のモデルの検査（v0.5.11）。
//!
//! - `check <path | owner/name>`：hf-model-audit（別のツール）を自分のユーザーで呼ぶ。手元のファイルは `gguf`、
//!   Hugging Face のリポジトリは `repo`（入れる前の検査）。kanmon は検査の中身を持たない
//! - `list`：kanmond が調べたモデルと判定（イベントの記録から、ファイルごとに最新のもの）

use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// hf-model-audit を探す（PATH → ~/.local/bin → 共通の場所）
pub fn find_auditor() -> Option<PathBuf> {
    let mut c: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).map(|d| d.join("hf-model-audit")).collect())
        .unwrap_or_default();
    if let Some(h) = std::env::var_os("HOME") {
        c.push(PathBuf::from(h).join(".local/bin/hf-model-audit"));
    }
    for p in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
        c.push(Path::new(p).join("hf-model-audit"));
    }
    c.into_iter().find(|p| p.is_file())
}

/// `owner/name` の形か（Hugging Face のリポジトリ）
pub fn looks_like_repo(s: &str) -> bool {
    let s = s.strip_prefix("https://huggingface.co/").unwrap_or(s);
    let parts: Vec<&str> = s.trim_end_matches('/').split('/').collect();
    parts.len() == 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && !p.starts_with('.')
                && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        })
}

pub fn run_check(target: &str, json: bool) -> Result<i32> {
    let exe = find_auditor().context(
        "hf-model-audit が見つかりません（pipx install git+https://github.com/zephel01/hf-model-audit 等で入れてください）",
    )?;
    let mut args: Vec<&str> = vec![];
    if Path::new(target).exists() {
        args.extend(["gguf", target]);
    } else if looks_like_repo(target) {
        args.extend(["repo", target]);
    } else {
        bail!("ファイルのパスか、Hugging Face の owner/name を指定してください");
    }
    if json {
        args.push("--json");
    }
    let st = std::process::Command::new(&exe)
        .args(&args)
        .status()
        .with_context(|| format!("{} を起動できません", exe.display()))?;
    Ok(st.code().unwrap_or(3))
}

/// イベントの記録から、モデルの検査をファイルごとに最新の 1 件にまとめる
pub fn latest_models(text: &str) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v.pointer("/network/kind").and_then(Value::as_str) != Some("model") {
            continue;
        }
        if let Some(p) = v.pointer("/file/path").and_then(Value::as_str) {
            m.insert(p.to_string(), v);
        }
    }
    m
}

/// 記録のパスから実際のファイルのパスを取り出す。Ollama のモデルは「blob のパス（モデル名）」の形で記録している
pub fn file_of(shown: &str) -> &str {
    match shown.strip_suffix('）').and_then(|x| x.rfind('（').map(|i| &shown[..i])) {
        Some(p) if !p.is_empty() => p,
        _ => shown,
    }
}

pub fn run_list(file: &Path) -> Result<i32> {
    let text = std::fs::read_to_string(file).with_context(|| format!("{} を読めません（sudo で）", file.display()))?;
    let m = latest_models(&text);
    if m.is_empty() {
        println!("まだモデルを検査していません（kanmond は 5 分ごとに置き場を見ます）");
        return Ok(0);
    }
    let mut worst = 0;
    for (path, v) in &m {
        let s = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or("");
        let verdict = s("/kanmon/model/verdict");
        worst = worst.max(match verdict {
            "CRITICAL" => 3,
            "WARN" => 2,
            _ => 0,
        });
        let checks: Vec<&str> = v
            .pointer("/kanmon/model/checks")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        // 検査した後に消したファイルも、記録として残す（危険と判定したものを消した跡が分かるように）
        let gone = !Path::new(file_of(path)).exists();
        println!(
            "{:<9} {}  {}{}{}{}",
            verdict,
            s("/@timestamp").get(..16).unwrap_or(""),
            s("/kanmon/model/repo"),
            if s("/kanmon/model/repo").is_empty() { "" } else { "  " },
            path,
            if gone { "  （削除済み）" } else { "" }
        );
        if !checks.is_empty() {
            println!("          {}", checks.join(", "));
        }
        let err = s("/kanmon/model/error");
        if !err.is_empty() {
            println!("          {err}");
        }
    }
    Ok(worst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_shape() {
        assert!(looks_like_repo("Qwen/Qwen3-8B-GGUF"));
        assert!(looks_like_repo("https://huggingface.co/bartowski/x.y-GGUF/"));
        assert!(!looks_like_repo("a/b/c"));
        assert!(!looks_like_repo("../etc"));
        assert!(!looks_like_repo("a b/c"));
    }

    #[test]
    fn file_of_strips_ollama_name() {
        assert_eq!(file_of("/h/.ollama/models/blobs/sha256-ab（qwen3:0.6b）"), "/h/.ollama/models/blobs/sha256-ab");
        assert_eq!(file_of("/m/a.gguf"), "/m/a.gguf");
        assert_eq!(file_of("（x）"), "（x）");
    }

    #[test]
    fn latest_per_file() {
        let t = r#"{"network":{"kind":"model"},"file":{"path":"/m/a.gguf"},"kanmon":{"model":{"verdict":"OK"}}}
{"network":{"kind":"connect"}}
{"network":{"kind":"model"},"file":{"path":"/m/a.gguf"},"kanmon":{"model":{"verdict":"CRITICAL"}}}
broken
{"network":{"kind":"model"},"file":{"path":"/m/b.gguf"},"kanmon":{"model":{"verdict":"WARN"}}}"#;
        let m = latest_models(t);
        assert_eq!(m.len(), 2);
        assert_eq!(m["/m/a.gguf"].pointer("/kanmon/model/verdict").unwrap(), "CRITICAL");
    }
}
