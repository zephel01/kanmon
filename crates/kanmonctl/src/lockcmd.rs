//! `kanmonctl lock`：ロックファイルの照合（v0.5.12、docs/lockfile.md）。
//! 手元の悪性の一覧（kanmond が毎日取得、署名を確かめて読む）と照合する。ネットワークには出ない。

use anyhow::{Context, Result};
use kanmon_core::lockfile::{self, Findings, Format};
use kanmon_core::mal::MalDb;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// kanmond の `[lock] max_depth` の既定と同じ
const DEPTH: usize = 6;

fn result_json(path: &Path, r: &Result<(Format, Findings)>) -> Value {
    match r {
        Ok((fmt, f)) => json!({
            "path": path.display().to_string(),
            "format": fmt.as_str(),
            "packages": f.packages,
            "unpinned": f.unpinned,
            "hits": f.hits,
            "odd_sources": f.odd,
            "odd_total": f.odd_total,
            "local_proxy": f.local_proxy,
        }),
        Err(e) => json!({"path": path.display().to_string(), "error": format!("{e:#}")}),
    }
}

fn print_human(path: &Path, r: &Result<(Format, Findings)>) {
    match r {
        Ok((fmt, f)) => {
            let mark = if !f.hits.is_empty() {
                "悪性あり"
            } else if f.odd_total > 0 {
                "要確認"
            } else {
                "OK"
            };
            println!("{mark:<8} {:<12} {:>5} 件  {}", fmt.as_str(), f.packages, path.display());
            for h in &f.hits {
                println!(
                    "         悪性: {} {} {}（{}{}）",
                    h.ecosystem,
                    h.name,
                    h.version,
                    h.id,
                    if h.all_versions { "、全版" } else { "" }
                );
            }
            for o in &f.odd {
                println!("         取得元: {} {}（{} {}）", o.name, o.version, o.kind, o.host);
            }
            if f.odd_total > f.odd.len() {
                println!("         ほか {} 件", f.odd_total - f.odd.len());
            }
            if f.local_proxy {
                println!("         手元の代理（127.0.0.1 等）の URL が残っています（ほかの環境では取れません）");
            }
            if f.unpinned > 0 {
                println!("         版を固定していない行: {} 件", f.unpinned);
            }
        }
        Err(e) => println!("{:<8} {:<12} {:>5}     {}（{e:#}）", "読めない", "-", "-", path.display()),
    }
}

/// `kanmonctl lock check`。終了コード：0 = 問題なし、3 = 悪性あり、2 = 通常以外の取得元だけ、1 = エラー
pub fn run_check(
    targets: &[PathBuf],
    json_out: bool,
    extra: &[String],
    file: Option<&Path>,
    pubkey: Option<&str>,
) -> Result<i32> {
    let db: Option<MalDb> = match crate::malcmd::load(file, pubkey) {
        Ok(db) => {
            if crate::malcmd::stale(&db, chrono::Utc::now().timestamp()) {
                eprintln!("注意：悪性の一覧が 7 日より古いです（kanmond の取得が止まっていないか確かめてください）");
            }
            Some(db)
        }
        Err(e) => {
            eprintln!("注意：悪性の一覧を読めないので、取得元だけを見ます（{e:#}）");
            None
        }
    };
    let mut files = vec![];
    for t in targets {
        if t.is_dir() {
            let found = lockfile::find(t, DEPTH);
            if found.is_empty() && !json_out {
                eprintln!("{} の下にロックファイルはありません", t.display());
            }
            files.extend(found);
        } else {
            files.push(t.clone());
        }
    }
    let mut worst = 0;
    for f in &files {
        let r = lockfile::scan_file(f, db.as_ref(), extra);
        worst = worst.max(match &r {
            Ok((_, x)) if !x.hits.is_empty() => 3,
            Ok((_, x)) if x.odd_total > 0 => 2,
            Ok(_) => 0,
            Err(_) => 1,
        });
        if json_out {
            println!("{}", result_json(f, &r));
        } else {
            print_human(f, &r);
        }
    }
    // 読めないファイルがあっても、悪性・取得元の結果を優先する
    Ok(if worst == 1 && files.len() > 1 { 1 } else { worst })
}

/// events.jsonl から、ロックファイルごとの最新の照合を取り出す
pub fn latest_locks(text: &str) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
        if v.pointer("/network/kind").and_then(Value::as_str) != Some("lockfile") {
            continue;
        }
        if let Some(p) = v.pointer("/file/path").and_then(Value::as_str) {
            m.insert(p.to_string(), v);
        }
    }
    m
}

/// `kanmonctl lock list`。終了コードは check と同じ考え方（最新の結果のうち最も悪いもの）
pub fn run_list(file: &Path) -> Result<i32> {
    let text = std::fs::read_to_string(file).with_context(|| format!("{} を読めません（sudo で）", file.display()))?;
    let m = latest_locks(&text);
    if m.is_empty() {
        println!("まだロックファイルを照合していません（kanmond は [lock] roots、空なら [persistence] roots を 10 分ごとに見ます）");
        return Ok(0);
    }
    let mut worst = 0;
    for (path, v) in &m {
        let b = |p: &str| v.pointer(p).and_then(Value::as_bool).unwrap_or(false);
        let s = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or("");
        let mark = if b("/kanmon/lock/malicious") {
            worst = worst.max(3);
            "悪性あり"
        } else if b("/kanmon/lock/odd") {
            worst = worst.max(2);
            "要確認"
        } else if b("/kanmon/lock/unreadable") {
            "読めない"
        } else {
            "OK"
        };
        let gone = !Path::new(path).exists();
        println!(
            "{mark:<8} {}  {:<12} {:>5} 件  {path}{}",
            s("/@timestamp").get(..16).unwrap_or(""),
            s("/kanmon/lock/format"),
            v.pointer("/kanmon/lock/packages").and_then(Value::as_u64).unwrap_or(0),
            if gone { "  （削除済み）" } else { "" }
        );
        for h in v.pointer("/kanmon/lock/hits").and_then(Value::as_array).into_iter().flatten().take(10) {
            println!(
                "         悪性: {} {}（{}）",
                h["name"].as_str().unwrap_or(""),
                h["version"].as_str().unwrap_or(""),
                h["id"].as_str().unwrap_or("")
            );
        }
        for o in v.pointer("/kanmon/lock/odd_sources").and_then(Value::as_array).into_iter().flatten().take(5) {
            println!(
                "         取得元: {} {}（{} {}）",
                o["name"].as_str().unwrap_or(""),
                o["version"].as_str().unwrap_or(""),
                o["kind"].as_str().unwrap_or(""),
                o["host"].as_str().unwrap_or("")
            );
        }
        let err = s("/kanmon/lock/error");
        if !err.is_empty() {
            println!("         {err}");
        }
    }
    Ok(worst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latest_per_lockfile() {
        let t = r#"{"network":{"kind":"lockfile"},"file":{"path":"/w/a/package-lock.json"},"kanmon":{"lock":{"format":"npm","packages":3}}}
{"network":{"kind":"model"},"file":{"path":"/m/a.gguf"}}
{"network":{"kind":"lockfile"},"file":{"path":"/w/a/package-lock.json"},"kanmon":{"lock":{"format":"npm","packages":4,"malicious":true}}}
broken
{"network":{"kind":"lockfile"},"file":{"path":"/w/b/uv.lock"},"kanmon":{"lock":{"format":"uv","packages":1}}}"#;
        let m = latest_locks(t);
        assert_eq!(m.len(), 2);
        assert_eq!(m["/w/a/package-lock.json"].pointer("/kanmon/lock/packages").unwrap(), 4);
    }

    #[test]
    fn check_exit_codes() {
        let d = std::env::temp_dir().join(format!("kg-lockcmd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("p")).unwrap();
        std::fs::write(
            d.join("p/package-lock.json"),
            r#"{"packages":{"node_modules/g":{"version":"1.0.0","resolved":"git+https://github.com/o/g.git#a"}}}"#,
        )
        .unwrap();
        // 一覧のファイルが無い → 取得元だけを見る（L2 相当で 2）
        let none = d.join("no-such.kmal.gz");
        assert_eq!(run_check(std::slice::from_ref(&d), true, &[], Some(&none), None).unwrap(), 2);
        assert_eq!(
            run_check(std::slice::from_ref(&d), true, &["github.com".into()], Some(&none), None).unwrap(),
            2,
            "git は社内の指定でも外さない"
        );
        std::fs::write(d.join("p/package-lock.json"), r#"{"packages":{"node_modules/a":{"version":"1.0.0"}}}"#)
            .unwrap();
        assert_eq!(run_check(std::slice::from_ref(&d), true, &[], Some(&none), None).unwrap(), 0);
        std::fs::write(d.join("p/package-lock.json"), "{").unwrap();
        assert_eq!(run_check(&[d.join("p/package-lock.json")], true, &[], Some(&none), None).unwrap(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }
}
