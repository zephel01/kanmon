//! `kanmonctl mal`：既知の悪性パッケージの一覧（OpenSSF Malicious Packages、kanmond が毎日取得）と手元で照合する。
//! ネットワークには出ない。一覧は署名を確かめてから読む。

use anyhow::{Context, Result};
use kanmon_core::mal::{Eco, MalDb};
use std::path::{Path, PathBuf};

/// 一覧の既定の置き場所（kanmond の `[mal] dir` の既定と同じ）
pub fn default_file() -> PathBuf {
    let d: PathBuf = if cfg!(target_os = "macos") {
        "/Library/Application Support/kanmon/mal".into()
    } else {
        "/var/cache/kanmon/mal".into()
    };
    d.join("mal.kmal.gz")
}

/// 一覧を読む（署名を確かめる）。公開鍵は指定が無ければ実行ファイルに埋め込んだもの
pub fn load(file: Option<&Path>, pubkey: Option<&str>) -> Result<MalDb> {
    let f = file.map(Path::to_path_buf).unwrap_or_else(default_file);
    let pk = pubkey.unwrap_or(kanmon_core::mal::DEFAULT_PUBKEY);
    kanmon_core::mal::load_file(&f, pk).with_context(|| format!("悪性パッケージの一覧（{}）", f.display()))
}

/// 一覧が古いか（作成から 7 日より前）
pub fn stale(db: &MalDb, now: i64) -> bool {
    now - db.generated > 7 * 86_400
}

/// `npm:名前@版` / `pypi:名前==版` / `gem:名前@版` / `go:モジュール@版` / `cargo:名前@版` / `composer:vendor/name@版`
/// を (エコシステム, 名前, 版) に分ける
pub fn parse_target(s: &str) -> Result<(Eco, String, Option<String>)> {
    for (prefix, eco) in
        [("gem:", Eco::Rubygems), ("go:", Eco::Go), ("cargo:", Eco::Crates), ("composer:", Eco::Packagist)]
    {
        if let Some(rest) = s.strip_prefix(prefix) {
            let (name, ver) = match rest.rsplit_once('@') {
                Some((n, v)) if !n.is_empty() => (n, Some(v)),
                _ => (rest, None),
            };
            let ok = |x: &str| {
                !x.is_empty() && x.len() <= 256 && x.chars().all(|c| c.is_ascii_alphanumeric() || "-_./~+".contains(c))
            };
            if !ok(name) || ver.is_some_and(|v| !ok(v)) {
                anyhow::bail!("名前・版の形が正しくありません：{}", kanmon_core::inspect::excerpt_of(s));
            }
            return Ok((eco, name.to_string(), ver.map(str::to_string)));
        }
    }
    let (eco, name, ver) = kanmon_core::inspect::parse_spec(s)?;
    let eco = match eco {
        kanmon_core::inspect::Ecosystem::Npm => Eco::Npm,
        kanmon_core::inspect::Ecosystem::Pypi => Eco::Pypi,
    };
    Ok((eco, name, ver))
}

/// 照合の結果を 1 行にする（当たれば Some）
pub fn check_line(db: &MalDb, target: &str) -> Result<Option<String>> {
    let (eco, name, ver) = parse_target(target)?;
    Ok(db.lookup(eco, &name, ver.as_deref()).map(|h| {
        format!(
            "{}  {}{}  既知の悪性パッケージ（{}、{}）",
            eco.as_str(),
            kanmon_core::inspect::excerpt_of(&name),
            ver.as_deref().map(|v| format!(" {}", kanmon_core::inspect::excerpt_of(v))).unwrap_or_default(),
            h.id,
            if h.all_versions { "全版" } else { "この版" }
        )
    }))
}

/// `kanmonctl mal check`。終了コード：0 = 当たり無し、3 = 当たりあり、1 = 実行エラー
pub fn run_check(targets: &[String], file: Option<&Path>, pubkey: Option<&str>) -> Result<i32> {
    let db = load(file, pubkey)?;
    if stale(&db, chrono::Utc::now().timestamp()) {
        eprintln!("注意：一覧が 7 日より古いです（kanmond の取得が止まっていないか確かめてください）");
    }
    let mut hit = false;
    for t in targets {
        match check_line(&db, t)? {
            Some(line) => {
                hit = true;
                println!("{line}");
            }
            None => println!("{}  一覧に無し", kanmon_core::inspect::excerpt_of(t)),
        }
    }
    Ok(if hit { 3 } else { 0 })
}

/// `kanmonctl mal status`
pub fn run_status(file: Option<&Path>, pubkey: Option<&str>) -> Result<i32> {
    let f = file.map(Path::to_path_buf).unwrap_or_else(default_file);
    let db = load(Some(&f), pubkey)?;
    let gen = chrono::DateTime::from_timestamp(db.generated, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_default();
    println!("一覧：{}\n件数：{}\n作成：{gen}（元データの最終更新）\n署名：確認済み", f.display(), db.len());
    if stale(&db, chrono::Utc::now().timestamp()) {
        println!("注意：7 日より古いです");
        return Ok(2);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_lines() {
        let db = MalDb::parse("KMAL1\t1\t2\nnpm\tevil\tMAL-1\t*\npypi\tbad-pkg\tMAL-2\tv=1.0\n").unwrap();
        assert!(check_line(&db, "npm:evil@1.2.3").unwrap().unwrap().contains("MAL-1"));
        assert!(check_line(&db, "pypi:Bad_Pkg==1.0").unwrap().unwrap().contains("この版"));
        assert!(check_line(&db, "pypi:bad-pkg==1.1").unwrap().is_none());
        assert!(check_line(&db, "maven:x").is_err());
        let db2 = MalDb::parse("KMAL1\t1\t2\ngo\tgithub.com/e/m\tMAL-G\tv=v1.0.0\ncrates\tevil-c\tMAL-C\t*\n").unwrap();
        assert!(check_line(&db2, "go:github.com/e/m@v1.0.0").unwrap().unwrap().contains("MAL-G"));
        assert!(check_line(&db2, "cargo:evil_c@0.1.0").unwrap().is_some());
        assert!(check_line(&db2, "gem:x;rm@1").is_err());
        assert!(stale(&db, 8 * 86_400 + 1));
    }
}
