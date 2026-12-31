//! `kanmonctl logs`：ログを残す期間を見る・変える（v0.5.23）。
//!
//! - `logs status`：設定（events.jsonl・動作ログの残す日数、切り替え方、SQLite の保存日数）と、実際に残っている
//!   ファイル（いちばん古い日付・本数・合計）、今の量から見積もったディスクの使用量を出す
//! - `logs keep`：設定ファイルの該当の値だけを書き換える（コメント・ほかの行は残す）。書き換える前に元を
//!   `kanmon.toml.bak-YYYYMMDD-HHMMSS` として残し、kanmond を再起動して反映する
//!
//! 設定ファイルは root が持つので、書き換えは sudo で動かす。外から来る値（日数）は範囲を確かめてから書く。
//! 再起動は launchctl・systemctl を引数で呼ぶ（シェルを通さない）

use anyhow::{bail, Context, Result};
use chrono::{Local, NaiveDate};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use toml_edit::{value, DocumentMut, Item, Table};

/// 指定できる日数の範囲
pub const MIN_DAYS: u32 = 1;
pub const MAX_DAYS: u32 = 3650;

/// 既定の値（kanmond の設定の既定と同じ）
const DEF_JSONL_KEEP: i64 = 14;
const DEF_LOG_KEEP: i64 = 14;
const DEF_RETENTION: i64 = 90;

pub const fn default_config() -> &'static str {
    if cfg!(target_os = "macos") {
        "/Library/Application Support/kanmon/etc/kanmon.toml"
    } else {
        "/etc/kanmon/kanmon.toml"
    }
}

fn default_logs_dir() -> &'static str {
    if cfg!(target_os = "macos") {
        "/Library/Logs/kanmon"
    } else {
        "/var/log/kanmon"
    }
}

fn default_data_dir() -> &'static str {
    if cfg!(target_os = "macos") {
        "/Library/Application Support/kanmon"
    } else {
        "/var/lib/kanmon"
    }
}

/// 設定ファイルから読んだ、ログに関わる値（書いていなければ既定）
#[derive(Debug, PartialEq)]
pub struct Settings {
    pub jsonl_path: PathBuf,
    pub rotate: String,
    pub jsonl_keep_days: i64,
    pub jsonl_keep: i64,
    pub max_mb: i64,
    pub log_path: Option<PathBuf>,
    pub log_keep_days: i64,
    pub retention_days: i64,
    pub data_dir: PathBuf,
}

fn get_int(doc: &DocumentMut, table: Option<&str>, key: &str) -> Option<i64> {
    match table {
        Some(t) => doc.get(t)?.get(key)?.as_integer(),
        None => doc.get(key)?.as_integer(),
    }
}

fn get_str(doc: &DocumentMut, table: Option<&str>, key: &str) -> Option<String> {
    match table {
        Some(t) => doc.get(t)?.get(key)?.as_str().map(str::to_string),
        None => doc.get(key)?.as_str().map(str::to_string),
    }
}

pub fn read_settings(doc: &DocumentMut) -> Settings {
    let logs = PathBuf::from(default_logs_dir());
    let log_path = match get_str(doc, Some("log"), "path") {
        Some(p) if p.is_empty() => None,
        Some(p) => Some(PathBuf::from(p)),
        None if cfg!(target_os = "macos") => Some(logs.join("kanmond.log")),
        None => None,
    };
    Settings {
        jsonl_path: get_str(doc, Some("jsonl"), "path").map(PathBuf::from).unwrap_or_else(|| logs.join("events.jsonl")),
        rotate: get_str(doc, Some("jsonl"), "rotate").unwrap_or_else(|| "daily".into()),
        jsonl_keep_days: get_int(doc, Some("jsonl"), "keep_days").unwrap_or(DEF_JSONL_KEEP),
        jsonl_keep: get_int(doc, Some("jsonl"), "keep").unwrap_or(5),
        max_mb: get_int(doc, Some("jsonl"), "max_mb").unwrap_or(50),
        log_path,
        log_keep_days: get_int(doc, Some("log"), "keep_days").unwrap_or(DEF_LOG_KEEP),
        retention_days: get_int(doc, None, "retention_days").unwrap_or(DEF_RETENTION),
        data_dir: get_str(doc, None, "data_dir")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(default_data_dir())),
    }
}

/// 何を変えるか
#[derive(Debug, Default, Clone, Copy)]
pub struct Change {
    pub events: Option<u32>,
    pub log: Option<u32>,
    pub db: Option<u32>,
    pub daily: bool,
}

fn check_days(what: &str, d: Option<u32>) -> Result<()> {
    if let Some(d) = d {
        if !(MIN_DAYS..=MAX_DAYS).contains(&d) {
            bail!("{what} は {MIN_DAYS}〜{MAX_DAYS} 日で指定してください（{d}）");
        }
    }
    Ok(())
}

/// 表の中の値を書き換える（表が無ければ作る。値の後ろのコメントは残す）
fn set_in(doc: &mut DocumentMut, table: Option<&str>, key: &str, v: Item) {
    let t: &mut Table = match table {
        Some(name) => {
            if !doc.contains_table(name) {
                let mut nt = Table::new();
                nt.set_implicit(false);
                doc.insert(name, Item::Table(nt));
            }
            doc[name].as_table_mut().expect("表")
        }
        None => doc.as_table_mut(),
    };
    match t.get_mut(key) {
        Some(old) => {
            // 行末のコメント等（装飾）を引き継ぐ
            let decor = old.as_value().map(|x| x.decor().clone());
            *old = v;
            if let (Some(d), Some(nv)) = (decor, old.as_value_mut()) {
                *nv.decor_mut() = d;
            }
        }
        None => {
            t.insert(key, v);
        }
    }
}

/// 短くしたときの注意
fn shorter(before: i64, after: u32) -> &'static str {
    if i64::from(after) < before {
        "（短くしました。それより古い分は消えます）"
    } else {
        ""
    }
}

/// 設定の文字列を書き換えた結果（書き換え後の文字列と、変えた内容の説明）
pub fn apply(text: &str, c: Change) -> Result<(String, Vec<String>)> {
    check_days("--events", c.events)?;
    check_days("--log", c.log)?;
    check_days("--db", c.db)?;
    if c.events.is_none() && c.log.is_none() && c.db.is_none() && !c.daily {
        bail!("変える値がありません（--events・--log・--db・--daily のどれかを指定してください）");
    }
    let mut doc: DocumentMut = text.parse().context("設定ファイルを TOML として読めません")?;
    let before = read_settings(&doc);
    let mut notes = Vec::new();
    if c.events.is_some() && before.rotate != "daily" && !c.daily {
        bail!(
            "events.jsonl はサイズごとの切り替え（rotate = \"{}\"）なので、日数の指定が効きません。\
             日付ごとにするには --daily も付けてください",
            before.rotate
        );
    }
    if c.daily && before.rotate != "daily" {
        set_in(&mut doc, Some("jsonl"), "rotate", value("daily"));
        notes.push(format!("events.jsonl の切り替え：{} → daily（日付ごと）", before.rotate));
    }
    if let Some(d) = c.events {
        set_in(&mut doc, Some("jsonl"), "keep_days", value(i64::from(d)));
        notes.push(format!(
            "events.jsonl を残す日数：{} → {d}{}",
            before.jsonl_keep_days,
            shorter(before.jsonl_keep_days, d)
        ));
    }
    if let Some(d) = c.log {
        set_in(&mut doc, Some("log"), "keep_days", value(i64::from(d)));
        notes.push(format!(
            "動作ログ（kanmond.log）を残す日数：{} → {d}{}",
            before.log_keep_days,
            shorter(before.log_keep_days, d)
        ));
    }
    if let Some(d) = c.db {
        set_in(&mut doc, None, "retention_days", value(i64::from(d)));
        notes.push(format!(
            "SQLite（kanmon.db）の保存日数：{} → {d}{}",
            before.retention_days,
            shorter(before.retention_days, d)
        ));
    }
    // 表を新しく作ったとき、末尾に空行が増えることがあるので 1 つの改行にそろえる
    let mut out = doc.to_string();
    let had_newline = text.ends_with('\n');
    while out.ends_with("\n\n") {
        out.pop();
    }
    if had_newline && !out.ends_with('\n') {
        out.push('\n');
    }
    Ok((out, notes))
}

/// 日付の付いたファイルを日ごとにまとめる（日付 → (本数, バイト)）
pub fn dated_files(base: &Path) -> BTreeMap<NaiveDate, (usize, u64)> {
    let mut m = BTreeMap::new();
    let dir = base.parent().unwrap_or(Path::new("."));
    let Ok(rd) = std::fs::read_dir(dir) else { return m };
    for e in rd.flatten() {
        let p = e.path();
        if let Some(d) = kanmon_core::rotate::date_of(&p, base) {
            let size = e.metadata().map(|x| x.len()).unwrap_or(0);
            let ent = m.entry(d).or_insert((0, 0));
            ent.0 += 1;
            ent.1 += size;
        }
    }
    m
}

fn human(n: u64) -> String {
    crate::agentscmd::human(n)
}

/// 日付の付いたファイルの説明（いちばん古い日付・日数・本数・合計・1 日あたり、残す日数での見積もり）
fn describe(title: &str, base: &Path, keep_days: i64, today: NaiveDate) -> String {
    let m = dated_files(base);
    let cur = std::fs::metadata(base).map(|x| x.len()).unwrap_or(0);
    let mut s = format!("{title}：{}\n", base.display());
    if m.is_empty() {
        s.push_str(&format!("  前の日までのファイルはありません（書き込み中 {}）\n", human(cur)));
        return s;
    }
    let oldest = *m.keys().next().expect("空でない");
    let files: usize = m.values().map(|x| x.0).sum();
    let bytes: u64 = m.values().map(|x| x.1).sum();
    // 今日のファイル（書き込み中のものと同じ日付のもの）は 1 日あたりに入れない
    let full: Vec<u64> = m.iter().filter(|(d, _)| **d < today).map(|(_, x)| x.1).collect();
    let per_day = if full.is_empty() { 0 } else { full.iter().sum::<u64>() / full.len() as u64 };
    s.push_str(&format!(
        "  いちばん古い日付 {oldest}（{} 日分）・{files} 本・{}（書き込み中 {}）\n",
        m.len(),
        human(bytes),
        human(cur)
    ));
    if per_day > 0 {
        s.push_str(&format!(
            "  1 日あたり約 {}。{keep_days} 日残すと約 {}\n",
            human(per_day),
            human(per_day * keep_days.max(0) as u64)
        ));
    }
    let limit = today - chrono::Duration::days(keep_days.max(1));
    if oldest < limit {
        s.push_str(&format!("  ※ {limit} 以前のものは、次の切り替え（日付が変わったとき）で消えます\n"));
    }
    s
}

pub fn status(cfg_path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(cfg_path)
        .with_context(|| format!("{} を読めません（sudo で動かしてください）", cfg_path.display()))?;
    let doc: DocumentMut = text.parse().context("設定ファイルを TOML として読めません")?;
    let s = read_settings(&doc);
    let today = Local::now().date_naive();
    let mut out = format!("設定：{}\n", cfg_path.display());
    if s.rotate == "daily" {
        out.push_str(&format!(
            "  events.jsonl：日付ごとに切り替え、{} 日残す（1 本 {}MB まで）\n",
            s.jsonl_keep_days, s.max_mb
        ));
    } else {
        out.push_str(&format!(
            "  events.jsonl：サイズごとに切り替え（{}MB × {} 本）。日数では残りません。日付ごとにするには\n    sudo kanmonctl logs keep --daily --events 30\n",
            s.max_mb, s.jsonl_keep
        ));
    }
    match &s.log_path {
        Some(_) => out.push_str(&format!("  動作ログ（kanmond.log）：{} 日残す\n", s.log_keep_days)),
        None => out.push_str("  動作ログ（kanmond.log）：journald に出す（残す期間は journald の設定）\n"),
    }
    out.push_str(&format!("  SQLite（kanmon.db）：{} 日残す（全イベント）\n\n", s.retention_days));
    if s.rotate == "daily" {
        out.push_str(&describe("events.jsonl", &s.jsonl_path, s.jsonl_keep_days, today));
    } else {
        out.push_str(&format!("events.jsonl：{}（サイズごと）\n", s.jsonl_path.display()));
    }
    if let Some(p) = &s.log_path {
        out.push_str(&describe("動作ログ", p, s.log_keep_days, today));
    }
    let db = s.data_dir.join("kanmon.db");
    if let Ok(m) = std::fs::metadata(&db) {
        out.push_str(&format!("SQLite：{}  {}\n", db.display(), human(m.len())));
    }
    Ok(out)
}

/// 書き換える前の写しの名前
pub fn backup_path(cfg: &Path) -> PathBuf {
    let mut n = cfg.as_os_str().to_owned();
    n.push(format!(".bak-{}", Local::now().format("%Y%m%d-%H%M%S")));
    PathBuf::from(n)
}

fn restart() -> Result<()> {
    let st = if cfg!(target_os = "macos") {
        std::process::Command::new("/bin/launchctl").args(["kickstart", "-k", "system/com.kanmon.kanmond"]).status()
    } else {
        std::process::Command::new("systemctl").args(["restart", "kanmond"]).status()
    }
    .context("kanmond を再起動できません")?;
    if !st.success() {
        bail!("kanmond の再起動に失敗しました（{st}）");
    }
    Ok(())
}

pub fn keep(cfg_path: &Path, c: Change, no_restart: bool) -> Result<()> {
    let text = std::fs::read_to_string(cfg_path)
        .with_context(|| format!("{} を読めません（sudo で動かしてください）", cfg_path.display()))?;
    let (new, notes) = apply(&text, c)?;
    let meta = std::fs::metadata(cfg_path)?;
    let bak = backup_path(cfg_path);
    std::fs::copy(cfg_path, &bak).with_context(|| format!("{} に写せません", bak.display()))?;
    // 一時ファイルに書いてから置き換える（持ち主・権限は元のまま）
    let tmp = cfg_path.with_extension("toml.tmp");
    std::fs::write(&tmp, new.as_bytes()).with_context(|| format!("{} に書けません", tmp.display()))?;
    std::fs::set_permissions(&tmp, meta.permissions())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = std::os::unix::fs::chown(&tmp, Some(meta.uid()), Some(meta.gid()));
    }
    std::fs::rename(&tmp, cfg_path).with_context(|| format!("{} を置き換えられません", cfg_path.display()))?;
    for n in &notes {
        println!("{n}");
    }
    println!("元の設定は {} に残しました", bak.display());
    if c.events.is_some() || c.log.is_some() {
        println!("短くした場合、古いファイルが消えるのは次の切り替え（日付が変わったとき）です");
    }
    if no_restart {
        println!("kanmond は再起動していません。反映するには kanmond を再起動してください");
    } else {
        restart()?;
        println!("kanmond を再起動しました");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG: &str = "# kanmon 設定\nretention_days = 90\n\n[jsonl]\n# 上限\nmax_mb = 50\nrotate = \"daily\"\nkeep_days = 14   # 残す日数\ncompress = true\n\n[log]\nkeep_days = 14\n";

    #[test]
    fn changes_only_the_values() {
        let (s, notes) = apply(CFG, Change { events: Some(30), log: Some(30), db: Some(180), daily: false }).unwrap();
        assert!(s.contains("keep_days = 30   # 残す日数"), "{s}");
        assert!(s.contains("retention_days = 180"), "{s}");
        assert!(s.contains("# kanmon 設定") && s.contains("# 上限") && s.contains("compress = true"), "{s}");
        assert_eq!(s.matches("keep_days = 30").count(), 2, "{s}");
        assert_eq!(notes.len(), 3);
        assert!(notes[0].contains("14 → 30") && !notes[0].contains("短く"));
        let (_, n2) = apply(CFG, Change { db: Some(30), ..Default::default() }).unwrap();
        assert!(n2[0].contains("90 → 30（短くしました"), "{n2:?}");
        let d: DocumentMut = s.parse().unwrap();
        let st = read_settings(&d);
        assert_eq!((st.jsonl_keep_days, st.log_keep_days, st.retention_days), (30, 30, 180));
    }

    #[test]
    fn creates_missing_tables_and_keys() {
        let (s, _) =
            apply("mode = \"observe\"\n", Change { events: Some(30), log: Some(7), ..Default::default() }).unwrap();
        let d: DocumentMut = s.parse().unwrap();
        let st = read_settings(&d);
        assert_eq!((st.jsonl_keep_days, st.log_keep_days, st.retention_days), (30, 7, 90));
        assert!(s.starts_with("mode = \"observe\""));
    }

    #[test]
    fn no_extra_blank_line_when_adding_a_table() {
        // [log] の無い設定（Mac の実測：[jsonl] の後に [notify] 等が続く）
        let cfg = "retention_days = 90\n\n[jsonl]\nmax_mb = 50\nkeep = 5\n\n[notify]\nlocal = true\n";
        let (s, _) = apply(cfg, Change { events: Some(30), log: Some(30), ..Default::default() }).unwrap();
        assert!(s.ends_with("\n") && !s.ends_with("\n\n"), "{s:?}");
        let d: DocumentMut = s.parse().unwrap();
        assert_eq!((read_settings(&d).jsonl_keep_days, read_settings(&d).log_keep_days), (30, 30));
    }

    #[test]
    fn rejects_out_of_range_and_nothing() {
        assert!(apply(CFG, Change { events: Some(0), ..Default::default() }).is_err());
        assert!(apply(CFG, Change { db: Some(3651), ..Default::default() }).is_err());
        assert!(apply(CFG, Change::default()).is_err());
        assert!(apply("[jsonl\n", Change { events: Some(3), ..Default::default() }).is_err());
    }

    #[test]
    fn size_rotation_needs_daily() {
        let old = "[jsonl]\nrotate = \"size\"\nkeep = 5\n";
        let e = apply(old, Change { events: Some(30), ..Default::default() }).unwrap_err().to_string();
        assert!(e.contains("--daily"), "{e}");
        let (s, notes) = apply(old, Change { events: Some(30), daily: true, ..Default::default() }).unwrap();
        assert!(s.contains("rotate = \"daily\"") && s.contains("keep_days = 30"), "{s}");
        assert!(notes[0].contains("size → daily"));
    }

    #[test]
    fn counts_dated_files() {
        let d = std::env::temp_dir().join(format!("kanmon-logs-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let base = d.join("events.jsonl");
        for (n, sz) in [
            ("events.2026-12-20.jsonl.gz", 100),
            ("events.2026-12-20.1.jsonl.gz", 50),
            ("events.2026-12-21.jsonl.gz", 200),
            ("other.txt", 9),
        ] {
            std::fs::write(d.join(n), vec![0u8; sz]).unwrap();
        }
        std::fs::write(&base, b"x").unwrap();
        let m = dated_files(&base);
        assert_eq!(m.len(), 2);
        assert_eq!(m[&NaiveDate::from_ymd_opt(2026, 12, 20).unwrap()], (2, 150));
        let t = describe("events.jsonl", &base, 3, NaiveDate::from_ymd_opt(2026, 12, 31).unwrap());
        assert!(t.contains("いちばん古い日付 2026-12-20（2 日分）・3 本"), "{t}");
        assert!(t.contains("1 日あたり約 175 B。3 日残すと約 525 B"), "{t}");
        assert!(t.contains("2026-12-28 以前のものは"), "{t}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn writes_and_backs_up() {
        let d = std::env::temp_dir().join(format!("kanmon-logs-w-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("kanmon.toml");
        std::fs::write(&p, CFG).unwrap();
        keep(&p, Change { events: Some(30), ..Default::default() }, true).unwrap();
        let s = std::fs::read_to_string(&p).unwrap();
        assert!(s.contains("keep_days = 30   # 残す日数"));
        let baks: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak-"))
            .collect();
        assert_eq!(baks.len(), 1);
        assert_eq!(std::fs::read_to_string(baks[0].path()).unwrap(), CFG);
        let _ = std::fs::remove_dir_all(&d);
    }
}
