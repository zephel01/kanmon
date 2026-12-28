//! guard が通した版の記録と、悪性の一覧が更新されたときの照合し直し（v0.5.16）。
//!
//! - guard が実際にファイルを渡した判定（allow。素通し中の paused も含む。パッケージ情報だけの meta は含めない）を、
//!   エコシステム・正規化した名前・版ごとに 1 件として記録する（最初と最後の時刻、回数、頼んだプロセス）
//! - 悪性の一覧（v0.5.9）の本体か署名が置き換わったら、そのときだけ一覧を読み込んで全件を照合し、
//!   新しく当たったものだけを知らせる（同じ当たりを毎日知らせない）。照合が終わったら一覧は手放す
//! - `npx`・`uvx`・グローバルな導入のように、ロックファイルが残らない取得を取りこぼさないため
//! - 記録は data_dir/guard-seen.json。最後に通してから `[guard] seen_days` 日たったものと、
//!   `MAX_ENTRIES` を超えた古いものは消す。読むだけで、入っているものを消したりはしない

use crate::config::Config;
use kanmon_core::mal::{normalize, Eco, MalDb};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// 記録の上限（古いものから消す）
pub const MAX_ENTRIES: usize = 50_000;
/// 1 回の照合し直しで 1 件ずつ知らせる上限（残りはまとめて 1 件）
pub const MAX_EACH: usize = 50;
/// 頼んだプロセスの書き方の上限（文字）
const MAX_BY: usize = 120;

/// guard が通した 1 件（monitor から受け取る）
#[derive(Debug, Clone)]
pub struct Seen {
    pub eco: Eco,
    pub name: String,
    pub version: String,
    pub ts: i64,
    /// 頼んだプロセス（例：`npm ← node ← claude`）。分からなければ空
    pub by: String,
}

/// 後から悪性と分かった 1 件
#[derive(Debug, Clone, PartialEq)]
pub struct RecheckHit {
    pub eco: Eco,
    pub name: String,
    pub version: String,
    pub id: String,
    pub first: i64,
    pub last: i64,
    pub count: u64,
    pub by: String,
}

/// 照合し直しの結果（monitor がイベントにする）
#[derive(Debug, Clone)]
pub struct Recheck {
    pub hits: Vec<RecheckHit>,
    /// `MAX_EACH` を超えて 1 件ずつは知らせなかった数
    pub more: usize,
    pub mal_generated: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct Entry {
    eco: String,
    name: String,
    version: String,
    first: i64,
    last: i64,
    count: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    by: String,
    /// 知らせ済みの悪性の id（当たっていなければ空）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    hit: String,
}

#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
struct StateFile {
    /// 最後に照合した一覧の作成時刻
    #[serde(default)]
    mal_generated: i64,
    #[serde(default)]
    entries: HashMap<String, Entry>,
}

/// status 向けの数（記録の件数、後から悪性と分かった件数）。照合のスレッドが書き、monitor が読む
#[derive(Debug, Default)]
pub struct Stats {
    pub entries: AtomicUsize,
    pub hits: AtomicUsize,
}

impl Stats {
    fn set(&self, st: &StateFile) {
        self.entries.store(st.entries.len(), Ordering::Relaxed);
        self.hits.store(st.entries.values().filter(|e| !e.hit.is_empty()).count(), Ordering::Relaxed);
    }
    pub fn get(&self) -> (usize, usize) {
        (self.entries.load(Ordering::Relaxed), self.hits.load(Ordering::Relaxed))
    }
}

pub fn state_path(cfg: &Config) -> PathBuf {
    cfg.data_dir.join("guard-seen.json")
}

fn key(eco: Eco, name: &str, version: &str) -> String {
    format!("{}|{}|{}", eco.as_str(), normalize(eco, name), version)
}

fn load_state(p: &Path) -> StateFile {
    // 壊れている・形が違うときは空から始める（照合し直しが 1 回多く走るだけ）
    std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_state(p: &Path, s: &StateFile) {
    let tmp = p.with_extension("json.tmp");
    if let Ok(b) = serde_json::to_vec(s) {
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(&tmp, p);
        }
    }
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// 1 件を記録する
fn record(st: &mut StateFile, s: &Seen) {
    let k = key(s.eco, &s.name, &s.version);
    let e = st.entries.entry(k).or_insert_with(|| Entry {
        eco: s.eco.as_str().into(),
        name: normalize(s.eco, &s.name),
        version: s.version.clone(),
        first: s.ts,
        ..Default::default()
    });
    e.first = if e.first == 0 { s.ts } else { e.first.min(s.ts) };
    e.last = e.last.max(s.ts);
    e.count = e.count.saturating_add(1);
    if !s.by.is_empty() {
        e.by = cut(&s.by, MAX_BY);
    }
}

/// 古いものを消す（最後に通してから `days` 日たったもの、上限を超えた古いもの）。消した数
fn prune(st: &mut StateFile, now: i64, days: u32) -> usize {
    let before = st.entries.len();
    let limit = now - days as i64 * 86_400;
    st.entries.retain(|_, e| e.last >= limit);
    if st.entries.len() > MAX_ENTRIES {
        let mut v: Vec<(String, i64)> = st.entries.iter().map(|(k, e)| (k.clone(), e.last)).collect();
        v.sort_by_key(|(_, last)| *last);
        let drop = st.entries.len() - MAX_ENTRIES;
        for (k, _) in v.into_iter().take(drop) {
            st.entries.remove(&k);
        }
    }
    before - st.entries.len()
}

/// 全件を照合し直し、新しく当たったものを返す。一覧から外れたものは当たりを消す（また載れば知らせる）
fn recheck(st: &mut StateFile, db: &MalDb) -> Vec<RecheckHit> {
    let mut out = vec![];
    for e in st.entries.values_mut() {
        let Some(eco) = Eco::parse(&e.eco) else { continue };
        match db.lookup(eco, &e.name, Some(&e.version)) {
            Some(h) => {
                if e.hit != h.id {
                    e.hit = h.id.clone();
                    out.push(RecheckHit {
                        eco,
                        name: e.name.clone(),
                        version: e.version.clone(),
                        id: h.id,
                        first: e.first,
                        last: e.last,
                        count: e.count,
                        by: e.by.clone(),
                    });
                }
            }
            None => e.hit.clear(),
        }
    }
    st.mal_generated = db.generated;
    // 知らせる順を決めておく（新しく通したものから）
    out.sort_by(|a, b| b.last.cmp(&a.last).then_with(|| a.name.cmp(&b.name)));
    out
}

/// monitor が記録を送る口。送れなくても monitor は止めない
#[derive(Clone)]
pub struct Recorder(Option<SyncSender<Seen>>, Arc<Stats>);

impl Recorder {
    pub fn none() -> Self {
        Recorder(None, Arc::default())
    }
    /// 記録が動いていれば (記録の件数, 後から悪性と分かった件数)
    pub fn stats(&self) -> Option<(usize, usize)> {
        self.0.as_ref().map(|_| self.1.get())
    }
    pub fn send(&self, s: Seen) {
        if let Some(tx) = &self.0 {
            let _ = tx.try_send(s);
        }
    }
}

pub fn spawn(cfg: Config, tx: Sender<Recheck>) -> Recorder {
    let (stx, srx) = std::sync::mpsc::sync_channel::<Seen>(10_000);
    let stats: Arc<Stats> = Arc::default();
    let st2 = stats.clone();
    let ok = std::thread::Builder::new().name("kanmon-guardseen".into()).spawn(move || run(cfg, srx, tx, st2)).is_ok();
    Recorder(ok.then_some(stx), stats)
}

fn mal_file(cfg: &Config) -> PathBuf {
    cfg.mal.file.clone().unwrap_or_else(|| crate::maldata::data_path(cfg))
}

fn run(cfg: Config, rx: Receiver<Seen>, tx: Sender<Recheck>, stats: Arc<Stats>) {
    let path = state_path(&cfg);
    let mut st = load_state(&path);
    stats.set(&st);
    let mut db_mtime: (Option<SystemTime>, Option<SystemTime>) = (None, None);
    let mut dirty = false;
    let mut last_save = Instant::now();
    let mut last_check = Instant::now() - Duration::from_secs(3600);
    loop {
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(s) => {
                record(&mut st, &s);
                dirty = true;
                // 続けて届いたものをまとめて受ける
                while let Ok(s) = rx.try_recv() {
                    record(&mut st, &s);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if dirty {
                    save_state(&path, &st);
                }
                return;
            }
        }
        // 一覧の置き換えは 30 秒ごとに見る。本体と署名は別々に置き換わるので両方の時刻を見る
        if last_check.elapsed() >= Duration::from_secs(30) && cfg.mal.enabled {
            last_check = Instant::now();
            let mf = mal_file(&cfg);
            let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
            let m = (mtime(&mf), mtime(&PathBuf::from(format!("{}.minisig", mf.display()))));
            if m != db_mtime {
                // 読めないとき（置き換えの途中・署名が合わない）は、次の機会にもう一度読む
                if let Some(db) = crate::maldata::load(&cfg) {
                    db_mtime = m;
                    if db.generated != st.mal_generated {
                        let mut hits = recheck(&mut st, &db);
                        stats.set(&st);
                        let more = hits.len().saturating_sub(MAX_EACH);
                        hits.truncate(MAX_EACH);
                        dirty = true;
                        if !hits.is_empty() || more > 0 {
                            let _ = tx.send(Recheck { hits, more, mal_generated: db.generated });
                        }
                    }
                    // 一覧はここで手放す（常には持たない）
                }
            }
        }
        if dirty && last_save.elapsed() >= Duration::from_secs(60) {
            prune(&mut st, chrono::Utc::now().timestamp(), cfg.guard.seen_days);
            save_state(&path, &st);
            stats.set(&st);
            dirty = false;
            last_save = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(eco: Eco, name: &str, ver: &str, ts: i64, by: &str) -> Seen {
        Seen { eco, name: name.into(), version: ver.into(), ts, by: by.into() }
    }

    fn db(generated: i64, lines: &str) -> MalDb {
        MalDb::parse(&format!("KMAL1\t{generated}\t{}\n{lines}", lines.lines().count())).unwrap()
    }

    #[test]
    fn record_merges_same_version() {
        let mut st = StateFile::default();
        record(&mut st, &seen(Eco::Pypi, "Six", "1.16.0", 200, "uv"));
        record(&mut st, &seen(Eco::Pypi, "six", "1.16.0", 100, ""));
        record(&mut st, &seen(Eco::Pypi, "six", "1.17.0", 300, "pip"));
        assert_eq!(st.entries.len(), 2);
        let e = &st.entries["pypi|six|1.16.0"];
        assert_eq!((e.first, e.last, e.count, e.by.as_str()), (100, 200, 2, "uv"));
        let long = "x".repeat(500);
        record(&mut st, &seen(Eco::Npm, "a", "1.0.0", 1, &long));
        assert_eq!(st.entries["npm|a|1.0.0"].by.chars().count(), MAX_BY);
    }

    #[test]
    fn recheck_reports_new_hits_once() {
        let mut st = StateFile::default();
        record(&mut st, &seen(Eco::Npm, "evil", "1.0.0", 100, "npm ← claude"));
        record(&mut st, &seen(Eco::Npm, "good", "2.0.0", 100, "npm"));
        record(&mut st, &seen(Eco::Pypi, "six", "1.16.0", 200, "uv"));
        // 1 回目：まだ載っていない
        assert!(recheck(&mut st, &db(1, "npm\tother\tMAL-0\t*\n")).is_empty());
        // 2 回目：evil の 1.0.0 と six の 1.16.0 が載った
        let h = recheck(&mut st, &db(2, "npm\tevil\tMAL-1\tv=1.0.0\npypi\tsix\tMAL-2\tv=1.16.0\n"));
        assert_eq!(
            h.iter().map(|x| (x.name.as_str(), x.id.as_str())).collect::<Vec<_>>(),
            [("six", "MAL-2"), ("evil", "MAL-1")]
        );
        assert_eq!(h[1].by, "npm ← claude");
        assert_eq!(st.mal_generated, 2);
        // 3 回目：同じ当たりは知らせない
        assert!(recheck(&mut st, &db(3, "npm\tevil\tMAL-1\tv=1.0.0\npypi\tsix\tMAL-2\tv=1.16.0\n")).is_empty());
        // 4 回目：evil が一覧から外れ、5 回目に別の id で載ったら知らせる
        assert!(recheck(&mut st, &db(4, "pypi\tsix\tMAL-2\tv=1.16.0\n")).is_empty());
        let h = recheck(&mut st, &db(5, "npm\tevil\tMAL-9\t*\npypi\tsix\tMAL-2\tv=1.16.0\n"));
        assert_eq!(h.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(), ["MAL-9"]);
    }

    #[test]
    fn prune_by_days_and_cap() {
        let mut st = StateFile::default();
        let now = 1_000 * 86_400;
        record(&mut st, &seen(Eco::Npm, "old", "1.0.0", now - 200 * 86_400, ""));
        record(&mut st, &seen(Eco::Npm, "new", "1.0.0", now - 10 * 86_400, ""));
        assert_eq!(prune(&mut st, now, 180), 1);
        assert!(st.entries.contains_key("npm|new|1.0.0"));
        for i in 0..(MAX_ENTRIES + 5) {
            record(&mut st, &seen(Eco::Npm, "p", &format!("1.0.{i}"), now - 86_400 + i as i64, ""));
        }
        prune(&mut st, now, 180);
        assert_eq!(st.entries.len(), MAX_ENTRIES);
        // 古いものから消える
        assert!(!st.entries.contains_key("npm|new|1.0.0"));
        assert!(st.entries.contains_key(&format!("npm|p|1.0.{}", MAX_ENTRIES + 4)));
    }

    #[test]
    fn broken_state_starts_empty_and_stats() {
        let d = std::env::temp_dir().join(format!("kanmon-guardseen-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("guard-seen.json");
        std::fs::write(&p, b"{ not json").unwrap();
        assert_eq!(load_state(&p), StateFile::default());
        let mut st = StateFile::default();
        record(&mut st, &seen(Eco::Npm, "evil", "1.0.0", 1, ""));
        record(&mut st, &seen(Eco::Npm, "good", "1.0.0", 1, ""));
        recheck(&mut st, &db(2, "npm\tevil\tMAL-1\t*\n"));
        save_state(&p, &st);
        let stats = Stats::default();
        stats.set(&load_state(&p));
        assert_eq!(stats.get(), (2, 1));
        assert_eq!(load_state(&p), st);
        let _ = std::fs::remove_dir_all(&d);
    }
}
