//! ロックファイルの照合（v0.5.12）の見張り。
//!
//! - `[lock] roots`（空なら `[persistence] roots`）の下を深さ `max_depth` までたどり、ロックファイルの
//!   名前・大きさ・更新時刻を見る（node_modules・.git・隠しフォルダ等には入らない。シンボリックリンクはたどらない）
//! - 新しい・変わったロックファイルは、書き込みが落ち着いてから読んで照合する（reason = changed）
//! - 悪性の一覧（v0.5.9）が更新されたら全部を照合し直し、当たりが変わったものだけを知らせる（reason = mal_updated）
//! - 読むだけで、実行はしない。ネットワークにも出ない。結果は data_dir/lock-state.json に残す

use crate::config::Config;
use kanmon_core::lockfile::{self, Findings, Format};
use kanmon_core::mal::MalDb;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant, SystemTime};

/// 照合の結果（monitor がイベントにする）
#[derive(Debug, Clone)]
pub struct LockResult {
    pub path: String,
    pub size: u64,
    pub format: Option<Format>,
    pub findings: Findings,
    pub error: String,
    /// changed / mal_updated
    pub reason: &'static str,
    pub mal_generated: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
struct Entry {
    size: u64,
    mtime: i64,
    hits: String,
    mal_generated: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StateFile {
    entries: HashMap<String, Entry>,
}

fn load_state(p: &Path) -> StateFile {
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

fn mtime_of(md: &std::fs::Metadata) -> i64 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 何をするか
#[derive(Debug, PartialEq)]
enum Action {
    Skip,
    /// 新しい・変わった（落ち着いていれば読む）
    Changed,
    /// 悪性の一覧が変わった（読んで、当たりが変わったら知らせる）
    MalUpdated,
}

fn decide(e: Option<&Entry>, size: u64, mtime: i64, now: i64, settle_s: i64, generated: i64) -> Action {
    match e {
        Some(e) if e.size == size && e.mtime == mtime => {
            if e.mal_generated != generated {
                Action::MalUpdated
            } else {
                Action::Skip
            }
        }
        _ if now - mtime < settle_s => Action::Skip,
        _ => Action::Changed,
    }
}

pub fn spawn(cfg: Config, tx: Sender<LockResult>) {
    let _ = std::thread::Builder::new().name("kanmon-lock".into()).spawn(move || run(cfg, tx));
}

fn mal_file(cfg: &Config) -> PathBuf {
    cfg.mal.file.clone().unwrap_or_else(|| crate::maldata::data_path(cfg))
}

fn run(cfg: Config, tx: Sender<LockResult>) {
    let lc = cfg.lock.clone();
    let state_path = cfg.data_dir.join("lock-state.json");
    let mut st = load_state(&state_path);
    let mut db: Option<MalDb> = None;
    let mut db_mtime: (Option<SystemTime>, Option<SystemTime>) = (None, None);
    let mut last_walk: Option<Instant> = None;
    let mut files: Vec<PathBuf> = vec![];
    let roots_cfg = if lc.roots.is_empty() { cfg.persistence.roots.clone() } else { lc.roots.clone() };
    loop {
        // 悪性の一覧が更新されたら読み直す（kanmond の別スレッドが毎日取り直す）。本体と署名は別々に置き換わるので
        // 両方の時刻を見る。読めないとき（置き換えの途中・署名が合わない）は前の一覧を使い続ける
        let mf = mal_file(&cfg);
        let mtime = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        let m = (mtime(&mf), mtime(&PathBuf::from(format!("{}.minisig", mf.display()))));
        if m != db_mtime && cfg.mal.enabled {
            db_mtime = m;
            if let Some(d) = crate::maldata::load(&cfg) {
                db = Some(d);
            }
        }
        let generated = db.as_ref().map(|d| d.generated).unwrap_or(0);
        if last_walk.is_none_or(|t| t.elapsed() >= Duration::from_secs(lc.interval_s.max(1))) {
            last_walk = Some(Instant::now());
            let homes = crate::persistwatch::user_homes();
            let roots = crate::persistwatch::expand_roots(&roots_cfg, &homes);
            files = roots.iter().flat_map(|r| lockfile::find(r, lc.max_depth)).collect();
            files.sort();
            files.dedup();
        }
        let now = chrono::Utc::now().timestamp();
        let mut changed = false;
        for f in &files {
            let Ok(md) = std::fs::symlink_metadata(f) else { continue };
            if !md.file_type().is_file() {
                continue;
            }
            let (size, mtime) = (md.len(), mtime_of(&md));
            let key = f.display().to_string();
            let prev = st.entries.get(&key).cloned();
            let action = decide(prev.as_ref(), size, mtime, now, lc.settle_s as i64, generated);
            if action == Action::Skip {
                continue;
            }
            let (format, findings, error) = match lockfile::scan_file(f, db.as_ref(), &lc.extra_registries) {
                Ok((fmt, fi)) => (Some(fmt), fi, String::new()),
                Err(e) => (
                    f.file_name().and_then(|n| n.to_str()).and_then(lockfile::detect),
                    Findings::default(),
                    kanmon_core::inspect::excerpt_of(&format!("{e:#}")),
                ),
            };
            let hits = lockfile::hits_key(&findings.hits);
            let notify = match action {
                Action::Changed => true,
                // 一覧の更新では、当たりが変わったときだけ知らせる（同じ当たりを毎日知らせない）
                _ => prev.as_ref().is_none_or(|p| p.hits != hits),
            };
            st.entries.insert(key.clone(), Entry { size, mtime, hits, mal_generated: generated });
            changed = true;
            if notify {
                let _ = tx.send(LockResult {
                    path: key,
                    size,
                    format,
                    findings,
                    error,
                    reason: if action == Action::Changed { "changed" } else { "mal_updated" },
                    mal_generated: generated,
                });
            }
        }
        // 消えたものは忘れる
        let before = st.entries.len();
        st.entries.retain(|p, _| Path::new(p).exists());
        if changed || st.entries.len() != before {
            save_state(&state_path, &st);
        }
        // 一覧の更新と、落ち着くのを待っているファイルに早く気づくよう、30 秒（か間隔の短いほう）ごとに見る
        std::thread::sleep(Duration::from_secs(lc.interval_s.clamp(1, 30)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decide_rules() {
        let e = Entry { size: 10, mtime: 100, hits: String::new(), mal_generated: 5 };
        assert_eq!(decide(None, 10, 100, 200, 30, 5), Action::Changed);
        assert_eq!(decide(None, 10, 190, 200, 30, 5), Action::Skip, "書き込みが落ち着くまで待つ");
        assert_eq!(decide(Some(&e), 10, 100, 200, 30, 5), Action::Skip);
        assert_eq!(decide(Some(&e), 10, 100, 200, 30, 6), Action::MalUpdated);
        assert_eq!(decide(Some(&e), 11, 150, 200, 30, 5), Action::Changed);
    }
}
