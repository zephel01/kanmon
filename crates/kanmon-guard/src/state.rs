//! guard の状態：設定、悪性パッケージの一覧、パッケージ情報のキャッシュ、一時的な素通し、作業用の一時ファイル。

use anyhow::{bail, Context, Result};
use kanmon_core::mal::MalDb;
use kanmon_net::Fetcher;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

/// 素通しの最長（秒）
pub const MAX_PAUSE_S: i64 = 3600;
/// パッケージ情報のキャッシュの持ち時間
const CACHE_TTL: Duration = Duration::from_secs(300);
/// キャッシュの大きさの上限（元の JSON のバイト数で数える）
const CACHE_BUDGET: u64 = 512 << 20;

#[derive(Debug, Clone)]
pub struct Cfg {
    pub cooldown_s: i64,
    pub mal_file: PathBuf,
    pub mal_pubkey: String,
    /// 一覧がこれより古ければ確かめられないとみなす
    pub mal_max_age_s: i64,
    pub pause_file: PathBuf,
    pub work_dir: PathBuf,
    /// パッケージ情報（packument・索引）の上限
    pub max_meta: u64,
    /// tarball・配布ファイルの上限
    pub max_file: u64,
}

impl Cfg {
    #[cfg(test)]
    pub fn for_test(dir: &Path) -> Self {
        Cfg {
            cooldown_s: 0,
            mal_file: dir.join("mal.kmal.gz"),
            mal_pubkey: String::new(),
            mal_max_age_s: 7 * 86_400,
            pause_file: dir.join("pause"),
            work_dir: dir.join("work"),
            max_meta: 64 << 20,
            max_file: 64 << 20,
        }
    }
}

/// 一時的な素通し
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pause {
    pub until: i64,
}

impl Pause {
    pub fn until_text(&self) -> String {
        chrono::DateTime::from_timestamp(self.until, 0)
            .map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string())
            .unwrap_or_default()
    }
}

/// 素通しのファイルを読む。root の持ち物で、ほかの人が書けず、リンクでないものだけを信じる。
/// 中身は `until=<UNIX 秒>`。期限は今から最長 1 時間に切り詰める
pub fn read_pause(path: &Path, now: i64) -> Option<Pause> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(path).ok()?;
    if !md.file_type().is_file() || md.uid() != 0 || md.mode() & 0o022 != 0 || md.len() > 256 {
        return None;
    }
    let t = std::fs::read_to_string(path).ok()?;
    let until: i64 = t.trim().strip_prefix("until=")?.parse().ok()?;
    (until > now).then_some(Pause { until: until.min(now + MAX_PAUSE_S) })
}

struct Cached {
    at: Instant,
    size: u64,
    doc: Option<Arc<Value>>,
}

pub struct State {
    pub cfg: Cfg,
    mal: RwLock<Option<Arc<MalDb>>>,
    mal_mtime: Mutex<Option<SystemTime>>,
    mal_error: Mutex<Option<String>>,
    cache: Mutex<HashMap<String, Cached>>,
    test_now: AtomicI64,
    test_pause: Mutex<Option<Option<i64>>>,
    tmp_seq: AtomicU64,
    pub served: AtomicU64,
    pub blocked: AtomicU64,
    last_pause: Mutex<Option<i64>>,
}

impl State {
    pub fn new(cfg: Cfg) -> Self {
        State {
            cfg,
            mal: RwLock::new(None),
            mal_mtime: Mutex::new(None),
            mal_error: Mutex::new(None),
            cache: Mutex::new(HashMap::new()),
            test_now: AtomicI64::new(0),
            test_pause: Mutex::new(None),
            tmp_seq: AtomicU64::new(0),
            served: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            last_pause: Mutex::new(None),
        }
    }

    pub fn now(&self) -> i64 {
        match self.test_now.load(Ordering::Relaxed) {
            0 => chrono::Utc::now().timestamp(),
            t => t,
        }
    }

    pub fn mal(&self) -> Option<Arc<MalDb>> {
        self.mal.read().ok()?.clone()
    }

    /// 一覧のファイルが変わっていれば読み直す（署名を確かめる）。読めなければ前のものを使い続ける
    pub fn reload_mal(&self) {
        let mtime = std::fs::metadata(&self.cfg.mal_file).and_then(|m| m.modified()).ok();
        {
            let mut last = self.mal_mtime.lock().unwrap();
            if mtime.is_none() || *last == mtime {
                if mtime.is_none() && self.mal_error.lock().unwrap().is_none() {
                    *self.mal_error.lock().unwrap() = Some(format!("{} がありません", self.cfg.mal_file.display()));
                }
                return;
            }
            *last = mtime;
        }
        match kanmon_core::mal::load_file(&self.cfg.mal_file, &self.cfg.mal_pubkey) {
            Ok(db) => {
                eprintln!("kanmon-guard: 悪性パッケージの一覧を読みました（{} 件）", db.len());
                *self.mal.write().unwrap() = Some(Arc::new(db));
                *self.mal_error.lock().unwrap() = None;
            }
            Err(e) => {
                eprintln!("kanmon-guard: 悪性パッケージの一覧を読めません（前のものを使います）: {e:#}");
                *self.mal_error.lock().unwrap() = Some(format!("{e:#}"));
            }
        }
    }

    pub fn paused(&self) -> Option<Pause> {
        if let Some(t) = *self.test_pause.lock().unwrap() {
            return t.map(|until| Pause { until });
        }
        read_pause(&self.cfg.pause_file, self.now())
    }

    /// 素通しが新しく始まったら、その期限を返す（kanmond に一度だけ知らせるため）
    pub fn pause_started(&self) -> Option<Pause> {
        let p = self.paused();
        let mut last = self.last_pause.lock().unwrap();
        let cur = p.map(|x| x.until);
        if cur == *last {
            return None;
        }
        *last = cur;
        p
    }

    fn cached(&self, key: &str, fetch: impl FnOnce() -> Result<Option<(Value, u64)>>) -> Result<Option<Arc<Value>>> {
        {
            let c = self.cache.lock().unwrap();
            if let Some(x) = c.get(key) {
                if x.at.elapsed() < CACHE_TTL {
                    return Ok(x.doc.clone());
                }
            }
        }
        let got = fetch()?;
        let size = got.as_ref().map(|(_, s)| *s).unwrap_or(0);
        let doc = got.map(|(v, _)| Arc::new(v));
        let mut c = self.cache.lock().unwrap();
        c.retain(|_, x| x.at.elapsed() < CACHE_TTL);
        while c.values().map(|x| x.size).sum::<u64>() + size > CACHE_BUDGET {
            let Some(oldest) = c.iter().min_by_key(|(_, x)| x.at).map(|(k, _)| k.clone()) else { break };
            c.remove(&oldest);
        }
        if size <= CACHE_BUDGET {
            c.insert(key.to_string(), Cached { at: Instant::now(), size, doc: doc.clone() });
        }
        Ok(doc)
    }

    /// npm の packument（上流のまま、絞り込む前）。無ければ None
    pub fn npm_doc(&self, f: &dyn Fetcher, name: &str) -> Result<Option<Arc<Value>>> {
        let max = self.cfg.max_meta;
        self.cached(&format!("npm:{name}"), || {
            let url = format!("https://registry.npmjs.org/{}", name.replacen('/', "%2f", 1));
            match f.get_accept(&url, "application/json", max) {
                Ok(b) => {
                    let v: Value = serde_json::from_slice(&b).context("パッケージ情報を JSON として読めません")?;
                    Ok(Some((v, b.len() as u64)))
                }
                Err(e) if kanmon_net::status_of(&e) == Some(404) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }

    /// PyPI の JSON の索引（PEP 691、上流のまま）。無ければ None
    pub fn pypi_doc(&self, f: &dyn Fetcher, project: &str) -> Result<Option<Arc<Value>>> {
        let max = self.cfg.max_meta;
        self.cached(&format!("pypi:{project}"), || {
            let url = format!("https://pypi.org/simple/{project}/");
            match f.get_accept(&url, "application/vnd.pypi.simple.v1+json", max) {
                Ok(b) => {
                    let v: Value = serde_json::from_slice(&b).context("索引を JSON として読めません")?;
                    Ok(Some((v, b.len() as u64)))
                }
                Err(e) if kanmon_net::status_of(&e) == Some(404) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }

    /// RubyGems の compact index の `/info/<名前>`（上流のまま。文字列として持つ）。無ければ None（v0.5.19）
    pub fn gem_info(&self, f: &dyn Fetcher, name: &str) -> Result<Option<Arc<Value>>> {
        let max = self.cfg.max_meta;
        self.cached(&format!("gem:{name}"), || match f.get(&format!("https://rubygems.org/info/{name}"), max) {
            Ok(b) => {
                let t = String::from_utf8(b).context("compact index を文字として読めません")?;
                let n = t.len() as u64;
                Ok(Some((Value::String(t), n)))
            }
            Err(e) if kanmon_net::status_of(&e) == Some(404) => Ok(None),
            Err(e) => Err(e),
        })
    }

    /// 作業用の一時ファイル（自分だけが読み書きでき、作ってすぐ名前を消す）
    pub fn temp_file(&self) -> Result<std::fs::File> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.cfg.work_dir)?;
        let n = self.tmp_seq.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
        let p = self.cfg.work_dir.join(format!("dl-{}-{n}-{nanos}", std::process::id()));
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)
            .with_context(|| format!("一時ファイル {}", p.display()))?;
        if std::fs::remove_file(&p).is_err() {
            bail!("一時ファイルを消せません: {}", p.display());
        }
        Ok(f)
    }

    pub fn status_json(&self) -> Value {
        let now = self.now();
        let db = self.mal();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "cooldown_s": self.cfg.cooldown_s,
            "mal": {
                "file": self.cfg.mal_file.display().to_string(),
                "count": db.as_ref().map(|d| d.len()),
                "generated": db.as_ref().map(|d| d.generated),
                "fresh": db.as_ref().is_some_and(|d| now - d.generated <= self.cfg.mal_max_age_s),
                "error": self.mal_error.lock().unwrap().clone(),
            },
            "paused_until": self.paused().map(|p| p.until),
            "served": self.served.load(Ordering::Relaxed),
            "blocked": self.blocked.load(Ordering::Relaxed),
        })
    }

    #[cfg(test)]
    pub fn set_mal_for_test(&self, db: MalDb) {
        *self.mal.write().unwrap() = Some(Arc::new(db));
    }
    #[cfg(test)]
    pub fn set_now_for_test(&self, t: i64) {
        self.test_now.store(t, Ordering::Relaxed);
    }
    #[cfg(test)]
    pub fn set_pause_for_test(&self, until: Option<i64>) {
        *self.test_pause.lock().unwrap() = Some(until);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pause_file_rules() {
        let d = std::env::temp_dir().join(format!("kg-pf-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("pause");
        assert_eq!(read_pause(&p, 100), None);
        std::fs::write(&p, "until=5000\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let root = unsafe { libc::geteuid() } == 0;
        // root の持ち物だけを信じる（root でテストしたときは期限を 1 時間に切り詰める）
        assert_eq!(read_pause(&p, 100), root.then_some(Pause { until: 100 + MAX_PAUSE_S }));
        assert_eq!(read_pause(&p, 6000), None);
        if root {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert_eq!(read_pause(&p, 100), None);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn temp_files_are_unlinked() {
        let d = std::env::temp_dir().join(format!("kg-tmp-{}", std::process::id()));
        let st = State::new(Cfg::for_test(&d));
        let mut f = st.temp_file().unwrap();
        std::io::Write::write_all(&mut f, b"x").unwrap();
        assert_eq!(std::fs::read_dir(d.join("work")).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }
}
