//! ローカル LLM のモデルの検査（v0.5.11）の、見張りと検査の呼び出し。
//!
//! - 置き場（Hugging Face のキャッシュ・Ollama・LM Studio・llama.cpp・設定の roots）の名前・大きさ・更新時刻だけを見る。
//!   kanmond（root）はモデルの中身を読まない（Ollama のマニフェストだけは小さな JSON として読む）
//! - 書き込みが落ち着いたら（2 回続けて同じ大きさ・時刻で、最後の更新から settle_s 秒）、
//!   ファイルの持ち主のユーザーで hf-model-audit を呼ぶ（root では動かさない。環境変数は消し、シェルを通さない）
//! - 調べた結果は data_dir/model-state.json に残し、同じものは調べ直さない（版が上がったとき・rescan_days ごとを除く）

use crate::config::ModelCfg;
use kanmon_core::model::{self, Report};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

/// 検査の結果（monitor がイベントにする）
#[derive(Debug, Clone)]
pub struct ModelResult {
    /// 表示用のパス（HF は snapshots の名前）
    pub path: String,
    pub size: u64,
    pub source: String,
    pub repo: Option<String>,
    /// CRITICAL / WARN / OK / error / unscanned
    pub verdict: String,
    pub report: Option<Report>,
    pub error: String,
    pub auditor_version: Option<String>,
    pub scanned_at: i64,
}

pub enum ModelMsg {
    Result(Box<ModelResult>),
    /// 危険と判定したモデルの、最後の判定時刻（起動時に送る。M4・M5 の前提）
    AlertSince(Option<i64>),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Entry {
    size: u64,
    mtime: i64,
    verdict: String,
    scanned_at: i64,
    #[serde(default)]
    auditor_version: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StateFile {
    entries: HashMap<String, Entry>,
}

/// 調べる対象
#[derive(Debug, Clone, PartialEq)]
enum Target {
    /// GGUF のファイル（key は実体のパス）
    Gguf { key: PathBuf, shown: String, repo: Option<String>, source: &'static str },
    /// Ollama のテンプレート（マニフェストの集まりが変わったら host --no-walk で調べる）
    OllamaTemplates { home: PathBuf, key: PathBuf },
}

impl Target {
    fn key(&self) -> &Path {
        match self {
            Target::Gguf { key, .. } | Target::OllamaTemplates { key, .. } => key,
        }
    }
}

/// ディレクトリを深さを限って歩き、条件に合うファイルを集める（リンクは root の外へはたどらない）
fn walk(root: &Path, depth: usize, out: &mut Vec<PathBuf>, keep: &dyn Fn(&Path) -> bool) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for e in rd.flatten().take(10_000) {
        let p = e.path();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_dir() {
            if depth > 0 {
                walk(&p, depth - 1, out, keep);
            }
        } else if (ft.is_file() || ft.is_symlink()) && keep(&p) {
            out.push(p);
        }
    }
}

fn is_gguf_name(p: &Path) -> bool {
    let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    n.to_ascii_lowercase().ends_with(".gguf") && !model::is_partial(n)
}

/// 実体のパス（リンクは base の中を指すときだけたどる）
fn real_inside(p: &Path, base: &Path) -> Option<PathBuf> {
    let r = std::fs::canonicalize(p).ok()?;
    let b = std::fs::canonicalize(base).ok()?;
    r.starts_with(&b).then_some(r)
}

/// 置き場を探す
fn discover(homes: &[PathBuf], roots: &[PathBuf]) -> Vec<Target> {
    let mut out = vec![];
    let mut seen = std::collections::HashSet::new();
    let mut push = |t: Target, out: &mut Vec<Target>| {
        if seen.insert(t.key().to_path_buf()) {
            out.push(t);
        }
    };
    let mut ollama_dirs: Vec<(PathBuf, PathBuf)> = vec![];
    for h in homes {
        // Hugging Face のキャッシュ：models--owner--name/snapshots/<rev>/…/*.gguf（実体は blobs/）
        let hub = h.join(".cache/huggingface/hub");
        let mut files = vec![];
        walk(&hub, 5, &mut files, &is_gguf_name);
        for f in files {
            if let Some(real) = real_inside(&f, &hub) {
                let shown = f.display().to_string();
                let pl = model::classify(&shown);
                push(Target::Gguf { key: real, shown, repo: pl.repo, source: "hf_cache" }, &mut out);
            }
        }
        // LM Studio・llama.cpp・Jan・GPT4All
        for (rel, depth) in [
            (".lmstudio/models", 4),
            (".cache/lm-studio/models", 4),
            ("Library/Caches/llama.cpp", 2),
            (".cache/llama.cpp", 2),
            ("jan/models", 4),
            ("Library/Application Support/nomic.ai/GPT4All", 2),
            (".local/share/nomic.ai/GPT4All", 2),
        ] {
            let base = h.join(rel);
            let mut files = vec![];
            walk(&base, depth, &mut files, &is_gguf_name);
            for f in files {
                if let Some(real) = real_inside(&f, &base) {
                    let shown = f.display().to_string();
                    let pl = model::classify(&shown);
                    push(Target::Gguf { key: real, shown, repo: pl.repo, source: pl.source }, &mut out);
                }
            }
        }
        ollama_dirs.push((h.clone(), h.join(".ollama/models")));
    }
    if cfg!(target_os = "linux") {
        for sys in ["/usr/share/ollama", "/var/lib/ollama"] {
            ollama_dirs.push((PathBuf::from(sys), PathBuf::from(sys).join(".ollama/models")));
        }
    }
    for (home, base) in ollama_dirs {
        let man = base.join("manifests");
        let mut files = vec![];
        walk(&man, 6, &mut files, &|p| {
            std::fs::symlink_metadata(p).map(|m| m.is_file() && m.len() < 65_536).unwrap_or(false)
        });
        if files.is_empty() {
            continue;
        }
        for f in &files {
            let Ok(text) = std::fs::read_to_string(f) else { continue };
            let rel = f.strip_prefix(&man).map(|r| r.display().to_string()).unwrap_or_default();
            let name = model::ollama_model_name(&rel);
            for d in model::ollama_model_layers(&text) {
                let blob = base.join("blobs").join(model::ollama_blob_name(&d));
                if let Some(real) = real_inside(&blob, &base) {
                    push(
                        Target::Gguf {
                            key: real,
                            shown: format!("{}（{name}）", blob.display()),
                            repo: Some(name.clone()),
                            source: "ollama",
                        },
                        &mut out,
                    );
                }
            }
        }
        push(Target::OllamaTemplates { home, key: man }, &mut out);
    }
    for r in roots {
        let mut files = vec![];
        walk(r, 4, &mut files, &is_gguf_name);
        for f in files {
            if let Some(real) = real_inside(&f, r) {
                let shown = f.display().to_string();
                let pl = model::classify(&shown);
                push(Target::Gguf { key: real, shown, repo: pl.repo, source: pl.source }, &mut out);
            }
        }
    }
    out
}

/// 対象の（大きさ, 更新時刻, 持ち主の uid）。Ollama のテンプレートはマニフェストの数と最新の時刻
fn observe(t: &Target) -> Option<(u64, i64, u32)> {
    match t {
        Target::Gguf { key, .. } => {
            let m = std::fs::metadata(key).ok()?;
            m.is_file().then(|| (m.len(), m.mtime(), m.uid()))
        }
        Target::OllamaTemplates { key, .. } => {
            let mut files = vec![];
            walk(key, 6, &mut files, &|_| true);
            let mt = files.iter().filter_map(|f| std::fs::symlink_metadata(f).ok()).map(|m| m.mtime()).max()?;
            let uid = std::fs::metadata(key).ok()?.uid();
            Some((files.len() as u64, mt, uid))
        }
    }
}

struct User {
    uid: u32,
    gid: u32,
    home: PathBuf,
}

fn user_of(uid: u32) -> Option<User> {
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return None;
        }
        let home = if (*pw).pw_dir.is_null() {
            PathBuf::from("/")
        } else {
            PathBuf::from(std::ffi::CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned())
        };
        Some(User { uid, gid: (*pw).pw_gid, home })
    }
}

/// 検査を動かすユーザー：ファイルの持ち主。root なら置き場の持ち主、それも root なら nobody
fn runner_for(key: &Path, owner: u32) -> Option<User> {
    if owner != 0 {
        return user_of(owner);
    }
    for anc in key.ancestors().skip(1).take(6) {
        if let Ok(m) = std::fs::metadata(anc) {
            if m.uid() != 0 {
                return user_of(m.uid());
            }
        }
    }
    crate::guardlink::uid_of("nobody").and_then(user_of)
}

/// hf-model-audit を探す（設定 → 持ち主の ~/.local/bin → 共通の場所）
fn find_auditor(cfg: &ModelCfg, u: &User) -> Option<PathBuf> {
    let mut c: Vec<PathBuf> = vec![];
    if !cfg.auditor.is_empty() {
        c.push(cfg.auditor.clone().into());
    } else {
        c.push(u.home.join(".local/bin/hf-model-audit"));
        for p in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
            c.push(Path::new(p).join("hf-model-audit"));
        }
    }
    c.into_iter().find(|p| std::fs::metadata(p).map(|m| m.is_file() && m.mode() & 0o111 != 0).unwrap_or(false))
}

/// 持ち主のユーザーで動かす（root では動かさない）。終了コードと標準出力・標準エラー
fn run_as(u: &User, exe: &Path, args: &[&str], timeout: Duration) -> Result<(i32, String, String), String> {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    if u.uid == 0 {
        return Err("root では動かしません".into());
    }
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin")
        .env("HOME", &u.home)
        .env("NO_COLOR", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .env("LANG", "en_US.UTF-8")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .uid(u.uid)
        .gid(u.gid);
    // 優先度を下げる（std は root から uid を変えるとき、補助グループも外す）
    unsafe {
        cmd.pre_exec(|| {
            libc::setpriority(libc::PRIO_PROCESS, 0, 10);
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("起動できません: {e}"))?;
    let mut so = child.stdout.take().expect("piped");
    let mut se = child.stderr.take().expect("piped");
    let ho = std::thread::spawn(move || {
        let mut b = vec![];
        let _ = (&mut so).take(model::REPORT_MAX as u64 + 1).read_to_end(&mut b);
        b
    });
    let he = std::thread::spawn(move || {
        let mut b = vec![];
        let _ = (&mut se).take(64 * 1024).read_to_end(&mut b);
        b
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{} 秒で終わらないので止めました", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => return Err(format!("{e}")),
        }
    };
    let out = String::from_utf8_lossy(&ho.join().unwrap_or_default()).into_owned();
    let err = String::from_utf8_lossy(&he.join().unwrap_or_default()).into_owned();
    Ok((status.code().unwrap_or(-1), out, err))
}

/// 1 件を調べる
fn audit(
    cfg: &ModelCfg,
    t: &Target,
    owner: u32,
    versions: &mut HashMap<PathBuf, Option<String>>,
) -> (String, Option<Report>, String, Option<String>) {
    let Some(u) = runner_for(t.key(), owner) else {
        return ("unscanned".into(), None, "検査を動かすユーザーが分かりません".into(), None);
    };
    let Some(exe) = find_auditor(cfg, &u) else {
        return (
            "unscanned".into(),
            None,
            "hf-model-audit が見つかりません（[model] auditor か ~/.local/bin）".into(),
            None,
        );
    };
    let timeout = Duration::from_secs(cfg.timeout_s.max(10));
    let ver = versions
        .entry(exe.clone())
        .or_insert_with(|| {
            run_as(&u, &exe, &["--version"], Duration::from_secs(30))
                .ok()
                .map(|(_, o, _)| o.trim().chars().filter(|c| !c.is_control()).take(40).collect::<String>())
                .filter(|s| !s.is_empty())
        })
        .clone();
    let key = t.key().display().to_string();
    let args: Vec<&str> = match t {
        Target::Gguf { .. } => vec!["gguf", "--json", "--tail-limit", &cfg.tail_limit, &key],
        Target::OllamaTemplates { .. } => vec!["host", "--no-walk", "--json"],
    };
    let u = match t {
        // Ollama のテンプレートは、その置き場のホームで host を動かす
        Target::OllamaTemplates { home, .. } => User { home: home.clone(), ..u },
        _ => u,
    };
    match run_as(&u, &exe, &args, timeout) {
        Ok((code, out, err)) if (0..=2).contains(&code) => match model::parse_reports(&out) {
            Ok(mut rs) if !rs.is_empty() => {
                let r = rs.remove(0);
                let r = if matches!(t, Target::OllamaTemplates { .. }) { model::ollama_only(r) } else { r };
                if model::unreadable_only(&r) {
                    // 中身が怪しいのではなく、検査を動かすユーザーに読む権限が無い
                    return (
                        "error".into(),
                        Some(r),
                        format!("uid {} のユーザーでは読めません（検査は持ち主のユーザーで動かします）", u.uid),
                        ver,
                    );
                }
                (r.verdict.clone(), Some(r), String::new(), ver)
            }
            Ok(_) => ("error".into(), None, "結果が空です".into(), ver),
            Err(e) => (
                "error".into(),
                None,
                format!("結果を読めません: {e}（{}）", err.chars().take(160).collect::<String>()),
                ver,
            ),
        },
        Ok((code, _, err)) => (
            "error".into(),
            None,
            format!("hf-model-audit が終了コード {code}: {}", err.trim().chars().take(200).collect::<String>()),
            ver,
        ),
        Err(e) => ("error".into(), None, e, ver),
    }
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

/// 調べ直すか（前回と違う・版が上がった・期限が来た・前回は調べられなかった）
fn due(
    e: Option<&Entry>,
    size: u64,
    mtime: i64,
    now: i64,
    cfg: &ModelCfg,
    cur_ver: &Option<String>,
    auditor_found: bool,
) -> bool {
    let Some(e) = e else { return true };
    if e.size != size || e.mtime != mtime {
        return true;
    }
    if e.verdict == "unscanned" {
        return auditor_found;
    }
    if cur_ver.is_some() && e.auditor_version != *cur_ver {
        return true;
    }
    cfg.rescan_days > 0 && now - e.scanned_at > cfg.rescan_days as i64 * 86_400
}

/// 見張りのスレッド
pub fn spawn(cfg: ModelCfg, data_dir: PathBuf, tx: Sender<ModelMsg>) {
    let _ = std::thread::Builder::new().name("kanmon-model".into()).spawn(move || run(cfg, data_dir, tx));
}

fn run(cfg: ModelCfg, data_dir: PathBuf, tx: Sender<ModelMsg>) {
    let state_path = data_dir.join("model-state.json");
    let mut st = load_state(&state_path);
    let alert = st
        .entries
        .iter()
        .filter(|(p, e)| matches!(e.verdict.as_str(), "CRITICAL" | "WARN") && Path::new(p).exists())
        .map(|(_, e)| e.scanned_at)
        .max();
    let _ = tx.send(ModelMsg::AlertSince(alert));
    let mut seen: HashMap<PathBuf, (u64, i64)> = HashMap::new();
    let mut versions: HashMap<PathBuf, Option<String>> = HashMap::new();
    let mut logged_missing = false;
    loop {
        let homes = crate::persistwatch::user_homes();
        let roots = crate::persistwatch::expand_roots(&cfg.roots, &homes);
        let targets = discover(&homes, &roots);
        let now = chrono::Utc::now().timestamp();
        let mut changed = false;
        for t in &targets {
            let Some((size, mtime, owner)) = observe(t) else { continue };
            let key = t.key().to_path_buf();
            let prev = seen.insert(key.clone(), (size, mtime));
            let ks = key.display().to_string();
            let entry = st.entries.get(&ks);
            let found = runner_for(&key, owner).and_then(|u| find_auditor(&cfg, &u));
            let cur_ver = found.as_ref().and_then(|p| versions.get(p).cloned().flatten());
            if !due(entry, size, mtime, now, &cfg, &cur_ver, found.is_some()) {
                continue;
            }
            if !model::settled(prev, (size, mtime), now, cfg.settle_s as i64) {
                continue;
            }
            if found.is_none() && entry.is_some_and(|e| e.verdict == "unscanned") {
                continue;
            }
            let (verdict, report, error, ver) = audit(&cfg, t, owner, &mut versions);
            if verdict == "unscanned" && !logged_missing {
                crate::logln!("モデルの検査：{error}。新しいモデルは「未検査」として記録します");
                logged_missing = true;
            }
            st.entries.insert(
                ks,
                Entry { size, mtime, verdict: verdict.clone(), scanned_at: now, auditor_version: ver.clone() },
            );
            changed = true;
            let (path, repo, source) = match t {
                Target::Gguf { shown, repo, source, .. } => (shown.clone(), repo.clone(), source.to_string()),
                Target::OllamaTemplates { key, .. } => (key.display().to_string(), None, "ollama_template".to_string()),
            };
            // Ollama のテンプレートは、問題が無ければ記録しない（マニフェストが増えるたびに出さない）
            if matches!(t, Target::OllamaTemplates { .. }) && verdict == "OK" {
                continue;
            }
            let _ = tx.send(ModelMsg::Result(Box::new(ModelResult {
                path,
                size: if matches!(t, Target::Gguf { .. }) { size } else { 0 },
                source,
                repo,
                verdict,
                report,
                error,
                auditor_version: ver,
                scanned_at: now,
            })));
        }
        // 消えたものは忘れる
        let before = st.entries.len();
        st.entries.retain(|p, _| Path::new(p).exists());
        if changed || st.entries.len() != before {
            save_state(&state_path, &st);
        }
        std::thread::sleep(Duration::from_secs(cfg.interval_s.max(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn due_rules() {
        let cfg = ModelCfg::default();
        let e =
            Entry { size: 10, mtime: 5, verdict: "OK".into(), scanned_at: 1000, auditor_version: Some("0.1.2".into()) };
        let v = Some("0.1.2".to_string());
        assert!(due(None, 10, 5, 2000, &cfg, &v, true));
        assert!(!due(Some(&e), 10, 5, 2000, &cfg, &v, true));
        assert!(due(Some(&e), 11, 5, 2000, &cfg, &v, true));
        assert!(due(Some(&e), 10, 5, 2000, &cfg, &Some("0.1.3".into()), true));
        assert!(due(Some(&e), 10, 5, 1000 + 8 * 86_400, &cfg, &v, true));
        let un = Entry { verdict: "unscanned".into(), ..e };
        assert!(!due(Some(&un), 10, 5, 2000, &cfg, &None, false));
        assert!(due(Some(&un), 10, 5, 2000, &cfg, &None, true));
    }

    #[test]
    fn discovers_hf_and_custom_and_ollama() {
        let d = std::env::temp_dir().join(format!("kmw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let hub = d.join("h/.cache/huggingface/hub/models--o--n");
        std::fs::create_dir_all(hub.join("blobs")).unwrap();
        std::fs::create_dir_all(hub.join("snapshots/rev")).unwrap();
        std::fs::write(hub.join("blobs/abc"), b"GGUF").unwrap();
        std::os::unix::fs::symlink("../../blobs/abc", hub.join("snapshots/rev/q4.gguf")).unwrap();
        std::fs::write(hub.join("snapshots/rev/q5.gguf.incomplete"), b"x").unwrap();
        // 外を指すリンクはたどらない
        std::os::unix::fs::symlink("/etc/hosts", hub.join("snapshots/rev/evil.gguf")).unwrap();
        let om = d.join("h/.ollama/models");
        let hx = "b".repeat(64);
        std::fs::create_dir_all(om.join("manifests/registry.ollama.ai/library/llama3")).unwrap();
        std::fs::create_dir_all(om.join("blobs")).unwrap();
        std::fs::write(
            om.join("manifests/registry.ollama.ai/library/llama3/latest"),
            format!(r#"{{"layers":[{{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:{hx}"}}]}}"#),
        )
        .unwrap();
        std::fs::write(om.join(format!("blobs/sha256-{hx}")), b"GGUF").unwrap();
        let custom = d.join("models");
        std::fs::create_dir_all(&custom).unwrap();
        std::fs::write(custom.join("m.gguf"), b"GGUF").unwrap();
        let ts = discover(&[d.join("h")], std::slice::from_ref(&custom));
        let mut got: Vec<(String, Option<String>)> = ts
            .iter()
            .filter_map(|t| match t {
                Target::Gguf { source, repo, .. } => Some((source.to_string(), repo.clone())),
                _ => None,
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("custom".into(), None),
                ("hf_cache".into(), Some("o/n".into())),
                ("ollama".into(), Some("llama3:latest".into()))
            ]
        );
        assert!(ts.iter().any(|t| matches!(t, Target::OllamaTemplates { .. })));
        let obs = observe(&ts[0]).unwrap();
        assert_eq!(obs.0, 4);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn never_runs_as_root() {
        let u = User { uid: 0, gid: 0, home: "/".into() };
        assert!(run_as(&u, Path::new("/bin/true"), &[], Duration::from_secs(1)).is_err());
    }
}
