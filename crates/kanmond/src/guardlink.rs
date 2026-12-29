//! kanmon guard（v0.5.10）からの判定を受けるソケット。
//!
//! - Unix ドメインソケット。1 行 1 件の JSON（`kanmon_core::guard::parse_msg` で検証）
//! - 接続相手の uid を検証する：root・guard の専用ユーザー（`[guard] user`）・`[guard] allowed_uids` のみ
//! - 状態ソケット（読み取り専用）とは別にする。こちらは書き込み（イベントを足す）ができるので、受ける相手を絞る
//! - 1 行の長さ・1 秒あたりの件数に上限を置く（溢れたら捨てる）

use anyhow::{Context, Result};
use kanmon_core::guard::{parse_msg, wants_ack, GuardMsg, MSG_MAX};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 知らせを受けたその場で探した、頼んだプロセスと親（送信元ポートごと）
pub struct Capture {
    pub pid: u32,
    /// 頼んだプロセスと、その親（最大 8 段）
    pub chain: Vec<crate::procinfo::ProcInfo>,
    pub at: Instant,
}

pub type Captures = Arc<Mutex<HashMap<u16, Capture>>>;

/// 覚えておく長さ・数
const CAPTURE_TTL: Duration = Duration::from_secs(60);
const CAPTURE_MAX: usize = 1024;

/// 送信元ポートから頼んだプロセスを探し、終わる前に情報を取っておく（同じポートは 1 回だけ）
fn capture(caps: &Captures, client: u16, guard: u16) {
    if caps.lock().map(|m| m.contains_key(&client)).unwrap_or(true) {
        return;
    }
    let t0 = Instant::now();
    let Some(pid) = crate::sockets::guard_client_pid(client, guard) else {
        capture_failed(client, "接続の一覧に見つからない", t0);
        return;
    };
    let mut chain = vec![];
    let mut cur = pid;
    for _ in 0..9 {
        let Some(i) = crate::procinfo::read(cur) else { break };
        let next = i.ppid;
        chain.push(i);
        if next == 0 || next == cur || cur == 1 {
            break;
        }
        cur = next;
    }
    if chain.is_empty() {
        capture_failed(client, &format!("pid {pid} の情報を読めない"), t0);
        return;
    }
    if let Ok(mut m) = caps.lock() {
        if m.len() >= CAPTURE_MAX {
            m.retain(|_, c| c.at.elapsed() < CAPTURE_TTL);
        }
        if m.len() < CAPTURE_MAX {
            m.insert(client, Capture { pid, chain, at: Instant::now() });
        }
    }
}

/// 頼み手を探せなかったことを、起動から 20 回まで記録する（原因の調べ用。多いと埋もれるので上限を置く）
fn capture_failed(client: u16, why: &str, t0: Instant) {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    if N.fetch_add(1, Ordering::Relaxed) < 20 {
        crate::logln!("guard の頼み手を探せません（送信元ポート {client}：{why}、{} ms）", t0.elapsed().as_millis());
    }
}

/// 1 接続・1 秒あたりの上限
const PER_SEC: u32 = 200;

/// ユーザー名から uid を引く
pub fn uid_of(user: &str) -> Option<u32> {
    let c = std::ffi::CString::new(user).ok()?;
    let p = unsafe { libc::getpwnam(c.as_ptr()) };
    if p.is_null() {
        None
    } else {
        Some(unsafe { (*p).pw_uid })
    }
}

/// 受けてよい uid か
pub fn allowed(uid: u32, list: &[u32]) -> bool {
    uid == 0 || list.contains(&uid)
}

/// 1 行ずつ読む（上限を超えた行は捨てる）。読み終えたら None
fn read_line(r: &mut BufReader<UnixStream>, buf: &mut Vec<u8>) -> Option<bool> {
    buf.clear();
    let n = r.by_ref().take(MSG_MAX as u64 + 1).read_until(b'\n', buf).ok()?;
    if n == 0 {
        return None;
    }
    if buf.last() != Some(&b'\n') {
        // 長すぎる行：改行まで読み捨てる
        let mut junk = vec![];
        loop {
            junk.clear();
            let k = r.by_ref().take(64 * 1024).read_until(b'\n', &mut junk).ok()?;
            if k == 0 {
                return None;
            }
            if junk.last() == Some(&b'\n') {
                return Some(false);
            }
        }
    }
    Some(true)
}

fn handle(s: UnixStream, list: &[u32], tx: &SyncSender<GuardMsg>, caps: &Captures, guard_port: u16) {
    let uid = crate::status::peer_uid(&s);
    if !uid.is_some_and(|u| allowed(u, list)) {
        crate::logln!("guard のソケット：許可していない uid {:?} からの接続を閉じました", uid);
        return;
    }
    // 返事（探し終えた）を書くための片割れ
    let mut w = s.try_clone().ok();
    let mut r = BufReader::new(s);
    let mut buf = vec![];
    let mut window = Instant::now();
    let mut count = 0u32;
    let mut dropped = 0u32;
    while let Some(ok) = read_line(&mut r, &mut buf) {
        if window.elapsed().as_secs() >= 1 {
            if dropped > 0 {
                crate::logln!("guard のソケット：多すぎるので {dropped} 件を捨てました");
            }
            window = Instant::now();
            count = 0;
            dropped = 0;
        }
        count += 1;
        if !ok || count > PER_SEC {
            dropped += 1;
            continue;
        }
        let Ok(line) = std::str::from_utf8(&buf) else { continue };
        match parse_msg(line.trim_end()) {
            Ok(m) => {
                let port = match &m {
                    GuardMsg::Client { client_port, .. } => Some(*client_port),
                    GuardMsg::Decision { client_port, .. } => *client_port,
                    GuardMsg::Pause { .. } => None,
                };
                if let Some(p) = port {
                    capture(caps, p, guard_port);
                }
                // guard は探し終えるまで応答を待っている（頼み手が終わらないうちに探すため）
                if matches!(m, GuardMsg::Client { .. }) && wants_ack(line.trim_end()) {
                    if let Some(w) = w.as_mut() {
                        let _ = w.write_all(b"ok\n");
                    }
                }
                // 止めた判定は捨てない（受け手が詰まっていたら待つ）。ほかは詰まっていたら捨てる
                match tx.try_send(m) {
                    Err(TrySendError::Full(m)) if matches!(m, GuardMsg::Decision { block: true, .. }) => {
                        let _ = tx.send(m);
                    }
                    Err(TrySendError::Full(_)) => dropped += 1,
                    _ => {}
                }
            }
            Err(_) => dropped += 1,
        }
    }
}

/// ソケットを開いて受け始める
pub fn serve(
    path: &Path,
    list: Vec<u32>,
    tx: SyncSender<GuardMsg>,
    caps: Captures,
    guard_port: u16,
) -> Result<PathBuf> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("mkdir {}", dir.display()))?;
    }
    if let Ok(md) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        if md.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            anyhow::bail!("{} はソケットではありません。削除しません", path.display());
        }
    }
    let listener = UnixListener::bind(path).with_context(|| format!("bind {}", path.display()))?;
    {
        use std::os::unix::fs::PermissionsExt;
        // guard の専用ユーザーがつなげるよう誰でも接続可。uid の検証は接続後に行う
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    }
    std::thread::Builder::new().name("guard-link".into()).spawn(move || {
        for s in listener.incoming().flatten() {
            let (list, tx, caps) = (list.clone(), tx.clone(), caps.clone());
            // guard は 1 本つなぎっぱなしにする。念のため接続ごとにスレッドを分ける
            let _ = std::thread::Builder::new()
                .name("guard-conn".into())
                .spawn(move || handle(s, &list, &tx, &caps, guard_port));
        }
    })?;
    Ok(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn roundtrip_and_limits() {
        let p = std::env::temp_dir().join(format!("kg-link-{}.sock", std::process::id()));
        let me = unsafe { libc::geteuid() };
        let (tx, rx) = std::sync::mpsc::sync_channel(100);
        serve(&p, vec![me], tx, Captures::default(), 18873).unwrap();
        let mut c = UnixStream::connect(&p).unwrap();
        let good = r#"{"v":1,"type":"pause","ts":1,"until":99}"#;
        writeln!(c, "{}", "x".repeat(MSG_MAX + 10)).unwrap();
        writeln!(c, "garbage").unwrap();
        writeln!(c, "{good}").unwrap();
        drop(c);
        let m = rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        assert_eq!(m, GuardMsg::Pause { ts: 1, until: 99 });
        assert!(rx.try_recv().is_err());
        // 返事を待つ知らせには「ok」を返す（探せなくても返す）
        let mut c = UnixStream::connect(&p).unwrap();
        writeln!(c, r#"{{"v":1,"type":"client","ts":2,"client_port":65000,"ack":true}}"#).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        let mut got = String::new();
        BufReader::new(c.try_clone().unwrap()).read_line(&mut got).unwrap();
        assert_eq!(got, "ok\n");
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap(),
            GuardMsg::Client { ts: 2, client_port: 65000 }
        );
        assert!(allowed(0, &[]));
        assert!(!allowed(4_000_000_000, &[1]));
        assert_eq!(uid_of("root"), Some(0));
        assert_eq!(uid_of("no-such-user-kanmon"), None);
        let _ = std::fs::remove_file(&p);
    }
}
