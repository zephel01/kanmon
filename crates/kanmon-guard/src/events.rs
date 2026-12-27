//! 判定を kanmond に送る（kanmond の guard 用ソケット、1 行 1 件の JSON）。
//!
//! kanmond は送信元ポート（`client_port`）からパッケージマネージャのプロセスと親子を引き、イベントにする。
//! 送れなくても guard の動きは止めない（記録は guard の標準エラーにも残す）。

use crate::handler::Decision;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

/// 1 行の上限（kanmond 側と同じ）
pub const MAX_LINE: usize = 4096;

pub fn decision_line(d: &Decision, client_port: Option<u16>, ts: i64) -> Value {
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    json!({
        "v": 1,
        "type": "decision",
        "ts": ts,
        "eco": d.eco.as_str(),
        "name": cut(&d.name, 214),
        "version": d.version.as_deref().map(|v| cut(v, 64)),
        "block": d.block,
        "reason": d.reason,
        "id": d.id,
        "detail": cut(&d.detail, 400),
        "what": d.what,
        "client_port": client_port,
    })
}

/// 新しい接続の知らせ（判定の前に送り、kanmond に頼んだプロセスを探してもらう）。`ack` は返事を待つ印
pub fn client_line(port: u16, ts: i64, ack: bool) -> Value {
    if ack {
        json!({"v": 1, "type": "client", "ts": ts, "client_port": port, "ack": true})
    } else {
        json!({"v": 1, "type": "client", "ts": ts, "client_port": port})
    }
}

/// 返事を待つ上限。kanmond が探すのは macOS で 50〜100 ms、Linux で数 ms
pub const ACK_WAIT: Duration = Duration::from_millis(300);

pub fn pause_line(until: i64, ts: i64) -> Value {
    json!({"v": 1, "type": "pause", "ts": ts, "until": until})
}

#[derive(Clone)]
pub struct Sender(Option<SyncSender<Value>>, Option<PathBuf>);

impl Sender {
    pub fn none() -> Self {
        Sender(None, None)
    }

    /// 送り手のスレッドを立てる。`path` が None なら送らない
    pub fn start(path: Option<PathBuf>) -> Self {
        let Some(path) = path else { return Sender(None, None) };
        let (tx, rx) = sync_channel::<Value>(1000);
        let p = path.clone();
        let _ = std::thread::Builder::new().name("events".into()).spawn(move || run(p, rx));
        Sender(Some(tx), Some(path))
    }

    /// 新しい接続を知らせ、kanmond が頼んだプロセスを探し終えるのを待つ（最大 ACK_WAIT）。
    /// 頼み手（npm 等）はこの間、応答を待っているので終わらない。kanmond が無い・返事が無いときは待たずに進む。
    /// 待てたら true
    pub fn announce(&self, port: u16, ts: i64) -> bool {
        let Some(path) = &self.1 else { return false };
        let Ok(mut s) = UnixStream::connect(path) else {
            // 古い kanmond・止まっているとき：いつもの送り方で知らせだけ送る
            self.send(client_line(port, ts, false));
            return false;
        };
        let _ = s.set_write_timeout(Some(ACK_WAIT));
        let _ = s.set_read_timeout(Some(ACK_WAIT));
        let mut line = client_line(port, ts, true).to_string();
        line.push('\n');
        if s.write_all(line.as_bytes()).is_err() {
            return false;
        }
        let mut r = BufReader::new(s.take(64));
        let mut buf = String::new();
        r.read_line(&mut buf).is_ok_and(|_| buf.trim() == "ok")
    }

    pub fn send(&self, v: Value) {
        if let Some(tx) = &self.0 {
            if let Err(TrySendError::Full(_)) = tx.try_send(v) {
                eprintln!("kanmon-guard: kanmond への送信が詰まっています（1 件捨てました）");
            }
        }
    }
}

fn run(path: PathBuf, rx: Receiver<Value>) {
    let mut conn: Option<UnixStream> = None;
    let mut last_err: Option<Instant> = None;
    for v in rx {
        let mut line = v.to_string();
        if line.len() > MAX_LINE {
            continue;
        }
        line.push('\n');
        for _ in 0..2 {
            if conn.is_none() {
                conn = UnixStream::connect(&path).ok();
                if let Some(c) = &conn {
                    let _ = c.set_write_timeout(Some(Duration::from_millis(500)));
                }
            }
            match conn.as_mut().map(|c| c.write_all(line.as_bytes())) {
                Some(Ok(())) => break,
                _ => conn = None,
            }
        }
        if conn.is_none() && last_err.is_none_or(|t| t.elapsed() > Duration::from_secs(300)) {
            eprintln!("kanmon-guard: kanmond（{}）に判定を送れません", path.display());
            last_err = Some(Instant::now());
        }
    }
}
