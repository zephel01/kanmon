//! 判定を kanmond に送る（kanmond の guard 用ソケット、1 行 1 件の JSON）。
//!
//! kanmond は送信元ポート（`client_port`）からパッケージマネージャのプロセスと親子を引き、イベントにする。
//! 送れなくても guard の動きは止めない（記録は guard の標準エラーにも残す）。

use crate::handler::Decision;
use serde_json::{json, Value};
use std::io::Write;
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

/// 新しい接続の知らせ（判定の前に送り、kanmond に頼んだプロセスを探してもらう）
pub fn client_line(port: u16, ts: i64) -> Value {
    json!({"v": 1, "type": "client", "ts": ts, "client_port": port})
}

pub fn pause_line(until: i64, ts: i64) -> Value {
    json!({"v": 1, "type": "pause", "ts": ts, "until": until})
}

#[derive(Clone)]
pub struct Sender(Option<SyncSender<Value>>);

impl Sender {
    pub fn none() -> Self {
        Sender(None)
    }

    /// 送り手のスレッドを立てる。`path` が None なら送らない
    pub fn start(path: Option<PathBuf>) -> Self {
        let Some(path) = path else { return Sender(None) };
        let (tx, rx) = sync_channel::<Value>(1000);
        let _ = std::thread::Builder::new().name("events".into()).spawn(move || run(path, rx));
        Sender(Some(tx))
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
