//! kanmon-guard — 手元のレジストリの代理（npm・PyPI）。v0.5.10
//!
//! npm・pip の取得先を `http://127.0.0.1:18873/npm/`・`/pypi/simple/` に向けると（`kanmonctl guard setup`）、
//! 既知の悪性パッケージ（OpenSSF Malicious Packages）と公開直後の版を、入れる前に止める。
//! - 待ち受けは 127.0.0.1 だけ。上流へは検証付きの https（kanmon-net）。TLS は開かない（独自の認証局を使わない）
//! - 確かめられないとき（一覧が無い・古い、上流に届かない、ハッシュが合わない）は止める
//! - kanmond（root）とは別のプロセスで、権限なしの専用ユーザーで動かす（外から来る情報を root に読ませない）
//! - 判定は kanmond に送る（送信元ポートから、頼んだプロセスと親子を kanmond が引く）
//!
//! 使い方：
//!   kanmon-guard                         # 既定の場所・設定で動く（launchd・systemd から）
//!   kanmon-guard --cooldown-days 7 --listen 127.0.0.1:18873

mod events;
mod handler;
mod state;

use clap::Parser;
use handler::{Body, Req};
use state::{Cfg, State};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

#[derive(Parser)]
#[command(version, about = "kanmon guard：手元のレジストリの代理（npm・PyPI）")]
struct Args {
    /// 待ち受け（127.0.0.1 か [::1] だけ）
    #[arg(long, default_value = "127.0.0.1:18873")]
    listen: String,
    /// 公開からこの日数より新しい版を止める（0 で無効）
    #[arg(long, default_value_t = 3.0)]
    cooldown_days: f64,
    /// 悪性パッケージの一覧（kanmond が取って置く。署名 `<file>.minisig` も読む）
    #[arg(long)]
    mal_file: Option<PathBuf>,
    /// 一覧の署名の公開鍵（minisign、base64）。省略時は実行ファイルに埋め込んだもの
    #[arg(long)]
    mal_pubkey: Option<String>,
    /// 一覧がこの日数より古ければ止める
    #[arg(long, default_value_t = 7)]
    mal_max_age_days: u32,
    /// kanmond の guard 用ソケット。空文字で送らない
    #[arg(long)]
    events_socket: Option<String>,
    /// 一時的な素通しのファイル（root が `kanmonctl guard pause` で書く）
    #[arg(long)]
    pause_file: Option<PathBuf>,
    /// 作業用の一時ファイルの場所
    #[arg(long)]
    work_dir: Option<PathBuf>,
    /// パッケージ情報の上限（MiB）
    #[arg(long, default_value_t = 200)]
    max_meta_mb: u64,
    /// tarball・配布ファイルの上限（MiB）
    #[arg(long, default_value_t = 500)]
    max_file_mb: u64,
    /// 同時に扱う要求の数
    #[arg(long, default_value_t = 16)]
    workers: usize,
    /// 判定を 1 行 1 件の JSON で追記するファイル（CI の Action が止めた理由を Summary に出すため。v0.5.20）
    #[arg(long)]
    decisions_log: Option<PathBuf>,
}

/// 判定の記録先（--decisions-log）
static DECISIONS_LOG: std::sync::OnceLock<std::sync::Mutex<std::fs::File>> = std::sync::OnceLock::new();

fn log_decision(v: &serde_json::Value) {
    if let Some(m) = DECISIONS_LOG.get() {
        if let Ok(mut f) = m.lock() {
            use std::io::Write;
            let _ = writeln!(f, "{v}");
        }
    }
}

fn default_mal_file() -> PathBuf {
    if cfg!(target_os = "macos") {
        "/Library/Application Support/kanmon/mal/mal.kmal.gz".into()
    } else {
        "/var/cache/kanmon/mal/mal.kmal.gz".into()
    }
}

fn default_events_socket() -> String {
    if cfg!(target_os = "macos") {
        "/var/run/kanmond.guard.sock".into()
    } else {
        "/run/kanmon/guard.sock".into()
    }
}

/// 素通しのファイルの既定（kanmonctl guard pause と同じ）
fn default_pause_file() -> PathBuf {
    if cfg!(target_os = "macos") {
        "/var/run/kanmon-guard.pause".into()
    } else {
        "/run/kanmon/guard.pause".into()
    }
}

fn header(k: &str, v: &str) -> tiny_http::Header {
    tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()).expect("固定のヘッダー")
}

/// 知らせた送信元ポート（同じ接続を何度も知らせない）
static ANNOUNCED: std::sync::Mutex<Option<std::collections::HashSet<u16>>> = std::sync::Mutex::new(None);

/// 初めて見る送信元ポートなら true（覚えておく。多くなったら忘れる）
fn first_seen(port: u16) -> bool {
    let mut g = ANNOUNCED.lock().unwrap_or_else(|e| e.into_inner());
    let set = g.get_or_insert_with(Default::default);
    if set.len() > 4096 {
        set.clear();
    }
    set.insert(port)
}

fn serve_one(st: &State, f: &dyn kanmon_net::Fetcher, ev: &events::Sender, mut rq: tiny_http::Request) {
    let hv = |name: &str| {
        rq.headers()
            .iter()
            .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
            .map(|h| h.value.as_str().to_string())
            .unwrap_or_default()
    };
    let (host, accept, ctype, ua) = (hv("Host"), hv("Accept"), hv("Content-Type"), hv("User-Agent"));
    // 中継で上流へ渡す見出し（RubyGems の /versions の差分取得のため）
    let relay_vals: Vec<(&str, String)> =
        kanmon_net::RELAY_REQ_HEADERS.iter().map(|h| (*h, hv(h))).filter(|(_, v)| !v.is_empty()).collect();
    let relay: Vec<(&str, &str)> = relay_vals.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let method = rq.method().as_str().to_string();
    let url = rq.url().to_string();
    let path = url.split('?').next().unwrap_or("").to_string();
    let port = rq.remote_addr().map(|a| a.port());
    // 判定の前に、新しい接続を kanmond に知らせる（頼んだプロセスが動いているうちに探してもらう）
    if let Some(p) = port {
        let ours = path.starts_with("/npm/")
            || path.starts_with("/pypi/")
            || path.starts_with("/uv/")
            || path.starts_with("/rubygems/")
            || path.strip_prefix('/').is_some_and(handler::npm_root_tarball);
        if ours && first_seen(p) {
            ev.announce(p, st.now());
        }
    }
    let mut body = vec![];
    if method == "POST" {
        let _ = rq.as_reader().take(16 << 20).read_to_end(&mut body);
    }
    let reply = handler::handle(
        st,
        f,
        &Req {
            method: &method,
            path: &path,
            host: &host,
            accept: &accept,
            user_agent: &ua,
            content_type: &ctype,
            relay: &relay,
            body: &body,
        },
    );
    let now = st.now();
    if let Some(p) = st.pause_started() {
        eprintln!("kanmon-guard: 一時的な素通し中（{} まで）", p.until_text());
        ev.send(events::pause_line(p.until, now));
    }
    for d in &reply.decisions {
        if d.block {
            st.blocked.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "kanmon-guard: 止めました {} {} {}：{}",
                d.eco.as_str(),
                d.name,
                d.version.as_deref().unwrap_or(""),
                d.detail
            );
        } else {
            st.served.fetch_add(1, Ordering::Relaxed);
        }
        let line = events::decision_line(d, port, now);
        log_decision(&line);
        ev.send(line);
    }
    let mut hs = vec![header("Content-Type", reply.ctype), header("Cache-Control", "no-store")];
    for (k, v) in &reply.headers {
        if let Ok(h) = tiny_http::Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            hs.push(h);
        }
    }
    let res = match reply.body {
        Body::Bytes(b) => {
            let mut r = tiny_http::Response::from_data(b).with_status_code(reply.status);
            for h in hs {
                r.add_header(h);
            }
            rq.respond(r)
        }
        Body::File(file) => {
            let mut r = tiny_http::Response::from_file(file).with_status_code(reply.status);
            for h in hs {
                r.add_header(h);
            }
            rq.respond(r)
        }
    };
    let _ = res;
}

fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    let addr: std::net::SocketAddr =
        a.listen.parse().map_err(|_| anyhow::anyhow!("--listen の形が正しくありません"))?;
    if !addr.ip().is_loopback() {
        anyhow::bail!("待ち受けは 127.0.0.1 か [::1] だけにしてください（外から使わせないため）");
    }
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("kanmon-guard: root で動いています。専用の権限なしユーザーで動かしてください（外から来る情報を root に読ませないため）");
    }
    let cfg = Cfg {
        cooldown_s: (a.cooldown_days.max(0.0) * 86_400.0) as i64,
        mal_file: a.mal_file.unwrap_or_else(default_mal_file),
        mal_pubkey: a.mal_pubkey.unwrap_or_else(|| kanmon_core::mal::DEFAULT_PUBKEY.to_string()),
        mal_max_age_s: a.mal_max_age_days as i64 * 86_400,
        pause_file: a.pause_file.unwrap_or_else(default_pause_file),
        work_dir: a
            .work_dir
            .unwrap_or_else(|| std::env::temp_dir().join(format!("kanmon-guard-{}", unsafe { libc::geteuid() }))),
        max_meta: a.max_meta_mb << 20,
        max_file: a.max_file_mb << 20,
    };
    if let Some(p) = &a.decisions_log {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .map_err(|e| anyhow::anyhow!("--decisions-log {} を開けません: {e}", p.display()))?;
        let _ = DECISIONS_LOG.set(std::sync::Mutex::new(f));
    }
    let sock = a.events_socket.unwrap_or_else(default_events_socket);
    let ev = if sock.is_empty() { events::Sender::none() } else { events::Sender::start(Some(sock.into())) };
    let st = Arc::new(State::new(cfg));
    st.reload_mal();
    {
        let st = st.clone();
        std::thread::Builder::new().name("mal".into()).spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            st.reload_mal();
        })?;
    }
    let server =
        Arc::new(tiny_http::Server::http(addr).map_err(|e| anyhow::anyhow!("待ち受けできません（{addr}）: {e}"))?);
    eprintln!(
        "kanmon-guard {}: {addr} で待ち受けます（クールダウン {} 日）",
        env!("CARGO_PKG_VERSION"),
        a.cooldown_days
    );
    let fetcher: Arc<dyn kanmon_net::Fetcher> =
        Arc::new(kanmon_net::HttpFetcher::new(concat!("kanmon-guard/", env!("CARGO_PKG_VERSION"))));
    let mut hs = vec![];
    for i in 0..a.workers.clamp(1, 64) {
        let (server, st, f, ev) = (server.clone(), st.clone(), fetcher.clone(), ev.clone());
        hs.push(std::thread::Builder::new().name(format!("w{i}")).spawn(move || {
            while let Ok(rq) = server.recv() {
                serve_one(&st, f.as_ref(), &ev, rq);
            }
        })?);
    }
    for h in hs {
        let _ = h.join();
    }
    Ok(())
}
