//! kanmonctl — 検知ルールの検証・過去ログ再生・イベント表示・ビーコン一覧。
//! 第1弾はデーモンと IPC せず、ルールファイル・JSONL・SQLite を直接読む（読み取り専用）。

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use kanmon_core::detect::DetectionSet;
use kanmon_core::event::get_path;
use kanmon_core::rules::RuleSet;
use kanmon_core::scoring::{self, Level, Thresholds};
use kanmon_core::store::Store;
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

mod agentscmd;
mod guardcmd;
mod inspect;
mod lockcmd;
mod logscmd;
mod malcmd;
mod modelcmd;
mod trycmd;
mod web;

#[derive(Parser)]
#[command(version, about = "kanmon CLI")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum MalCmd {
    /// `npm:名前@版` / `pypi:名前==版` / `gem:名前@版` / `go:モジュール@版` / `cargo:名前@版` / `composer:vendor/name@版` を照合する。終了コード：0 = 当たり無し、3 = 当たりあり、1 = エラー
    Check {
        #[arg(required = true)]
        targets: Vec<String>,
        /// 一覧のファイル（既定は kanmond が取得したもの。`<file>.minisig` も要る）
        #[arg(long)]
        file: Option<PathBuf>,
        /// 署名の公開鍵（minisign、base64。既定は埋め込み）
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// 一覧の件数と作成日時
    Status {
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        pubkey: Option<String>,
    },
}

#[derive(Subcommand)]
enum ModelCmd {
    /// hf-model-audit でモデルを調べる（手元のファイルは gguf、Hugging Face の owner/name は入れる前の repo）
    Check {
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// kanmond が調べたモデルと判定（ファイルごとに最新）
    List {
        #[arg(long, default_value = default_jsonl())]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum LockCmd {
    /// ロックファイル（フォルダなら下をたどる）を悪性の一覧と照合する。終了コード：0 = 問題なし、3 = 悪性あり、2 = 通常以外の取得元、1 = エラー
    Check {
        #[arg(required = true)]
        targets: Vec<PathBuf>,
        #[arg(long)]
        json: bool,
        /// 通常のレジストリとして扱う社内のホスト（複数可）
        #[arg(long = "extra-registry")]
        extra: Vec<String>,
        /// 一覧のファイル（既定は kanmond が取得したもの。`<file>.minisig` も要る）
        #[arg(long)]
        file: Option<PathBuf>,
        /// 署名の公開鍵（minisign、base64。既定は埋め込み）
        #[arg(long)]
        pubkey: Option<String>,
    },
    /// kanmond が照合したロックファイルと結果（ファイルごとに最新）
    List {
        #[arg(long, default_value = default_jsonl())]
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum LogsCmd {
    /// 今の設定（残す日数・切り替え方・SQLite の保存日数）と、実際に残っているファイル・ディスクの使用量を出す
    Status {
        #[arg(long, default_value = logscmd::default_config())]
        config: PathBuf,
    },
    /// ログを残す日数を変える（設定ファイルの該当の値だけを書き換え、元を .bak-日時 に残し、kanmond を再起動する）
    Keep {
        #[arg(long, default_value = logscmd::default_config())]
        config: PathBuf,
        /// events.jsonl を残す日数（1〜3650）
        #[arg(long)]
        events: Option<u32>,
        /// 動作ログ（kanmond.log）を残す日数（1〜3650）
        #[arg(long)]
        log: Option<u32>,
        /// SQLite（kanmon.db）の保存日数（1〜3650）
        #[arg(long)]
        db: Option<u32>,
        /// events.jsonl をサイズごとから日付ごとの切り替えにする（v0.5.5 までに入れた環境向け）
        #[arg(long)]
        daily: bool,
        /// kanmond を再起動しない
        #[arg(long)]
        no_restart: bool,
    },
}

#[derive(Subcommand)]
enum GuardCmd {
    /// 自分の ~/.npmrc と pip.conf を kanmon guard に向ける（前のファイルは控えを取る。sudo なしで）
    Setup {
        #[arg(long, default_value_t = guardcmd::DEFAULT_PORT)]
        port: u16,
        /// npm だけ
        #[arg(long, conflicts_with = "pip_only")]
        npm_only: bool,
        /// pip だけ
        #[arg(long)]
        pip_only: bool,
        /// uv も向ける（uv.toml に proxy-index を書く。プレビュー機能を使うので試験的。uv 0.14 で確認）
        #[arg(long)]
        uv: bool,
        /// yarn 2 以降も向ける（~/.yarnrc.yml の npmRegistryServer を書く。v0.5.18）
        #[arg(long)]
        yarn: bool,
        /// bundler と gem も向ける（~/.bundle/config の rubygems.org の mirror と ~/.gemrc の :sources:。v0.5.19）
        #[arg(long)]
        bundler: bool,
        /// 書き換えずに、書き換えた後の中身を表示する
        #[arg(long)]
        dry_run: bool,
    },
    /// guard に向けた行を外し、前の値に戻す
    Remove,
    /// guard の状態（一覧・クールダウン・素通し）と、自分の設定
    Status {
        #[arg(long, default_value_t = guardcmd::DEFAULT_PORT)]
        port: u16,
    },
    /// 一時的な素通し（sudo。最長 60 分。公開直後の版・確かめられないものも通す。悪性の一覧とハッシュは見続ける）
    Pause {
        /// 期間（15m・1h・90s）
        duration: String,
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// 素通しを終える（sudo）
    Resume {
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum Cmd {
    /// 検知ルール（YAML）と許可/拒否ルール（JSON）を検証して一覧表示
    Check {
        #[arg(long)]
        detections: PathBuf,
        /// 追加で試すファイル/ディレクトリ（配置前の新ルール）
        #[arg(long)]
        extra: Vec<PathBuf>,
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// 過去のイベント（JSONL）に検知ルールを当て直す。新ルールの効き目・誤検知の確認用
    Replay {
        /// JSONL（`-` で標準入力）
        #[arg(long)]
        events: PathBuf,
        #[arg(long)]
        detections: PathBuf,
        #[arg(long)]
        extra: Vec<PathBuf>,
        #[arg(long)]
        rules: Option<PathBuf>,
        /// この検知 ID に一致したイベントだけ表示
        #[arg(long)]
        only: Option<String>,
        /// 表示する最低レベル（info/notice/warn/critical）
        #[arg(long, default_value = "notice")]
        min_level: String,
        /// 結果を JSONL で出力
        #[arg(long)]
        json: bool,
    },
    /// イベント（JSONL）を見やすく表示
    Tail {
        #[arg(long, default_value = default_jsonl())]
        file: PathBuf,
        #[arg(long, default_value = "info")]
        min_level: String,
        /// 追記を待ち続ける
        #[arg(long, short)]
        follow: bool,
        /// 末尾 N 行から
        #[arg(long, short, default_value_t = 50)]
        lines: usize,
    },
    /// 直近の警告を理由の説明付きで表示（見逃した通知の確認用）
    Alerts {
        #[arg(long, default_value = default_jsonl())]
        file: PathBuf,
        /// 何時間前まで
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long, default_value = "warn")]
        min_level: String,
        /// 最大件数（新しい順）
        #[arg(long, short, default_value_t = 20)]
        limit: usize,
    },
    /// AI エージェントのハーネス（Claude Code・Codex・Grok・Gemini CLI 等）ごとに、つないだ宛先を分類して回数と送った量を出す
    /// （テレメトリをオフにした前後の比較に --since・--until を使う）
    Agents {
        #[arg(long, default_value = default_jsonl())]
        file: PathBuf,
        /// 何時間前から（--since があればそちらを使う）
        #[arg(long, default_value_t = 168)]
        hours: i64,
        /// ここから（例 2026-12-31T09:00:00+09:00、または 2026-12-31）
        #[arg(long)]
        since: Option<String>,
        /// ここまで（含まない）
        #[arg(long)]
        until: Option<String>,
        /// このハーネスだけ（claude / codex / grok / gemini 等）
        #[arg(long)]
        agent: Option<String>,
        /// AI のデスクトップアプリ（Claude.app・ChatGPT.app・Codex.app 等）の本体も数える（v0.5.24）
        #[arg(long)]
        apps: bool,
        /// 検知ルールのフォルダ（宛先の分類の lists を読む）
        #[arg(long, default_value = default_detections())]
        detections: PathBuf,
    },
    /// 直近の接続開始時刻からビーコン候補を計算して表示
    Beacon {
        #[arg(long, default_value = default_db())]
        db: PathBuf,
        #[arg(long, default_value_t = 24)]
        hours: i64,
        #[arg(long, default_value_t = 0.5)]
        min: f64,
    },
    /// 居座り（開発ツールの設定・自動起動への仕込み）を走査して一覧表示する。読むだけで、実行も変更もしない
    Scan {
        /// 走査するプロジェクトのディレクトリ（複数可）。省略時は ~/kanmon-work
        #[arg(long)]
        root: Vec<PathBuf>,
        /// /Library/LaunchDaemons・/etc/systemd/system 等、システム全体の自動起動と、システムの Python（Homebrew 等）も見る
        #[arg(long)]
        system: bool,
        /// 怪しい特徴（network・pipe_shell 等）のあるものだけ表示
        #[arg(long)]
        risky: bool,
        /// 種類で絞る（pth_exec・claude_hook・vscode_folderopen・workflow・git_hook・autostart・rc_pipe）。
        /// pth_exec のときは --system が無くてもシステムの Python を見る
        #[arg(long)]
        kind: Option<String>,
        /// JSON で出力
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 6)]
        max_depth: usize,
    },
    /// パッケージ（PyPI・npm）の更新差分を調べ、盗む処理によく出る特徴に点数を付ける。
    /// コードは実行も展開もしない。終了コード：0 = warn 未満、2 = warn、3 = critical、1 = エラー
    Inspect {
        /// `pypi:名前==版` / `npm:名前@版`（版を省くと最新版）。比較相手は自動で 1 つ前の版
        spec: Option<String>,
        /// 比較する版（省略時は、対象より前に公開された最新の版）
        #[arg(long)]
        base: Option<String>,
        /// 手元のアーカイブ（.whl・.tar.gz・.tgz）を調べる。ネットワークを使わない
        #[arg(long, conflicts_with = "spec")]
        file: Option<PathBuf>,
        /// --file の比較相手
        #[arg(long, requires = "file")]
        base_file: Option<PathBuf>,
        /// --file の形式（pypi / npm）。.whl・.tgz は自動
        #[arg(long)]
        eco: Option<String>,
        #[arg(long)]
        detections: PathBuf,
        #[arg(long)]
        json: bool,
        /// 所見をすべて表示する（既定は特徴ごとに 3 件まで）
        #[arg(long)]
        all: bool,
        /// --file でも、新しく増えた依存をレジストリで調べる（パッケージ指定のときは常に調べる）
        #[arg(long)]
        check_deps: bool,
        /// この日時の時点で調べたことにする（RFC 3339 か YYYY-MM-DD。過去の事件の振り返り用）
        #[arg(long)]
        as_of: Option<String>,
        /// 既知の悪性パッケージの一覧（既定は kanmond が取得したもの）。無ければ照合を飛ばす
        #[arg(long)]
        mal_file: Option<PathBuf>,
        /// 一覧の署名の公開鍵（minisign、base64。既定は埋め込み）
        #[arg(long)]
        mal_pubkey: Option<String>,
    },
    /// 既知の悪性パッケージの一覧（OpenSSF Malicious Packages）と手元で照合する（ネットワークに出ない）
    Mal {
        #[command(subcommand)]
        cmd: MalCmd,
    },
    /// ローカル LLM のモデルの検査（hf-model-audit を呼ぶ）
    Model {
        #[command(subcommand)]
        cmd: ModelCmd,
    },
    /// ロックファイルの照合（固定された版を悪性の一覧と照合する。ネットワークには出ない）
    Lock {
        #[command(subcommand)]
        cmd: LockCmd,
    },
    /// パッケージの導入を、ネットワークを切ったコンテナ（OrbStack・Docker・Podman）の中で一度試す。
    /// 例：kanmonctl try npm install left-pad / try npm ci / try pip install -r requirements.txt / try uv sync。
    /// 終了コード：0 = OK、2 = 要確認、3 = 危険、1 = エラー
    Try {
        /// 試すコマンド（npm install <名前>… / npm ci / pip install … / uv sync）
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
        /// OK・要確認なら、確認してから手元で本当に入れる（危険なら入れない）
        #[arg(long)]
        then_install: bool,
        /// docker / podman / auto
        #[arg(long, default_value = "auto")]
        runtime: String,
        /// コンテナの中の上限（秒）
        #[arg(long, default_value_t = 300)]
        timeout: u64,
        #[arg(long, default_value = "2g")]
        memory: String,
        #[arg(long, default_value = "2")]
        cpus: String,
        #[arg(long)]
        json: bool,
        /// 使い捨ての場所（~/.cache/kanmon/try/…）を消さずに残す
        #[arg(long)]
        keep: bool,
    },
    /// kanmon guard（手元のレジストリの代理。npm・pip を入れる前に止める）の設定と状態
    Guard {
        #[command(subcommand)]
        cmd: GuardCmd,
    },
    /// ログを残す期間を見る・変える（events.jsonl・動作ログ・SQLite）
    Logs {
        #[command(subcommand)]
        cmd: LogsCmd,
    },
    /// 脅威の履歴とプロセスのつながりをブラウザで見る（127.0.0.1 だけで待ち受ける。読み取り専用）
    Web {
        /// kanmond の状態ソケット
        #[arg(long, default_value = default_socket())]
        socket: PathBuf,
        /// 待ち受けのポート（0 は空いているものを選ぶ）
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// ブラウザを開かない（URL を表示するだけ）
        #[arg(long)]
        no_open: bool,
        /// この秒数のあいだ要求が無ければ終わる（0 は終わらない）
        #[arg(long, default_value_t = 0)]
        idle_exit: u64,
    },
    /// 直近のレベル別件数とスコア上位
    Status {
        #[arg(long, default_value = default_db())]
        db: PathBuf,
        #[arg(long, default_value_t = 24)]
        hours: i64,
    },
    /// 共有用に書き出す（IP・ホスト名・ユーザー名・ホームのパス・引数等を伏せる）。既定は伏せたログ（JSONL）
    Export {
        #[arg(long, default_value = default_db())]
        db: PathBuf,
        /// DB ではなく JSONL から読む（`-` で標準入力）
        #[arg(long)]
        events: Option<PathBuf>,
        #[arg(long, default_value_t = 24)]
        hours: i64,
        /// 含める最低のレベル（info/notice/warn/critical）
        #[arg(long, default_value = "notice")]
        min_level: String,
        /// 集計の表（Markdown）だけを出す。IP・ドメイン・パスは出ない
        #[arg(long)]
        summary: bool,
        /// ドメイン：keep（そのまま）/ registered（登録ドメインだけ残す）/ mask（全部伏せる）
        #[arg(long, default_value = "registered")]
        domains: String,
        /// パスをファイル名だけにする
        #[arg(long)]
        paths_basename: bool,
        /// 時刻を 1 時間単位に丸める
        #[arg(long)]
        round_time: bool,
        /// 記号と元の値の対応表をこのファイルに保存する（自分で見返す用。共有しないこと）
        #[arg(long)]
        map: Option<PathBuf>,
    },
}

const fn default_jsonl() -> &'static str {
    if cfg!(target_os = "macos") {
        "/Library/Logs/kanmon/events.jsonl"
    } else {
        "/var/log/kanmon/events.jsonl"
    }
}

const fn default_detections() -> &'static str {
    if cfg!(target_os = "macos") {
        "/Library/Application Support/kanmon/etc/detections"
    } else {
        "/etc/kanmon/detections"
    }
}

/// 日時の指定（RFC 3339 か、日付だけならその日のローカルの 0 時）
fn parse_when(s: &str) -> Result<chrono::DateTime<chrono::Utc>> {
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(s) {
        return Ok(t.with_timezone(&chrono::Utc));
    }
    let d = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").with_context(|| format!("日時の形が分かりません: {s}"))?;
    let t = d
        .and_hms_opt(0, 0, 0)
        .and_then(|x| x.and_local_timezone(chrono::Local).earliest())
        .context("日時を作れません")?;
    Ok(t.with_timezone(&chrono::Utc))
}

const fn default_socket() -> &'static str {
    if cfg!(target_os = "macos") {
        "/var/run/kanmond.sock"
    } else {
        "/run/kanmon/kanmond.sock"
    }
}

const fn default_db() -> &'static str {
    if cfg!(target_os = "macos") {
        "/Library/Application Support/kanmon/kanmon.db"
    } else {
        "/var/lib/kanmon/kanmon.db"
    }
}

fn load_dets(dir: &Path, extra: &[PathBuf]) -> Result<DetectionSet> {
    let mut paths = vec![dir.to_path_buf()];
    paths.extend(extra.iter().cloned());
    DetectionSet::load_paths(&paths, false)
}

fn load_rules(p: &Option<PathBuf>) -> Result<RuleSet> {
    match p {
        Some(p) => RuleSet::load(p),
        None => Ok(RuleSet::default()),
    }
}

fn s<'a>(v: &'a Value, p: &str) -> &'a str {
    get_path(v, p).and_then(|x| x.as_str()).unwrap_or("")
}

fn summary_line(v: &Value) -> String {
    let ts = s(v, "@timestamp");
    let level = s(v, "kanmon.level");
    let score = get_path(v, "kanmon.score").and_then(|x| x.as_i64()).unwrap_or(0);
    let kind = s(v, "network.kind");
    let exe = get_path(v, "process.executable")
        .and_then(|x| x.as_str())
        .or_else(|| get_path(v, "process.proc_key").and_then(|x| x.as_str()))
        .unwrap_or("?");
    let dst = match (get_path(v, "destination.ip"), get_path(v, "destination.port")) {
        (Some(i), Some(p)) => format!("{}:{}", i.as_str().unwrap_or(""), p),
        _ => match get_path(v, "kanmon.dest_key") {
            Some(d) => d.as_str().unwrap_or("").to_string(),
            None => format!(
                "{}:{}",
                s(v, "source.ip"),
                get_path(v, "source.port").map(|x| x.to_string()).unwrap_or_default()
            ),
        },
    };
    let sigs: Vec<String> = get_path(v, "kanmon.signals")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .map(|h| format!("{}{:+}", h["id"].as_str().unwrap_or("?"), h["points"].as_i64().unwrap_or(0)))
                .collect()
        })
        .unwrap_or_default();
    format!("{ts}  {level:<8} {score:>4}  {kind:<13} {exe}  {dst}  [{}]", sigs.join(" "))
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Check { detections, extra, rules } => {
            let d = load_dets(&detections, &extra)?;
            let mut by_file: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for x in &d.detections {
                by_file
                    .entry(x.source_file.display().to_string())
                    .or_default()
                    .push(format!("{}({:+})", x.id, x.points));
            }
            for (f, ids) in by_file {
                println!("{f}: {}", ids.join(" "));
            }
            println!("lists: {}", d.lists.keys().cloned().collect::<Vec<_>>().join(", "));
            println!("OK: 検知ルール {} 件", d.detections.len());
            if let Some(r) = &rules {
                let rs = RuleSet::load(r)?;
                println!("OK: 許可/拒否ルール {} 件（{}）", rs.rules.len(), r.display());
            }
        }
        Cmd::Replay { events, detections, extra, rules, only, min_level, json } => {
            let d = load_dets(&detections, &extra)?;
            let rs = load_rules(&rules)?;
            let th = Thresholds::default();
            let min = Level::parse(&min_level).context("min-level は info/notice/warn/critical")?;
            let reader: Box<dyn BufRead> = if events.as_os_str() == "-" {
                Box::new(BufReader::new(std::io::stdin()))
            } else {
                // .gz（圧縮済みの日付ごとのファイル）は展開しながら読む
                kanmon_core::rotate::open_reader(&events).with_context(|| format!("open {}", events.display()))?
            };
            let mut total = 0usize;
            let mut bad = 0usize;
            let mut hits: BTreeMap<String, usize> = BTreeMap::new();
            let mut by_level: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut changed = 0usize;
            for line in reader.lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(mut v) = serde_json::from_str::<Value>(&line) else {
                    bad += 1;
                    continue;
                };
                kanmon_core::event::migrate_legacy(&mut v);
                total += 1;
                let old_level = s(&v, "kanmon.level").to_string();
                let out = scoring::apply(&mut v, &d, &rs, &th);
                if old_level != out.level.as_str() && !old_level.is_empty() {
                    changed += 1;
                }
                *by_level.entry(out.level.as_str()).or_default() += 1;
                for h in &out.signals {
                    *hits.entry(h.id.clone()).or_default() += 1;
                }
                let show = match &only {
                    Some(id) => out.signals.iter().any(|h| &h.id == id),
                    None => out.level >= min,
                };
                if show {
                    if json {
                        println!("{}", serde_json::to_string(&v)?);
                    } else {
                        let prev = if old_level.is_empty() { String::new() } else { format!(" (元:{old_level})") };
                        println!("{}{prev}", summary_line(&v));
                    }
                }
            }
            eprintln!("--- replay: {total} 件（解析不能 {bad}）、レベル変化 {changed} 件");
            eprintln!(
                "    レベル別: {}",
                by_level.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ")
            );
            eprintln!(
                "    検知別ヒット: {}",
                hits.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(" ")
            );
        }
        Cmd::Tail { file, min_level, follow, lines } => {
            let min = Level::parse(&min_level).context("min-level は info/notice/warn/critical")?;
            let mut f = std::fs::File::open(&file).with_context(|| format!("open {}", file.display()))?;
            let text = std::io::read_to_string(&mut f)?;
            let all: Vec<&str> = text.lines().collect();
            let start = all.len().saturating_sub(lines);
            let print = |line: &str| {
                if let Ok(mut v) = serde_json::from_str::<Value>(line) {
                    kanmon_core::event::migrate_legacy(&mut v);
                    let lv = Level::parse(s(&v, "kanmon.level")).unwrap_or(Level::Info);
                    if lv >= min {
                        println!("{}", summary_line(&v));
                    }
                }
            };
            for l in &all[start..] {
                print(l);
            }
            if follow {
                let mut pos = f.seek(SeekFrom::End(0))?;
                loop {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    let len = std::fs::metadata(&file)?.len();
                    if len < pos {
                        // ローテーションされた
                        f = std::fs::File::open(&file)?;
                        pos = 0;
                    }
                    if len > pos {
                        f.seek(SeekFrom::Start(pos))?;
                        let mut r = BufReader::new(&f);
                        let mut buf = String::new();
                        while r.read_line(&mut buf)? > 0 {
                            if buf.ends_with('\n') {
                                print(buf.trim_end());
                                pos += buf.len() as u64;
                            }
                            buf.clear();
                        }
                    }
                }
            }
        }
        Cmd::Alerts { file, hours, min_level, limit } => {
            let min = Level::parse(&min_level).context("min-level は info/notice/warn/critical")?;
            let since = chrono::Utc::now() - chrono::Duration::hours(hours);
            // 切り替え済みのファイルも含めて読む：日付ごと（.gz を含む。期間に入る日付のもの）とサイズごと（.N）
            let since_day = since.with_timezone(&chrono::Local).date_naive();
            let paths = kanmon_core::rotate::files_since(&file, since_day);
            if paths.is_empty() {
                anyhow::bail!("{} がありません", file.display());
            }
            let mut found: Vec<Value> = vec![];
            for p in paths {
                // 読む直前に裏で圧縮された場合は .gz の方を読む
                let r = match kanmon_core::rotate::open_reader(&p) {
                    Ok(r) => r,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        let mut gz = p.clone().into_os_string();
                        gz.push(".gz");
                        match kanmon_core::rotate::open_reader(std::path::Path::new(&gz)) {
                            Ok(r) => r,
                            Err(_) => continue,
                        }
                    }
                    Err(e) => return Err(e).with_context(|| format!("open {}", p.display())),
                };
                for line in r.lines() {
                    let Ok(line) = line else { break };
                    let Ok(mut v) = serde_json::from_str::<Value>(&line) else { continue };
                    kanmon_core::event::migrate_legacy(&mut v);
                    let lv = Level::parse(s(&v, "kanmon.level")).unwrap_or(Level::Info);
                    let ts = chrono::DateTime::parse_from_rfc3339(s(&v, "@timestamp")).ok();
                    if lv >= min && ts.is_some_and(|t| t >= since) {
                        found.push(v);
                    }
                }
            }
            let total = found.len();
            for v in found.iter().rev().take(limit) {
                let (title, body) = kanmon_core::format::alert_text(v);
                println!("━━ {title}\n{body}\n");
            }
            eprintln!("--- 直近 {hours} 時間の {} 以上: {total} 件（表示 {}）", min.as_str(), total.min(limit));
        }
        Cmd::Agents { file, hours, since, until, agent, apps, detections } => {
            let dets = load_dets(&detections, &[])?;
            let since = match since {
                Some(x) => parse_when(&x)?,
                None => chrono::Utc::now() - chrono::Duration::hours(hours),
            };
            let until = until.as_deref().map(parse_when).transpose()?;
            agentscmd::run(&file, &dets, since, until, agent.as_deref(), apps)?;
        }
        Cmd::Beacon { db, hours, min } => {
            let st = Store::open_readonly(&db)?;
            let now = chrono::Utc::now().timestamp();
            let since = now - hours * 3600;
            let installed = st.meta_get("installed_at")?.and_then(|v| v.parse::<i64>().ok()).unwrap_or(since);
            let window = (now - installed.max(since)).clamp(3600, hours * 3600) as f64;
            let mut rows = vec![];
            for ((pk, dk), ts) in st.conn_series(since as f64)? {
                if let Some(b) = kanmon_core::beacon::score(&ts, None, window) {
                    if b.score >= min {
                        let exe = st.process_info(&pk)?.and_then(|x| x.0).unwrap_or(pk.clone());
                        rows.push((b, exe, dk));
                    }
                }
            }
            rows.sort_by(|a, b| b.0.score.partial_cmp(&a.0.score).unwrap_or(std::cmp::Ordering::Equal));
            println!("{:>6} {:>5} {:>8} {:>7}  プロセス → 宛先", "score", "n", "中央値s", "MAD s");
            for (b, exe, dk) in rows {
                println!("{:>6.3} {:>5} {:>8.1} {:>7.1}  {exe} → {dk}", b.score, b.n, b.median_interval_s, b.mad_s);
            }
        }
        Cmd::Scan { root, system, risky, kind, json, max_depth } => {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let roots: Vec<PathBuf> = if root.is_empty() {
                home.iter().map(|h| h.join("kanmon-work")).filter(|p| p.is_dir()).collect()
            } else {
                root
            };
            let os = if cfg!(target_os = "macos") { "macos" } else { "linux" };
            let homes: Vec<PathBuf> = home.into_iter().collect();
            let mut items = kanmon_core::persist::scan(&roots, &homes, os, system, max_depth);
            if let Some(k) = &kind {
                if k == "pth_exec" && !system {
                    items.extend(kanmon_core::persist::scan_python_global(os));
                    let mut keys = std::collections::HashSet::new();
                    items.retain(|i| keys.insert(i.key()));
                    items.sort_by_key(|i| i.key());
                }
                items.retain(|i| &i.kind == k);
            }
            if risky {
                items.retain(|i| !i.risky.is_empty());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(());
            }
            println!(
                "走査: {}{}",
                roots.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", "),
                if system { "、システムの自動起動" } else { "" }
            );
            if items.is_empty() {
                println!("見つかったものはありません");
            }
            let mut last_kind = String::new();
            for i in &items {
                if i.kind != last_kind {
                    println!("\n[{}]", i.kind);
                    last_kind = i.kind.clone();
                }
                let mark = if i.risky.is_empty() { "  ".to_string() } else { format!("⚠ {} ", i.risky.join(",")) };
                let module = if i.kind == "pth_exec" {
                    kanmon_core::persist::pth_module(&i.detail)
                        .map(|m| format!("  [読み込み: {m}]"))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                println!("  {mark}{}{module}\n      {}", i.detail, i.path);
            }
            let n = items.iter().filter(|i| !i.risky.is_empty()).count();
            println!(
                "\n合計 {} 件（怪しい特徴あり {n} 件）。kanmon は読むだけで、実行・変更はしていません",
                items.len()
            );
        }
        Cmd::Mal { cmd } => {
            let code = match cmd {
                MalCmd::Check { targets, file, pubkey } => {
                    malcmd::run_check(&targets, file.as_deref(), pubkey.as_deref())
                }
                MalCmd::Status { file, pubkey } => malcmd::run_status(file.as_deref(), pubkey.as_deref()),
            };
            match code {
                Ok(c) => std::process::exit(c),
                Err(e) => {
                    eprintln!("エラー: {e:#}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Model { cmd } => {
            let code = match cmd {
                ModelCmd::Check { target, json } => modelcmd::run_check(&target, json),
                ModelCmd::List { file } => modelcmd::run_list(&file),
            };
            match code {
                Ok(c) => std::process::exit(c),
                Err(e) => {
                    eprintln!("エラー: {e:#}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Lock { cmd } => {
            let code = match cmd {
                LockCmd::Check { targets, json, extra, file, pubkey } => {
                    lockcmd::run_check(&targets, json, &extra, file.as_deref(), pubkey.as_deref())
                }
                LockCmd::List { file } => lockcmd::run_list(&file),
            };
            match code {
                Ok(c) => std::process::exit(c),
                Err(e) => {
                    eprintln!("エラー: {e:#}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Try { cmd, then_install, runtime, timeout, memory, cpus, json, keep } => {
            let o = trycmd::Opts { runtime, timeout_s: timeout, memory, cpus, then_install, json, keep };
            match trycmd::run(&cmd, &o) {
                Ok(c) => std::process::exit(c),
                Err(e) => {
                    eprintln!("エラー: {e:#}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Logs { cmd } => match cmd {
            LogsCmd::Status { config } => print!("{}", logscmd::status(&config)?),
            LogsCmd::Keep { config, events, log, db, daily, no_restart } => {
                logscmd::keep(&config, logscmd::Change { events, log, db, daily }, no_restart)?;
            }
        },
        Cmd::Guard { cmd } => {
            let code = match cmd {
                GuardCmd::Setup { port, npm_only, pip_only, uv, yarn, bundler, dry_run } => {
                    guardcmd::run_setup(port, !pip_only, !npm_only, uv, yarn, bundler, dry_run)
                }
                GuardCmd::Remove => guardcmd::run_remove(),
                GuardCmd::Status { port } => guardcmd::run_status(port),
                GuardCmd::Pause { duration, file } => guardcmd::run_pause(&duration, file.as_deref()),
                GuardCmd::Resume { file } => guardcmd::run_resume(file.as_deref()),
            };
            match code {
                Ok(c) => std::process::exit(c),
                Err(e) => {
                    eprintln!("エラー: {e:#}");
                    std::process::exit(1);
                }
            }
        }
        Cmd::Inspect {
            spec,
            base,
            file,
            base_file,
            eco,
            detections,
            json,
            all,
            check_deps,
            as_of,
            mal_file,
            mal_pubkey,
        } => {
            let as_of = match as_of.as_deref() {
                None => None,
                Some(s) => Some(
                    chrono::DateTime::parse_from_rfc3339(s)
                        .map(|d| d.timestamp())
                        .or_else(|_| {
                            chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
                                .map(|d| d.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp())
                        })
                        .context("--as-of は RFC 3339 か YYYY-MM-DD")?,
                ),
            };
            let code = inspect::run(inspect::Args {
                spec,
                base,
                file,
                base_file,
                eco,
                detections,
                json,
                all,
                check_deps,
                as_of,
                mal: inspect::load_mal(mal_file.as_deref(), mal_pubkey.as_deref()),
            })?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Cmd::Web { socket, port, no_open, idle_exit } => {
            web::run(web::Options { socket, port, open: !no_open, idle_exit })?;
        }
        Cmd::Export { db, events, hours, min_level, summary, domains, paths_basename, round_time, map } => {
            use kanmon_core::redact::{summarize, DomainMode, Options, Redactor};
            let min = Level::parse(&min_level).context("min-level は info/notice/warn/critical")?;
            let domains = DomainMode::parse(&domains).context("domains は keep/registered/mask")?;
            let since = chrono::Utc::now().timestamp() - hours * 3600;
            let mut evs: Vec<serde_json::Value> = match events {
                Some(p) => {
                    let text = if p.as_os_str() == "-" {
                        let mut t = String::new();
                        std::io::Read::read_to_string(&mut std::io::stdin(), &mut t)?;
                        t
                    } else {
                        std::fs::read_to_string(&p).with_context(|| format!("read {}", p.display()))?
                    };
                    let since_dt = chrono::DateTime::from_timestamp(since, 0).unwrap_or_default();
                    text.lines()
                        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                        .filter(|v| {
                            v["@timestamp"]
                                .as_str()
                                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                                .is_none_or(|t| t >= since_dt)
                        })
                        .filter(|v| {
                            v.pointer("/kanmon/level")
                                .and_then(|x| x.as_str())
                                .and_then(Level::parse)
                                .unwrap_or(Level::Info)
                                >= min
                        })
                        .collect()
                }
                None => {
                    let levels: Vec<&str> = ["info", "notice", "warn", "critical"]
                        .into_iter()
                        .filter(|l| Level::parse(l).is_some_and(|x| x >= min))
                        .collect();
                    let mut v = Store::open_readonly(&db)?.recent_events(since, &levels, 1_000_000)?;
                    v.reverse();
                    v
                }
            };
            let mut r = Redactor::new(Options { domains, paths_basename, round_time });
            evs = evs.iter().map(|e| r.event(e)).collect();
            if summary {
                print!("{}", summarize(&evs, hours, min.as_str()).markdown());
            } else {
                use std::io::Write;
                let mut out = std::io::BufWriter::new(std::io::stdout().lock());
                for e in &evs {
                    writeln!(out, "{e}")?;
                }
            }
            if let Some(p) = map {
                std::fs::write(&p, serde_json::to_string_pretty(&r.mapping())?)?;
                eprintln!("対応表を {} に保存しました（共有しないでください）", p.display());
            }
            eprintln!("{} 件を書き出しました（伏せ済み）", evs.len());
        }
        Cmd::Status { db, hours } => {
            let st = Store::open_readonly(&db)?;
            let since = chrono::Utc::now().timestamp() - hours * 3600;
            println!("直近 {hours} 時間:");
            for (lv, n) in st.level_counts(since)? {
                println!("  {lv:<8} {n}");
            }
            println!("スコア上位:");
            for (ts, exe, score, sigs, dst) in st.top_events(since, 15)? {
                let t = chrono::DateTime::from_timestamp(ts, 0)
                    .map(|t| t.with_timezone(&chrono::Local).format("%m-%d %H:%M:%S").to_string())
                    .unwrap_or_default();
                println!("  {t} {score:>4}  {exe}  {dst}  [{sigs}]");
            }
        }
    }
    Ok(())
}
