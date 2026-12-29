//! `kanmonctl guard`：kanmon guard（手元のレジストリの代理、v0.5.10）を使う設定と状態。
//!
//! - `setup`：`~/.npmrc` の `registry=` と pip.conf の `index-url` を guard に向ける（前のファイルは控えを取る）。
//!   `--uv` で uv の `uv.toml` に proxy-index（プレビュー機能）を書き足す（試験的。v0.5.15）
//! - `remove`：guard に向けた行を外し、控えにあった前の値に戻す（setup の後に足した行は残す）
//! - `status`：guard の状態（一覧の件数・クールダウン・素通し）と、この利用者の設定
//! - `pause 15m` / `resume`（sudo）：一時的な素通し。root の持ち物のファイルに期限を書く（最長 60 分）
//!
//! 設定ファイルは自分の分だけを書き換える。プロジェクトの `.npmrc` や環境変数が別の取得先を指すときは、
//! 上書きせずに知らせる。

use anyhow::{anyhow, bail, Context, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const DEFAULT_PORT: u16 = 18873;

pub fn npm_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/npm/")
}

pub fn pip_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/pypi/simple/")
}

/// yarn 2 以降の取得先（v0.5.18）。yarn は http の取得先を `unsafeHttpWhitelist` に載った名前にしか許さないので、
/// setup はそこに 127.0.0.1 も足す（yarn 4.12 で確認）
pub fn yarn_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/npm/")
}

/// setup が `.yarnrc.yml` に足した印（remove はこの印の付いた行・要素だけを外す）
const YARN_MARK: &str = "# kanmon guard";

/// uv の proxy-index に書く名前（remove はこの名前の項目だけを外す）
pub const UV_INDEX_NAME: &str = "kanmon-guard";

/// guard に向けた値か（ポートは問わない）
pub fn is_guard_url(v: &str) -> bool {
    let v = v.trim();
    (v.starts_with("http://127.0.0.1:") || v.starts_with("http://localhost:"))
        && (v.contains("/npm") || v.contains("/pypi/simple") || v.contains("/uv/simple") || v.contains("/rubygems"))
}

/// 素通しのファイルの既定（kanmon-guard の既定と同じ）
pub fn default_pause_file() -> PathBuf {
    if cfg!(target_os = "macos") {
        "/var/run/kanmon-guard.pause".into()
    } else {
        "/run/kanmon/guard.pause".into()
    }
}

fn kv(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.starts_with('#') || t.starts_with(';') {
        return None;
    }
    let (k, v) = t.split_once('=')?;
    Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
}

fn join(lines: &[String]) -> String {
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

/// `.npmrc` の `registry=` を `url` にする（無ければ先頭に足す）。ほかの行（トークン等）はそのまま
pub fn set_npm_registry(text: &str, url: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut done = false;
    for l in lines.iter_mut() {
        if kv(l).is_some_and(|(k, _)| k == "registry") {
            *l = format!("registry={url}");
            done = true;
        }
    }
    if !done {
        lines.insert(0, format!("registry={url}"));
    }
    join(&lines)
}

/// `.npmrc` の guard の `registry=` を外す。`previous` があればその値に戻す
pub fn unset_npm_registry(text: &str, previous: Option<&str>) -> String {
    let mut out = vec![];
    for l in text.lines() {
        match kv(l) {
            Some((k, v)) if k == "registry" && is_guard_url(&v) => {
                if let Some(p) = previous {
                    out.push(format!("registry={p}"));
                }
            }
            _ => out.push(l.to_string()),
        }
    }
    if out.iter().all(|l| l.trim().is_empty()) {
        return String::new();
    }
    join(&out)
}

/// 控え（setup の前のファイル）にあった値
pub fn previous_value(backup: &str, key: &str) -> Option<String> {
    backup.lines().filter_map(kv).find(|(k, v)| k == key && !is_guard_url(v)).map(|(_, v)| v)
}

/// pip.conf の `[global]` の `index-url` を `url` にする（節や行が無ければ足す）
pub fn set_pip_index(text: &str, url: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut sec = String::new();
    let mut global_at = None;
    let mut done = false;
    for (i, l) in lines.iter_mut().enumerate() {
        let t = l.trim();
        if t.starts_with('[') && t.ends_with(']') {
            sec = t[1..t.len() - 1].trim().to_ascii_lowercase();
            if sec == "global" {
                global_at = Some(i);
            }
            continue;
        }
        if sec == "global" && kv(l).is_some_and(|(k, _)| k == "index-url" || k == "index_url") {
            *l = format!("index-url = {url}");
            done = true;
        }
    }
    if !done {
        match global_at {
            Some(i) => lines.insert(i + 1, format!("index-url = {url}")),
            None => {
                if !lines.is_empty() && !lines.last().is_some_and(|l| l.trim().is_empty()) {
                    lines.push(String::new());
                }
                lines.push("[global]".into());
                lines.push(format!("index-url = {url}"));
            }
        }
    }
    join(&lines)
}

/// pip.conf の guard の `index-url` を外す。`previous` があればその値に戻す
pub fn unset_pip_index(text: &str, previous: Option<&str>) -> String {
    let mut out = vec![];
    for l in text.lines() {
        match kv(l) {
            Some((k, v)) if (k == "index-url" || k == "index_url") && is_guard_url(&v) => {
                if let Some(p) = previous {
                    out.push(format!("index-url = {p}"));
                }
            }
            _ => out.push(l.to_string()),
        }
    }
    // 中身が [global] だけになったら空にする
    if out.iter().all(|l| l.trim().is_empty() || l.trim().eq_ignore_ascii_case("[global]")) {
        return String::new();
    }
    join(&out)
}

// ---------------------------------------------------------------- uv（proxy-index、プレビュー機能）

/// uv の利用者の設定ファイル（`$XDG_CONFIG_HOME/uv/uv.toml`、無ければ `~/.config/uv/uv.toml`。macOS も同じ）
pub fn uv_toml(home: &Path) -> PathBuf {
    match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(x) => PathBuf::from(x).join("uv/uv.toml"),
        None => home.join(".config/uv/uv.toml"),
    }
}

/// uv.toml に、guard へ向ける proxy-index を書く。同じ名前の古い項目は置き換え、
/// `preview-features` に `proxy-index` を足す（既存の値は消さない）。ほかの設定はそのまま
pub fn set_uv_proxy(text: &str, port: u16) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().context("uv.toml を TOML として読めません")?;
    match doc.get_mut("preview-features") {
        None => {
            let mut a = toml_edit::Array::new();
            a.push("proxy-index");
            doc.insert("preview-features", toml_edit::value(a));
        }
        Some(item) => {
            let a = item.as_array_mut().ok_or_else(|| anyhow!("uv.toml の preview-features が配列ではありません"))?;
            if !a.iter().any(|v| v.as_str() == Some("proxy-index")) {
                a.push("proxy-index");
            }
        }
    }
    let mut t = toml_edit::Table::new();
    t.insert("name", toml_edit::value(UV_INDEX_NAME));
    t.insert("url", toml_edit::value(format!("http://127.0.0.1:{port}/uv/simple/")));
    t.insert("artifact-base-url", toml_edit::value(format!("http://127.0.0.1:{port}/uv/packages/")));
    t.insert("proxy-for", toml_edit::value("https://pypi.org/simple/"));
    match doc.get_mut("proxy-index") {
        None => {
            let mut arr = toml_edit::ArrayOfTables::new();
            arr.push(t);
            doc.insert("proxy-index", toml_edit::Item::ArrayOfTables(arr));
        }
        Some(item) => {
            let arr = item
                .as_array_of_tables_mut()
                .ok_or_else(|| anyhow!("uv.toml の proxy-index が [[proxy-index]] の形ではありません"))?;
            arr.retain(|x| x.get("name").and_then(|v| v.as_str()) != Some(UV_INDEX_NAME));
            arr.push(t);
        }
    }
    Ok(doc.to_string())
}

/// uv.toml から guard の proxy-index を外す。`drop_feature` なら `preview-features` の `proxy-index` も外す
/// （setup の前の控えに無かったとき）。空になった配列・表は消す
pub fn unset_uv_proxy(text: &str, drop_feature: bool) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = text.parse().context("uv.toml を TOML として読めません")?;
    if let Some(arr) = doc.get_mut("proxy-index").and_then(|i| i.as_array_of_tables_mut()) {
        arr.retain(|x| x.get("name").and_then(|v| v.as_str()) != Some(UV_INDEX_NAME));
        if arr.is_empty() {
            doc.remove("proxy-index");
        }
    }
    if drop_feature {
        if let Some(a) = doc.get_mut("preview-features").and_then(|i| i.as_array_mut()) {
            a.retain(|v| v.as_str() != Some("proxy-index"));
            if a.is_empty() {
                doc.remove("preview-features");
            }
        }
    }
    Ok(doc.to_string())
}

/// uv.toml が guard の proxy-index を持ち、preview-features で有効にしているか
pub fn uv_points_to_guard(text: &str) -> bool {
    let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else { return false };
    let feature = doc
        .get("preview-features")
        .and_then(|i| i.as_array())
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("proxy-index")));
    let index = doc.get("proxy-index").and_then(|i| i.as_array_of_tables()).is_some_and(|arr| {
        arr.iter().any(|x| {
            x.get("name").and_then(|v| v.as_str()) == Some(UV_INDEX_NAME)
                && x.get("url").and_then(|v| v.as_str()).is_some_and(|u| is_guard_url(u) || u.contains("/uv/simple"))
        })
    });
    feature && index
}

/// 控えの uv.toml に preview-features の proxy-index があったか
fn uv_backup_had_feature(backup: &str) -> bool {
    backup
        .parse::<toml_edit::DocumentMut>()
        .ok()
        .and_then(|d| d.get("preview-features").and_then(|i| i.as_array()).cloned())
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some("proxy-index")))
}

/// 手元の uv の版と、proxy-index に対応しているか（一時的な設定を `--config-file` で読ませて確かめる）。
/// uv が無ければ None。外部コマンドは引数で渡し、シェルを通さない
pub fn uv_support(port: u16) -> Option<(String, bool)> {
    let ver = std::process::Command::new("uv").arg("--version").output().ok()?;
    if !ver.status.success() {
        return None;
    }
    let version = String::from_utf8_lossy(&ver.stdout).trim().to_string();
    let dir = std::env::temp_dir().join(format!("kanmon-uvchk-{}", std::process::id()));
    std::fs::create_dir_all(&dir).ok()?;
    let f = dir.join("uv.toml");
    let ok = set_uv_proxy("", port).ok().and_then(|t| std::fs::write(&f, t).ok()).is_some()
        && std::process::Command::new("uv")
            .arg("--config-file")
            .arg(&f)
            .args(["tool", "dir"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    let _ = std::fs::remove_dir_all(&dir);
    Some((version, ok))
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| anyhow!("HOME が分かりません"))
}

/// pip が読む利用者の設定ファイル（書く先）
fn pip_conf(home: &Path) -> PathBuf {
    let mac = home.join("Library/Application Support/pip");
    if cfg!(target_os = "macos") && mac.is_dir() {
        mac.join("pip.conf")
    } else {
        home.join(".config/pip/pip.conf")
    }
}

/// pip が読むほかの設定ファイル
fn pip_other_confs(home: &Path) -> Vec<PathBuf> {
    let mut v = vec![home.join(".pip/pip.conf"), home.join(".config/pip/pip.conf")];
    if cfg!(target_os = "macos") {
        v.push(home.join("Library/Application Support/pip/pip.conf"));
    }
    v
}

fn backup_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".kanmon-guard.bak");
    PathBuf::from(s)
}

/// 書き込み：同じ場所に一時ファイルを作ってから置き換える（権限は元のファイル、無ければ 0600）
fn write_file(p: &Path, text: &str) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mode = std::fs::metadata(p).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600);
    let tmp = p.with_extension(format!("kanmon-tmp-{}", std::process::id()));
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .with_context(|| format!("{} を作れません", tmp.display()))?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
    std::fs::rename(&tmp, p).with_context(|| format!("{} を置き換えられません", p.display()))?;
    Ok(())
}

/// 控えを取る（まだ無いときだけ。最初の状態を残す）
fn backup_once(p: &Path) -> Result<()> {
    let b = backup_path(p);
    if p.exists() && !b.exists() {
        std::fs::copy(p, &b).with_context(|| format!("控え {} を作れません", b.display()))?;
    }
    Ok(())
}

fn refuse_root() -> Result<()> {
    if unsafe { libc::geteuid() } == 0 && std::env::var_os("SUDO_USER").is_some() {
        bail!("自分の設定を書き換えるので、sudo なしで実行してください");
    }
    Ok(())
}

/// guard の状態を取る（127.0.0.1 へ HTTP）
pub fn guard_status(port: u16) -> Result<serde_json::Value> {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .with_context(|| format!("kanmon guard（127.0.0.1:{port}）につながりません"))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(s, "GET /_kanmon/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")?;
    let mut buf = vec![];
    s.take(1 << 20).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let body = text.split_once("\r\n\r\n").map(|x| x.1).ok_or_else(|| anyhow!("応答が読めません"))?;
    serde_json::from_str(body.trim()).context("状態を JSON として読めません")
}

/// プロジェクトや環境変数で別の取得先が指定されていないか
fn overrides(cwd: &Path) -> Vec<String> {
    let mut v = vec![];
    for k in [
        "npm_config_registry",
        "NPM_CONFIG_REGISTRY",
        "PIP_INDEX_URL",
        "PIP_EXTRA_INDEX_URL",
        "UV_INDEX_URL",
        "UV_DEFAULT_INDEX",
        "UV_INDEX",
        "UV_EXTRA_INDEX_URL",
        "YARN_NPM_REGISTRY_SERVER",
    ] {
        if let Ok(x) = std::env::var(k) {
            if !is_guard_url(&x) {
                v.push(format!("環境変数 {k}={x} が guard を通らない取得先を指しています"));
            }
        }
    }
    if let Ok(t) = std::fs::read_to_string(cwd.join(".bundle/config")) {
        for v2 in t.lines().filter_map(bundle_mirror_of).filter(|x| !is_guard_url(x)) {
            v.push(format!(
                "{} の rubygems.org の mirror {v2} は guard を通りません（上書きしていません）",
                cwd.join(".bundle/config").display()
            ));
        }
    }
    if let Ok(t) = std::fs::read_to_string(cwd.join(".yarnrc.yml")) {
        for v2 in t.lines().filter_map(yarn_registry_of).filter(|x| !is_guard_url(x)) {
            v.push(format!(
                "{} の npmRegistryServer: {v2} は guard を通りません（上書きしていません）",
                cwd.join(".yarnrc.yml").display()
            ));
        }
    }
    let local = cwd.join(".npmrc");
    if let Ok(t) = std::fs::read_to_string(&local) {
        for (k, val) in t.lines().filter_map(kv) {
            if (k == "registry" || k.ends_with(":registry")) && !is_guard_url(&val) {
                v.push(format!("{} の {k}={val} は guard を通りません（上書きしていません）", local.display()));
            }
        }
    }
    v
}

/// `~/.yarnrc.yml`（yarn 2 以降のユーザー全体の設定）
pub fn yarn_rc(home: &Path) -> PathBuf {
    home.join(".yarnrc.yml")
}

/// `.yarnrc.yml` の一番上の段の `npmRegistryServer:` の値（引用符を外す）
fn yarn_registry_of(line: &str) -> Option<String> {
    let v = line.strip_prefix("npmRegistryServer:")?;
    let v = v.split(" #").next().unwrap_or(v).trim();
    Some(v.trim_matches(|c| c == '"' || c == '\'').to_string())
}

/// `.yarnrc.yml` の `npmRegistryServer` を `url` にし（無ければ末尾に足す）、`unsafeHttpWhitelist` に 127.0.0.1 を
/// 足す。ほかの行はそのまま。足したものには印（`# kanmon guard`）を付ける
pub fn set_yarn_registry(text: &str, url: &str) -> String {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut done = false;
    for l in lines.iter_mut() {
        if yarn_registry_of(l).is_some() {
            *l = format!("npmRegistryServer: \"{url}\"");
            done = true;
        }
    }
    if !done {
        lines.push(format!("npmRegistryServer: \"{url}\""));
    }
    // unsafeHttpWhitelist：無ければ足す。1 行の形（[...]）なら 127.0.0.1 を足す。字下げの並びなら要素を足す
    match lines.iter().position(|l| l.starts_with("unsafeHttpWhitelist:")) {
        None => lines.push(format!("unsafeHttpWhitelist: [\"127.0.0.1\"]  {YARN_MARK}")),
        Some(i) => {
            let rest = lines[i]["unsafeHttpWhitelist:".len()..].to_string();
            let block: Vec<usize> = (i + 1..lines.len())
                .take_while(|&j| lines[j].starts_with(' ') || lines[j].starts_with('\t') || lines[j].trim().is_empty())
                .filter(|&j| lines[j].trim_start().starts_with('-'))
                .collect();
            let has = |s: &str| s.contains("\"127.0.0.1\"") || s.contains("'127.0.0.1'") || s.contains(" 127.0.0.1");
            if let (Some(open), Some(close)) = (rest.find('['), rest.rfind(']')) {
                let inner = rest[open + 1..close].trim();
                if !has(&format!(" {inner}")) {
                    let items =
                        if inner.is_empty() { "\"127.0.0.1\"".to_string() } else { format!("{inner}, \"127.0.0.1\"") };
                    lines[i] = format!("unsafeHttpWhitelist: [{items}]  {YARN_MARK}: 127.0.0.1");
                }
            } else if !block.iter().any(|&j| has(&format!(" {}", lines[j].trim_start().trim_start_matches('-')))) {
                let at = block.last().map(|&j| j + 1).unwrap_or(i + 1);
                let indent = block.first().map(|&j| lines[j].len() - lines[j].trim_start().len()).unwrap_or(2);
                lines.insert(at, format!("{}- \"127.0.0.1\"  {YARN_MARK}", " ".repeat(indent)));
            }
        }
    }
    join(&lines)
}

/// `.yarnrc.yml` の guard の `npmRegistryServer` を外す。`previous` があればその値に戻す
pub fn unset_yarn_registry(text: &str, previous: Option<&str>) -> String {
    let mut out = vec![];
    for l in text.lines() {
        // setup が足した unsafeHttpWhitelist の行・要素を外し、1 行の形に足した 127.0.0.1 を戻す
        if l.ends_with(YARN_MARK) {
            continue;
        }
        if let Some(head) = l.strip_suffix(&format!("  {YARN_MARK}: 127.0.0.1")) {
            out.push(head.replace(", \"127.0.0.1\"", "").replace("\"127.0.0.1\"", ""));
            continue;
        }
        match yarn_registry_of(l) {
            Some(v) if is_guard_url(&v) => {
                if let Some(p) = previous {
                    out.push(format!("npmRegistryServer: \"{p}\""));
                }
            }
            _ => out.push(l.to_string()),
        }
    }
    if out.iter().all(|l| l.trim().is_empty()) {
        return String::new();
    }
    join(&out)
}

/// `.yarnrc.yml` が guard に向いているか
pub fn yarn_points_to_guard(text: &str) -> bool {
    text.lines().filter_map(yarn_registry_of).any(|v| is_guard_url(&v))
}

/// 控えにあった `npmRegistryServer`（guard 以外）
fn yarn_previous(backup: &str) -> Option<String> {
    backup.lines().filter_map(yarn_registry_of).find(|v| !is_guard_url(v))
}

// ---------------------------------------------------------------- RubyGems（bundler・gem、v0.5.19）

/// bundler と gem の取得先（guard の `/rubygems/`）
pub fn gem_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/rubygems/")
}

/// bundler の mirror の設定のキー（`bundle config set --global mirror.https://rubygems.org …` が書く形）
const BUNDLE_MIRROR_KEY: &str = "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/";
/// setup が `.gemrc` に足した印（`# kanmon guard` か、元の値つきの `# kanmon guard: <元>`）
const GEM_MARK: &str = "# kanmon guard";

/// bundler のユーザー全体の設定（`BUNDLE_USER_CONFIG`、`BUNDLE_USER_HOME/config`、無ければ `~/.bundle/config`）
pub fn bundle_config(home: &Path) -> PathBuf {
    if let Some(p) = std::env::var_os("BUNDLE_USER_CONFIG").filter(|v| !v.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("BUNDLE_USER_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(p).join("config");
    }
    home.join(".bundle/config")
}

/// gem の設定（`GEMRC` は使わず `~/.gemrc`。gem が読む既定の場所）
pub fn gemrc(home: &Path) -> PathBuf {
    home.join(".gemrc")
}

fn bundle_mirror_of(line: &str) -> Option<String> {
    let v = line.strip_prefix(BUNDLE_MIRROR_KEY)?.strip_prefix(':')?;
    Some(v.trim().trim_matches(|c| c == '"' || c == '\'').to_string())
}

/// bundler の設定の rubygems.org の mirror を `url` にする（無ければ足す）。ほかの行はそのまま
pub fn set_bundle_mirror(text: &str, url: &str) -> String {
    let line = format!("{BUNDLE_MIRROR_KEY}: \"{url}\"");
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let mut done = false;
    for l in lines.iter_mut() {
        if bundle_mirror_of(l).is_some() {
            *l = line.clone();
            done = true;
        }
    }
    if !done {
        if lines.iter().all(|l| l.trim().is_empty()) {
            lines = vec!["---".into()];
        }
        lines.push(line);
    }
    join(&lines)
}

/// bundler の設定の guard の mirror を外す。`previous` があればその値に戻す
pub fn unset_bundle_mirror(text: &str, previous: Option<&str>) -> String {
    let mut out = vec![];
    for l in text.lines() {
        match bundle_mirror_of(l) {
            Some(v) if is_guard_url(&v) => {
                if let Some(p) = previous {
                    out.push(format!("{BUNDLE_MIRROR_KEY}: \"{p}\""));
                }
            }
            _ => out.push(l.to_string()),
        }
    }
    if out.iter().all(|l| l.trim().is_empty() || l.trim() == "---") {
        return String::new();
    }
    join(&out)
}

pub fn bundle_points_to_guard(text: &str) -> bool {
    text.lines().filter_map(bundle_mirror_of).any(|v| is_guard_url(&v))
}

fn bundle_previous(backup: &str) -> Option<String> {
    backup.lines().filter_map(bundle_mirror_of).find(|v| !is_guard_url(v))
}

/// `:sources:` の要素（`- <url>`。印やコメントは外す）
fn gem_source_of(line: &str) -> Option<String> {
    let v = line.trim_start().strip_prefix("- ")?;
    let v = v.split(" #").next().unwrap_or(v).trim().trim_matches(|c| c == '"' || c == '\'');
    (!v.is_empty()).then(|| v.to_string())
}

fn is_rubygems_org(u: &str) -> bool {
    matches!(u.trim_end_matches('/'), "https://rubygems.org" | "http://rubygems.org" | "https://www.rubygems.org")
}

/// `.gemrc` の `:sources:` の rubygems.org を guard に替える（無ければ `:sources:` を足す）。
/// 替えた要素・足した行には印を付ける。1 行の形（`:sources: [..]`）は書き換えない（None）
pub fn set_gem_sources(text: &str, url: &str) -> Option<String> {
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    let Some(i) = lines.iter().position(|l| l.starts_with(":sources:")) else {
        if lines.iter().all(|l| l.trim().is_empty()) {
            lines = vec!["---".into()];
        }
        lines.push(format!(":sources:  {GEM_MARK}"));
        lines.push(format!("- {url}  {GEM_MARK}"));
        return Some(join(&lines));
    };
    let rest = lines[i][":sources:".len()..].split(" #").next().unwrap_or("").trim().to_string();
    if !rest.is_empty() {
        return None;
    }
    let items: Vec<usize> = (i + 1..lines.len()).take_while(|&j| gem_source_of(&lines[j]).is_some()).collect();
    if items.iter().any(|&j| gem_source_of(&lines[j]).is_some_and(|v| is_guard_url(&v))) {
        return Some(join(&lines));
    }
    let mut replaced = false;
    for &j in &items {
        if let Some(v) = gem_source_of(&lines[j]).filter(|v| is_rubygems_org(v)) {
            lines[j] = format!("- {url}  {GEM_MARK}: {v}");
            replaced = true;
        }
    }
    if !replaced {
        lines.insert(i + 1, format!("- {url}  {GEM_MARK}"));
    }
    Some(join(&lines))
}

/// `.gemrc` から setup の書いたものを外す（替えた要素は元の値に戻す）
pub fn unset_gem_sources(text: &str) -> String {
    let mut out = vec![];
    for l in text.lines() {
        if l.ends_with(GEM_MARK) {
            continue;
        }
        if let Some((head, orig)) = l.split_once(&format!("  {GEM_MARK}: ")) {
            if gem_source_of(head).is_some_and(|v| is_guard_url(&v)) {
                out.push(format!("- {orig}"));
                continue;
            }
        }
        out.push(l.to_string());
    }
    if out.iter().all(|l| l.trim().is_empty() || l.trim() == "---") {
        return String::new();
    }
    join(&out)
}

pub fn gem_points_to_guard(text: &str) -> bool {
    let mut in_sources = false;
    for l in text.lines() {
        if l.starts_with(":sources:") {
            in_sources = true;
            continue;
        }
        if in_sources {
            match gem_source_of(l) {
                Some(v) if is_guard_url(&v) => return true,
                Some(_) => {}
                None => in_sources = false,
            }
        }
    }
    false
}

pub fn run_setup(port: u16, npm: bool, pip: bool, uv: bool, yarn: bool, bundler: bool, dry_run: bool) -> Result<i32> {
    refuse_root()?;
    let h = home()?;
    if npm {
        let p = h.join(".npmrc");
        let old = std::fs::read_to_string(&p).unwrap_or_default();
        let new = set_npm_registry(&old, &npm_url(port));
        report_change(&p, &old, &new, dry_run)?;
    }
    if pip {
        let p = pip_conf(&h);
        let old = std::fs::read_to_string(&p).unwrap_or_default();
        let new = set_pip_index(&old, &pip_url(port));
        report_change(&p, &old, &new, dry_run)?;
        for o in pip_other_confs(&h).into_iter().filter(|o| *o != p) {
            if let Ok(t) = std::fs::read_to_string(&o) {
                if t.lines().filter_map(kv).any(|(k, v)| (k == "index-url" || k == "index_url") && !is_guard_url(&v)) {
                    println!("注意：{} にも index-url があります（pip が先に読むことがあります）", o.display());
                }
            }
        }
    }
    if bundler {
        let p = bundle_config(&h);
        let old = std::fs::read_to_string(&p).unwrap_or_default();
        report_change(&p, &old, &set_bundle_mirror(&old, &gem_url(port)), dry_run)?;
        let g = gemrc(&h);
        let old = std::fs::read_to_string(&g).unwrap_or_default();
        match set_gem_sources(&old, &gem_url(port)) {
            Some(new) => report_change(&g, &old, &new, dry_run)?,
            None => println!(
                "{}：:sources: が 1 行の形なので書き換えません。手で {} を先頭に足し、https://rubygems.org/ を外してください",
                g.display(),
                gem_url(port)
            ),
        }
        println!("bundler：Gemfile の source \"https://rubygems.org\" が guard を通ります（Gemfile.lock には rubygems.org が残ります）。ほかの source は通りません");
    }
    if yarn {
        let p = yarn_rc(&h);
        let old = std::fs::read_to_string(&p).unwrap_or_default();
        let new = set_yarn_registry(&old, &yarn_url(port));
        report_change(&p, &old, &new, dry_run)?;
        println!("yarn 2 以降：プロジェクトの .yarnrc.yml に npmRegistryServer があると、そちらが使われます");
    }
    if uv {
        match uv_support(port) {
            None => println!("uv：見つからないので書きません"),
            Some((ver, false)) => println!(
                "uv：{ver} は proxy-index（プレビュー機能）に対応していないので書きません。uv を更新してください（uv 0.14 で確認）"
            ),
            Some((ver, true)) => {
                let p = uv_toml(&h);
                let old = std::fs::read_to_string(&p).unwrap_or_default();
                let new = set_uv_proxy(&old, port)?;
                report_change(&p, &old, &new, dry_run)?;
                println!("uv：{ver}。proxy-index はプレビュー機能で、uv の更新で変わることがあります（試験的）");
                println!("  uv のキャッシュにある版は guard を通らずに使われることがあります。気になる版は uv cache clean <名前>");
            }
        }
    }
    for w in overrides(&std::env::current_dir().unwrap_or_default()) {
        println!("注意：{w}");
    }
    match guard_status(port) {
        Ok(_) => println!("kanmon guard（127.0.0.1:{port}）は動いています"),
        Err(e) => println!("注意：{e:#}。guard が動くまで npm・pip は取得できません"),
    }
    if !dry_run {
        match kanmond_guard_enabled() {
            Some(true) => println!("kanmond は迂回の見張り（G1・G2）を有効にしています"),
            _ => println!(
                "迂回の見張り（G1・G2）を使うには、kanmond の設定の [guard] enabled = true にして再起動してください"
            ),
        }
        if !uv {
            println!("uv も guard に向けるには：kanmonctl guard setup --uv（試験的。uv の proxy-index を使い、uv.lock には元の URL が残ります）");
        }
        if !yarn {
            println!("yarn 2 以降も guard に向けるには：kanmonctl guard setup --yarn（~/.yarnrc.yml に書きます）");
        }
        if !bundler {
            println!("bundler・gem も guard に向けるには：kanmonctl guard setup --bundler（~/.bundle/config と ~/.gemrc に書きます）");
        }
        if npm {
            println!("pnpm は ~/.npmrc を読むので、npm と同じく guard を通ります。bun と yarn 1 は、パッケージ情報だけが guard を通り、tarball は直接取ります（G1t で知らせます。docs/guard.md）");
        }
        // 導入時のスクリプトを普段は止めておく案内（設定は変えない。v0.5.13）
        let npmrc = std::fs::read_to_string(h.join(".npmrc")).unwrap_or_default();
        if npm && !ignores_scripts(&npmrc) {
            println!();
            println!("普段は導入時のスクリプト（postinstall 等）を止めておくと、入れるだけでは何も動きません：");
            println!("  npm config set ignore-scripts true");
            println!(
                "（pnpm 10 は既定で止めます。スクリプトが要るパッケージは kanmonctl try で試してから許してください）"
            );
        }
    }
    Ok(0)
}

/// ~/.npmrc で導入時のスクリプトを止めているか（`ignore-scripts=true`）
pub fn ignores_scripts(npmrc: &str) -> bool {
    npmrc.lines().filter_map(kv).any(|(k, v)| k == "ignore-scripts" && v.trim().eq_ignore_ascii_case("true"))
}

fn report_change(p: &Path, old: &str, new: &str, dry_run: bool) -> Result<()> {
    if old == new {
        println!("{}：変更なし（すでに guard を向いています）", p.display());
        return Ok(());
    }
    if dry_run {
        println!("{}：書き換えます（--dry-run のため書いていません）\n{new}", p.display());
        return Ok(());
    }
    backup_once(p)?;
    write_file(p, new)?;
    println!("{}：guard に向けました（控え {}）", p.display(), backup_path(p).display());
    Ok(())
}

/// kanmond の状態（状態ソケットに聞く。聞けなければ None）
fn kanmond_status() -> Option<serde_json::Value> {
    let sock = if cfg!(target_os = "macos") { "/var/run/kanmond.sock" } else { "/run/kanmon/kanmond.sock" };
    let out = crate::web::socket_call(Path::new(sock), &serde_json::json!({"cmd": "status"})).ok()?;
    serde_json::from_str(&out).ok()
}

/// kanmond が `[guard] enabled = true` で動いているか（聞けなければ None）
fn kanmond_guard_enabled() -> Option<bool> {
    let v = kanmond_status()?;
    Some(v.get("guard_enabled").and_then(serde_json::Value::as_bool).unwrap_or(false))
}

/// guard が通した版の記録（v0.5.16）の行。kanmond に聞けない・記録していなければ None
fn seen_line(v: &serde_json::Value) -> Option<String> {
    let g = v.get("guard_seen")?;
    let (n, hits) = (g["entries"].as_u64()?, g["hits"].as_u64().unwrap_or(0));
    Some(if hits > 0 {
        format!("通した版の記録：{n} 件（後から悪性の一覧に載った版：{hits} 件。kanmonctl alerts で G6 を確かめてください）")
    } else {
        format!("通した版の記録：{n} 件（後から悪性の一覧に載った版：0 件）")
    })
}

pub fn run_remove() -> Result<i32> {
    refuse_root()?;
    let h = home()?;
    let targets: Vec<(PathBuf, &str)> = std::iter::once((h.join(".npmrc"), "registry"))
        .chain(pip_other_confs(&h).into_iter().map(|p| (p, "index-url")))
        .collect();
    let mut changed = 0;
    for (p, key) in targets {
        let Ok(old) = std::fs::read_to_string(&p) else { continue };
        let prev = std::fs::read_to_string(backup_path(&p)).ok().and_then(|b| previous_value(&b, key));
        let new = if key == "registry" {
            unset_npm_registry(&old, prev.as_deref())
        } else {
            unset_pip_index(&old, prev.as_deref())
        };
        if new != old {
            write_file(&p, &new)?;
            changed += 1;
            println!(
                "{}：guard の行を外しました{}",
                p.display(),
                prev.map(|v| format!("（前の値 {v} に戻しました）")).unwrap_or_default()
            );
        }
    }
    let bp = bundle_config(&h);
    if let Ok(old) = std::fs::read_to_string(&bp) {
        let prev = std::fs::read_to_string(backup_path(&bp)).ok().and_then(|b| bundle_previous(&b));
        let new = unset_bundle_mirror(&old, prev.as_deref());
        if new != old {
            write_file(&bp, &new)?;
            changed += 1;
            println!("{}：guard の mirror を外しました", bp.display());
        }
    }
    let gp = gemrc(&h);
    if let Ok(old) = std::fs::read_to_string(&gp) {
        let new = unset_gem_sources(&old);
        if new != old {
            write_file(&gp, &new)?;
            changed += 1;
            println!("{}：guard の取得先を外しました", gp.display());
        }
    }
    let yp = yarn_rc(&h);
    if let Ok(old) = std::fs::read_to_string(&yp) {
        let prev = std::fs::read_to_string(backup_path(&yp)).ok().and_then(|b| yarn_previous(&b));
        let new = unset_yarn_registry(&old, prev.as_deref());
        if new != old {
            write_file(&yp, &new)?;
            changed += 1;
            println!(
                "{}：guard の行を外しました{}",
                yp.display(),
                prev.map(|v| format!("（前の値 {v} に戻しました）")).unwrap_or_default()
            );
        }
    }
    let up = uv_toml(&h);
    if let Ok(old) = std::fs::read_to_string(&up) {
        let had = std::fs::read_to_string(backup_path(&up)).map(|b| uv_backup_had_feature(&b)).unwrap_or(false);
        let new = unset_uv_proxy(&old, !had)?;
        if new != old {
            write_file(&up, &new)?;
            changed += 1;
            println!("{}：guard の proxy-index を外しました", up.display());
        }
    }
    if changed == 0 {
        println!("guard に向けた行はありませんでした");
    }
    if kanmond_guard_enabled() == Some(true) {
        println!("kanmond の [guard] enabled = true を false に戻してください（このままでは G1・G2 が出ます）");
    }
    Ok(0)
}

pub fn run_status(port: u16) -> Result<i32> {
    let h = home()?;
    let mut code = 0;
    match guard_status(port) {
        Ok(v) => {
            let mal = &v["mal"];
            let gen = mal["generated"]
                .as_i64()
                .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
                .map(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "なし".into());
            println!("kanmon guard {}（127.0.0.1:{port}）", v["version"].as_str().unwrap_or("?"));
            println!("クールダウン：{} 日", v["cooldown_s"].as_i64().unwrap_or(0) as f64 / 86_400.0);
            println!(
                "悪性の一覧：{} 件（作成 {gen}）{}",
                mal["count"].as_u64().map(|c| c.to_string()).unwrap_or_else(|| "読めていません".into()),
                if mal["fresh"].as_bool() == Some(true) {
                    ""
                } else {
                    "　※ 無い・古いので、すべて止めます"
                }
            );
            if let Some(e) = mal["error"].as_str() {
                println!("  エラー：{e}");
            }
            if let Some(u) = v["paused_until"].as_i64().and_then(|t| chrono::DateTime::from_timestamp(t, 0)) {
                println!("一時的な素通し：{} まで", u.with_timezone(&chrono::Local).format("%H:%M"));
            }
            println!("通した {} 件・止めた {} 件（起動から）", v["served"], v["blocked"]);
            if mal["fresh"].as_bool() != Some(true) {
                code = 2;
            }
        }
        Err(e) => {
            println!("kanmon guard：{e:#}");
            code = 2;
        }
    }
    // guard が止まっていても、kanmond に記録があれば出す（v0.5.16）
    if let Some(l) = kanmond_status().as_ref().and_then(seen_line) {
        println!("{l}");
    }
    let npmrc = std::fs::read_to_string(h.join(".npmrc")).unwrap_or_default();
    let npm_ok = npmrc.lines().filter_map(kv).any(|(k, v)| k == "registry" && is_guard_url(&v));
    let pip_ok = std::fs::read_to_string(pip_conf(&h))
        .unwrap_or_default()
        .lines()
        .filter_map(kv)
        .any(|(k, v)| (k == "index-url" || k == "index_url") && is_guard_url(&v));
    println!("npm：{}", if npm_ok { "guard を通る" } else { "guard を通らない（kanmonctl guard setup）" });
    println!("pip：{}", if pip_ok { "guard を通る" } else { "guard を通らない（kanmonctl guard setup）" });
    let uv_ok = std::fs::read_to_string(uv_toml(&h)).map(|t| uv_points_to_guard(&t)).unwrap_or(false);
    println!(
        "uv：{}",
        if uv_ok {
            "guard を通る（proxy-index、試験的）"
        } else {
            "guard を通らない（kanmonctl guard setup --uv）"
        }
    );
    let yarn_ok = std::fs::read_to_string(yarn_rc(&h)).map(|t| yarn_points_to_guard(&t)).unwrap_or(false);
    println!(
        "yarn 2 以降：{}",
        if yarn_ok { "guard を通る" } else { "guard を通らない（kanmonctl guard setup --yarn）" }
    );
    if npm_ok {
        println!("pnpm：guard を通る（~/.npmrc）／bun・yarn 1：パッケージ情報だけ guard を通る（tarball は直接）");
    }
    let b_ok = std::fs::read_to_string(bundle_config(&h)).map(|t| bundle_points_to_guard(&t)).unwrap_or(false);
    let g_ok = std::fs::read_to_string(gemrc(&h)).map(|t| gem_points_to_guard(&t)).unwrap_or(false);
    println!(
        "bundler：{}／gem：{}",
        if b_ok { "guard を通る" } else { "guard を通らない" },
        if g_ok { "guard を通る" } else { "guard を通らない" }
    );
    if !b_ok || !g_ok {
        println!("  （kanmonctl guard setup --bundler）");
    }
    for w in overrides(&std::env::current_dir().unwrap_or_default()) {
        println!("注意：{w}");
    }
    Ok(code)
}

/// `15m`・`1h`・`90s`・`30`（分）を秒に
pub fn parse_duration(s: &str) -> Result<i64> {
    let s = s.trim();
    let (num, mul) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3600),
        _ => (s, 60),
    };
    let n: i64 = num.parse().map_err(|_| anyhow!("期間は 15m・1h・90s の形で指定してください"))?;
    let secs = n * mul;
    if secs <= 0 || secs > 3600 {
        bail!("期間は 1 秒〜60 分にしてください");
    }
    Ok(secs)
}

pub fn run_pause(dur: &str, file: Option<&Path>) -> Result<i32> {
    let secs = parse_duration(dur)?;
    if unsafe { libc::geteuid() } != 0 {
        bail!("素通しは root だけが決められます。sudo kanmonctl guard pause {dur} で実行してください");
    }
    let p = file.map(Path::to_path_buf).unwrap_or_else(default_pause_file);
    let until = chrono::Utc::now().timestamp() + secs;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension(format!("tmp-{}", std::process::id()));
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
        writeln!(f, "until={until}")?;
    }
    std::fs::rename(&tmp, &p)?;
    let t =
        chrono::DateTime::from_timestamp(until, 0).map(|t| t.with_timezone(&chrono::Local).format("%H:%M").to_string());
    println!(
        "kanmon guard を {} まで素通しにしました（公開直後の版・確かめられないものも通します。悪性の一覧とハッシュは見続けます）",
        t.unwrap_or_default()
    );
    println!("戻すとき：sudo kanmonctl guard resume");
    Ok(0)
}

pub fn run_resume(file: Option<&Path>) -> Result<i32> {
    if unsafe { libc::geteuid() } != 0 {
        bail!("sudo kanmonctl guard resume で実行してください");
    }
    let p = file.map(Path::to_path_buf).unwrap_or_else(default_pause_file);
    match std::fs::remove_file(&p) {
        Ok(()) => println!("素通しを終えました"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("素通しはしていません"),
        Err(e) => return Err(e.into()),
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npmrc_edit() {
        let orig = "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=T\n";
        let set = set_npm_registry(orig, &npm_url(18873));
        assert_eq!(set, "registry=http://127.0.0.1:18873/npm/\n//registry.npmjs.org/:_authToken=T\n");
        assert_eq!(set_npm_registry(&set, &npm_url(18873)), set);
        assert_eq!(set_npm_registry("", &npm_url(1)), "registry=http://127.0.0.1:1/npm/\n");
        let prev = previous_value(orig, "registry");
        assert_eq!(unset_npm_registry(&set, prev.as_deref()), orig);
        assert_eq!(unset_npm_registry(&set, None), "//registry.npmjs.org/:_authToken=T\n");
        assert_eq!(unset_npm_registry("registry=http://127.0.0.1:18873/npm/\n", None), "");
    }

    #[test]
    fn pipconf_edit() {
        let s = set_pip_index("", &pip_url(18873));
        assert_eq!(s, "[global]\nindex-url = http://127.0.0.1:18873/pypi/simple/\n");
        let orig =
            "[install]\nno-cache-dir = true\n\n[global]\nindex-url = https://pypi.example.com/simple\ntimeout = 60\n";
        let set = set_pip_index(orig, &pip_url(18873));
        assert!(set.contains("[global]\nindex-url = http://127.0.0.1:18873/pypi/simple/\ntimeout = 60"));
        assert!(set.contains("no-cache-dir = true"));
        let prev = previous_value(orig, "index-url");
        assert_eq!(unset_pip_index(&set, prev.as_deref()), orig);
        assert_eq!(unset_pip_index(&s, None), "");
        let only_install = set_pip_index("[install]\nx = 1\n", &pip_url(1));
        assert!(only_install.ends_with("\n[global]\nindex-url = http://127.0.0.1:1/pypi/simple/\n"));
    }

    #[test]
    fn durations_and_urls() {
        assert_eq!(parse_duration("15m").unwrap(), 900);
        assert_eq!(parse_duration("1h").unwrap(), 3600);
        assert_eq!(parse_duration("30").unwrap(), 1800);
        assert!(parse_duration("2h").is_err());
        assert!(parse_duration("0m").is_err());
        assert!(parse_duration("abc").is_err());
        assert!(is_guard_url("http://127.0.0.1:18873/npm/"));
        assert!(is_guard_url("http://localhost:18873/pypi/simple/"));
        assert!(!is_guard_url("https://registry.npmjs.org/"));
    }

    #[test]
    fn write_keeps_mode() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("kc-guard-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join(".npmrc");
        write_file(&p, "a\n").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        backup_once(&p).unwrap();
        write_file(&p, "b\n").unwrap();
        backup_once(&p).unwrap();
        assert_eq!(std::fs::read_to_string(backup_path(&p)).unwrap(), "a\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bundler_and_gemrc_edit() {
        let url = gem_url(18873);
        // bundler：無ければ足し、remove で消える。前の値があれば戻す
        let t = set_bundle_mirror("", &url);
        assert_eq!(t, "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"http://127.0.0.1:18873/rubygems/\"\n");
        assert!(bundle_points_to_guard(&t));
        assert_eq!(unset_bundle_mirror(&t, None), "");
        let orig =
            "---\nBUNDLE_PATH: \"vendor\"\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://gems.example.com\"\n";
        let t = set_bundle_mirror(orig, &url);
        assert!(t.contains(
            "BUNDLE_PATH: \"vendor\"\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"http://127.0.0.1:18873/rubygems/\""
        ));
        assert_eq!(unset_bundle_mirror(&t, bundle_previous(orig).as_deref()), orig);
        // gem：:sources: が無ければ足す（印つき）。remove で元に戻る
        let t = set_gem_sources(":backtrace: false\n", &url).unwrap();
        assert_eq!(
            t,
            ":backtrace: false\n:sources:  # kanmon guard\n- http://127.0.0.1:18873/rubygems/  # kanmon guard\n"
        );
        assert!(gem_points_to_guard(&t));
        assert_eq!(unset_gem_sources(&t), ":backtrace: false\n");
        // rubygems.org を guard に替え、remove で戻す。ほかの取得先はそのまま
        let orig = "---\n:sources:\n- https://rubygems.org/\n- https://gems.example.com/\n:update_sources: true\n";
        let t = set_gem_sources(orig, &url).unwrap();
        assert!(t.contains(":sources:\n- http://127.0.0.1:18873/rubygems/  # kanmon guard: https://rubygems.org/\n- https://gems.example.com/\n"), "{t}");
        assert!(gem_points_to_guard(&t));
        assert_eq!(unset_gem_sources(&t), orig);
        // rubygems.org が無ければ先頭に足す。2 回目は変えない
        let t = set_gem_sources(":sources:\n- https://gems.example.com/\n", &url).unwrap();
        assert!(
            t.starts_with(":sources:\n- http://127.0.0.1:18873/rubygems/  # kanmon guard\n- https://gems.example.com/")
        );
        assert_eq!(set_gem_sources(&t, &url).unwrap(), t);
        // 1 行の形は書き換えない
        assert!(set_gem_sources(":sources: [https://rubygems.org/]\n", &url).is_none());
        assert!(!gem_points_to_guard(":sources:\n- https://rubygems.org/\n"));
    }

    #[test]
    fn yarnrc_edit() {
        let url = yarn_url(18873);
        assert_eq!(url, "http://127.0.0.1:18873/npm/");
        // 無ければ足す（unsafeHttpWhitelist も）。ほかの行はそのまま。remove で元に戻る
        let t = set_yarn_registry("nodeLinker: node-modules\n", &url);
        assert_eq!(
            t,
            "nodeLinker: node-modules\nnpmRegistryServer: \"http://127.0.0.1:18873/npm/\"\nunsafeHttpWhitelist: [\"127.0.0.1\"]  # kanmon guard\n"
        );
        assert!(yarn_points_to_guard(&t));
        assert_eq!(unset_yarn_registry(&t, None), "nodeLinker: node-modules\n");
        // 1 行の並びに足して、remove で外す
        let t = set_yarn_registry("unsafeHttpWhitelist: [\"intra.example\"]\n", &url);
        assert!(
            t.contains("unsafeHttpWhitelist: [\"intra.example\", \"127.0.0.1\"]  # kanmon guard: 127.0.0.1"),
            "{t}"
        );
        assert_eq!(unset_yarn_registry(&t, None), "unsafeHttpWhitelist: [\"intra.example\"]\n");
        // 字下げの並びに要素を足して、remove で外す
        let t = set_yarn_registry("unsafeHttpWhitelist:\n  - intra.example\nenableTelemetry: false\n", &url);
        assert!(
            t.contains(
                "unsafeHttpWhitelist:\n  - intra.example\n  - \"127.0.0.1\"  # kanmon guard\nenableTelemetry: false"
            ),
            "{t}"
        );
        assert_eq!(unset_yarn_registry(&t, None), "unsafeHttpWhitelist:\n  - intra.example\nenableTelemetry: false\n");
        // すでに 127.0.0.1 があれば触らない
        let t = set_yarn_registry("unsafeHttpWhitelist: [\"127.0.0.1\"]\n", &url);
        assert!(t.starts_with("unsafeHttpWhitelist: [\"127.0.0.1\"]\n"));
        // あれば置き換え、remove で前の値に戻す
        let orig = "npmRegistryServer: 'https://registry.example.com'  # 社内\nenableTelemetry: false\n";
        let t = set_yarn_registry(orig, &url);
        assert!(t.starts_with("npmRegistryServer: \"http://127.0.0.1:18873/npm/\"\nenableTelemetry: false"));
        assert_eq!(yarn_previous(orig).as_deref(), Some("https://registry.example.com"));
        let back = unset_yarn_registry(&t, yarn_previous(orig).as_deref());
        assert_eq!(back, "npmRegistryServer: \"https://registry.example.com\"\nenableTelemetry: false\n");
        assert!(!back.contains("unsafeHttpWhitelist"));
        assert!(!yarn_points_to_guard(&back));
        // 前の値が無ければ行ごと外す。中身が無くなれば空に
        assert_eq!(unset_yarn_registry(&set_yarn_registry("", &url), None), "");
        // 字下げされた（一番上の段でない）キーは触らない
        let nested = "npmScopes:\n  my:\n    npmRegistryServer: \"https://x.example\"\n";
        assert!(set_yarn_registry(nested, &url).contains("    npmRegistryServer: \"https://x.example\""));
        assert!(is_guard_url("http://localhost:18873/npm/"));
    }

    #[test]
    fn seen_status_line() {
        let v = serde_json::json!({"guard_seen": {"entries": 12, "hits": 0}});
        assert_eq!(seen_line(&v).unwrap(), "通した版の記録：12 件（後から悪性の一覧に載った版：0 件）");
        let v = serde_json::json!({"guard_seen": {"entries": 12, "hits": 2}});
        assert!(seen_line(&v).unwrap().contains("2 件。kanmonctl alerts で G6"));
        assert!(seen_line(&serde_json::json!({"guard_enabled": true})).is_none());
    }

    #[test]
    fn uvtoml_edit() {
        // 空から
        let t = set_uv_proxy("", 18873).unwrap();
        assert!(uv_points_to_guard(&t));
        assert!(t.contains("artifact-base-url = \"http://127.0.0.1:18873/uv/packages/\""));
        assert!(t.contains("proxy-for = \"https://pypi.org/simple/\""));
        // 既存の設定と preview-features・ほかの proxy-index は残す。2 回書いても 1 つ
        let orig = "native-tls = true\npreview-features = [\"pylock\"]\n\n[[proxy-index]]\nname = \"corp\"\nurl = \"https://corp.example/simple/\"\n";
        let t = set_uv_proxy(&set_uv_proxy(orig, 18873).unwrap(), 18873).unwrap();
        assert!(t.contains("native-tls = true") && t.contains("\"pylock\"") && t.contains("name = \"corp\""));
        assert_eq!(t.matches("name = \"kanmon-guard\"").count(), 1);
        assert_eq!(t.matches("proxy-index\"").count(), 1);
        assert!(uv_points_to_guard(&t));
        // 外す：guard の項目と、控えに無かった feature だけを外す
        let back = unset_uv_proxy(&t, true).unwrap();
        assert!(!uv_points_to_guard(&back));
        assert!(back.contains("name = \"corp\"") && back.contains("\"pylock\"") && !back.contains("\"proxy-index\""));
        assert_eq!(unset_uv_proxy(&set_uv_proxy("", 1).unwrap(), true).unwrap().trim(), "");
        assert!(unset_uv_proxy(&t, false).unwrap().contains("\"proxy-index\""));
        // 形の違う値は書き換えない（エラー）
        assert!(set_uv_proxy("preview-features = true\n", 1).is_err());
        assert!(set_uv_proxy("proxy-index = 3\n", 1).is_err());
        assert!(!uv_points_to_guard("preview-features = [\"proxy-index\"]\n"));
    }

    #[test]
    fn ignore_scripts_flag() {
        assert!(ignores_scripts("registry=http://127.0.0.1:18873/npm/\nignore-scripts=true\n"));
        assert!(ignores_scripts("ignore-scripts = TRUE"));
        assert!(!ignores_scripts("ignore-scripts=false\n"));
        assert!(!ignores_scripts("; ignore-scripts=true\n"));
    }
}
