//! 要求の振り分けと判定。HTTP サーバー（tiny_http）とは切り離し、テストでは偽の取得口で回す。
//!
//! 道筋：
//! - `GET /npm/<名前>`：packument。上流から完全な情報を取り、止める版を消して返す（tarball の URL は書き換えない）
//! - `GET /npm/<名前>/-/<ファイル>.tgz`：tarball。版を判定し直し、integrity と照合してから返す
//! - `GET /npm/-/ping`、`POST /npm/-/npm/v1/security/…`（npm audit の問い合わせ）：そのまま中継
//! - `GET /pypi/simple/<名前>/`：PEP 691 の JSON か PEP 503 の HTML。止めるファイルを消し、URL を代理に向け直す
//! - `GET /pypi/files/<名前>/<sha256>/<ファイル名>`：索引と突き合わせて判定し、sha256 と照合してから返す
//! - `GET /uv/simple/<名前>/`：uv の proxy-index 向けの索引（PEP 691 の JSON）。止めるファイルを消し、
//!   URL を `/uv/packages/<files.pythonhosted.org の /packages/ 以降>` に向け直す（uv.lock には上流の URL が残る）
//! - `GET /uv/packages/<パス>`：uv の artifact。上流の同じパスのファイルを、索引と突き合わせて判定し、
//!   sha256 と照合してから返す。ロック済みの版もここで止める（uv は索引を見ずに取りに来ることがある）
//! - `GET /_kanmon/status`：状態（kanmonctl guard status 用）
//!
//! 確かめられないとき（一覧が無い・古い、上流に届かない、ハッシュが合わない）は止める。

use crate::state::{Pause, State};
use anyhow::Result;
use kanmon_core::guard::{self, Digest, Policy, Reason, Verifier};
use kanmon_core::mal::{normalize, Eco};
use kanmon_net::Fetcher;
use serde_json::{json, Value};
use std::io::{Seek, Write};

/// 応答の本文
pub enum Body {
    Bytes(Vec<u8>),
    /// 確かめ終えた一時ファイル（読み始めの位置に戻してある）
    File(std::fs::File),
}

/// kanmond へ送る判定
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub eco: Eco,
    pub name: String,
    pub version: Option<String>,
    pub block: bool,
    /// malicious / cooldown / no_time / malformed / unverifiable / unreachable / hash_mismatch / all_removed / paused / ok
    pub reason: String,
    pub id: Option<String>,
    pub detail: String,
    /// tarball / file / meta
    pub what: &'static str,
}

pub struct Reply {
    pub status: u16,
    pub ctype: &'static str,
    pub body: Body,
    pub decisions: Vec<Decision>,
    /// 中継した上流の見出し（RubyGems の `/versions` の ETag・Content-Range 等。v0.5.19）
    pub headers: Vec<(String, String)>,
}

impl Reply {
    fn json(status: u16, v: &Value) -> Self {
        Reply {
            status,
            ctype: "application/json",
            body: Body::Bytes(v.to_string().into_bytes()),
            decisions: vec![],
            headers: vec![],
        }
    }
    fn error(status: u16, msg: &str) -> Self {
        Self::json(status, &json!({"error": format!("kanmon guard: {msg}")}))
    }
    fn with(mut self, d: Decision) -> Self {
        self.decisions.push(d);
        self
    }
}

/// 要求の中身（tiny_http から取り出したもの）
pub struct Req<'a> {
    pub method: &'a str,
    /// パス（クエリは除く。%xx はそのまま）
    pub path: &'a str,
    pub host: &'a str,
    pub accept: &'a str,
    /// User-Agent（tarball の URL を guard に書き換えるツールを見分ける。v0.5.18）
    pub user_agent: &'a str,
    pub content_type: &'a str,
    /// 中継で上流へ渡す要求の見出し（Range・If-None-Match 等。RubyGems の `/versions`）
    pub relay: &'a [(&'a str, &'a str)],
    pub body: &'a [u8],
}

const NPM_UP: &str = "https://registry.npmjs.org";
const PYPI_UP: &str = "https://pypi.org/simple";
const PYPI_JSON: &str = "application/vnd.pypi.simple.v1+json";

/// 外した版と理由を、応答の JSON に書き添える（`npm view <名前> _kanmonGuard` 等で理由が分かるように）。
/// npm・pip は知らないキーを無視する。多すぎるときは新しい方から 50 件
fn annotate(doc: &mut Value, key: &str, removed: &[(String, Reason)]) {
    if removed.is_empty() {
        return;
    }
    let m: serde_json::Map<String, Value> =
        removed.iter().rev().take(50).map(|(v, r)| (v.clone(), Value::String(r.message()))).collect();
    if let Some(o) = doc.as_object_mut() {
        o.insert(key.into(), json!({ "removed": m }));
    }
}

/// Host が 127.0.0.1・localhost・[::1] か（DNS の付け替えで外のページから使われないように）
pub fn host_ok(host: &str) -> bool {
    let h = host.rsplit_once(':').map(|(h, p)| if p.chars().all(|c| c.is_ascii_digit()) { h } else { host });
    matches!(h.unwrap_or(host), "127.0.0.1" | "localhost" | "[::1]")
}

/// %xx を戻す（名前に使う分だけ。/ を表す %2f も戻す）
fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// 判定の条件と一覧。一覧が無い・古いときは理由を返す（止める）。
/// 一時的な素通しの間は、クールダウンを外し、一覧が無い・古いときも手元にあるもの（無ければ空）で照合を続ける
fn ready(st: &State) -> std::result::Result<(Policy, std::sync::Arc<kanmon_core::mal::MalDb>), String> {
    let now = st.now();
    let paused = st.paused().is_some();
    let pol = Policy { cooldown_s: if paused { 0 } else { st.cfg.cooldown_s }, now };
    let db = match st.mal() {
        Some(db) if now - db.generated <= st.cfg.mal_max_age_s => db,
        Some(db) if paused => db,
        None if paused => std::sync::Arc::new(kanmon_core::mal::MalDb::default()),
        Some(_) => return Err("悪性パッケージの一覧が古すぎます（kanmond の取得を確かめてください）".into()),
        None => return Err("悪性パッケージの一覧がありません（kanmond の取得を確かめてください）".into()),
    };
    Ok((pol, db))
}

fn unverifiable(eco: Eco, name: &str, version: Option<&str>, what: &'static str, msg: &str) -> Reply {
    fail(eco, name, version, what, "unverifiable", msg)
}

/// 上流から取れなかった。届かなかった（名前が引けない・つながらない・時間切れ・上流の 5xx）なら
/// `unreachable`、それ以外（TLS の失敗・大きすぎる等）は `unverifiable`。どちらも止める（v0.5.21）
fn upstream_failed(eco: Eco, name: &str, version: Option<&str>, what: &'static str, e: &anyhow::Error) -> Reply {
    if kanmon_net::is_unreachable(e) {
        fail(eco, name, version, what, "unreachable", &format!("レジストリに届きません: {e:#}"))
    } else {
        unverifiable(eco, name, version, what, &format!("上流から取れません: {e:#}"))
    }
}

fn fail(eco: Eco, name: &str, version: Option<&str>, what: &'static str, reason: &str, msg: &str) -> Reply {
    Reply::error(503, msg).with(Decision {
        eco,
        name: name.into(),
        version: version.map(str::to_string),
        block: true,
        reason: reason.into(),
        id: None,
        detail: msg.into(),
        what,
    })
}

fn blocked(eco: Eco, name: &str, version: Option<&str>, what: &'static str, r: &Reason) -> Reply {
    Reply::error(
        403,
        &format!("{name}{} を止めました：{}", version.map(|v| format!(" {v}")).unwrap_or_default(), r.message()),
    )
    .with(Decision {
        eco,
        name: name.into(),
        version: version.map(str::to_string),
        block: true,
        reason: r.code().into(),
        id: match r {
            Reason::Malicious(id) => Some(id.clone()),
            _ => None,
        },
        detail: r.message(),
        what,
    })
}

pub fn handle(st: &State, f: &dyn Fetcher, r: &Req) -> Reply {
    if !host_ok(r.host) {
        return Reply::error(403, "127.0.0.1 以外の名前では受け付けません");
    }
    if r.path.contains("..") || r.path.len() > 2048 {
        return Reply::error(400, "パスの形が正しくありません");
    }
    if r.path == "/_kanmon/status" {
        return Reply::json(200, &st.status_json());
    }
    if let Some(rest) = r.path.strip_prefix("/npm/") {
        return npm(st, f, r, rest);
    }
    if let Some(rest) = r.path.strip_prefix("/pypi/simple/") {
        return pypi_index(st, f, r, rest.trim_end_matches('/'));
    }
    if let Some(rest) = r.path.strip_prefix("/pypi/files/") {
        return pypi_file(st, f, rest);
    }
    if r.path.starts_with("/uv/") && r.method != "GET" {
        // uv は大きさを知るために HEAD を送ってくる。405 なら GET に切り替える（uv 0.14 で確認）。
        // HEAD のために取得と判定をすると二重になるので扱わない
        return Reply::error(405, "GET だけを扱います");
    }
    if let Some(rest) = r.path.strip_prefix("/uv/simple/") {
        return uv_index(st, f, r, rest.trim_end_matches('/'));
    }
    if let Some(rest) = r.path.strip_prefix("/uv/packages/") {
        return uv_file(st, f, rest);
    }
    if let Some(rest) = r.path.strip_prefix("/rubygems/") {
        return rubygems(st, f, r, rest);
    }
    // npm 10 の npx・npm pack（pacote）は、tarball の URL を `new URL(pathname, registry)` で組み直すため、
    // 設定した取得先のパス（/npm/）が落ちてルートに来る（`/<名前>/-/<ファイル>.tgz`）。npm の tarball の形のものだけ
    // /npm/ と同じ処理に回す（名前の確かめ・判定・ハッシュの照合はそのまま）。それ以外は扱わない
    if let Some(rest) = r.path.strip_prefix('/').filter(|p| npm_root_tarball(p)) {
        return npm(st, f, r, rest);
    }
    Reply::error(404, "このパスは扱いません（/npm/・/pypi/simple/・/uv/simple/・/rubygems/ を使ってください）")
}

/// ルートに来た npm の tarball の形か（kanmond に知らせるかの判断にも使う）（`<名前>/-/<ファイル>.tgz`、`@スコープ/<名前>/-/<ファイル>.tgz`）
pub fn npm_root_tarball(p: &str) -> bool {
    let Some((name, file)) = p.split_once("/-/") else { return false };
    !name.is_empty()
        && !name.starts_with('-')
        && !name.starts_with('_')
        && name.matches('/').count() <= usize::from(name.starts_with('@'))
        && file.ends_with(".tgz")
        && !file.contains('/')
        && file.len() > 4
}

// ---------------------------------------------------------------- npm

fn npm(st: &State, f: &dyn Fetcher, r: &Req, rest: &str) -> Reply {
    if rest == "-/ping" || rest.starts_with("-/ping?") {
        return Reply::json(200, &json!({}));
    }
    if let Some(sec) = rest.strip_prefix("-/npm/v1/security/") {
        // npm audit の問い合わせ（入れているパッケージの名前と版の一覧）。判定には関わらないので中継する
        if r.method != "POST" || !sec.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_')) {
            return Reply::error(404, "扱わない問い合わせです");
        }
        return match f.post(&format!("{NPM_UP}/-/npm/v1/security/{sec}"), r.content_type, r.body, 16 << 20) {
            Ok((code, b)) => Reply {
                status: code,
                ctype: "application/json",
                body: Body::Bytes(b),
                decisions: vec![],
                headers: vec![],
            },
            Err(e) => Reply::error(502, &format!("上流に届きません: {e}")),
        };
    }
    if r.method != "GET" && r.method != "HEAD" {
        return Reply::error(
            405,
            "読み取り（GET）だけを扱います。publish 等は registry.npmjs.org へ直接行ってください",
        );
    }
    // `<名前>` か `<名前>/-/<ファイル>`。スコープ付きは `@s/p` と `@s%2fp` の両方が来る
    let (raw_name, file) = match rest.split_once("/-/") {
        Some((n, file)) => (n, Some(file)),
        None => (rest, None),
    };
    let Some(name) = unescape(raw_name) else { return Reply::error(400, "名前の形が正しくありません") };
    if !guard::valid_npm_name(&name) {
        return Reply::error(400, "名前の形が正しくありません");
    }
    let (p, db) = match ready(st) {
        Ok(x) => x,
        Err(m) => return unverifiable(Eco::Npm, &name, None, if file.is_some() { "tarball" } else { "meta" }, &m),
    };
    let doc = match st.npm_doc(f, &name) {
        Ok(Some(d)) => d,
        Ok(None) => return Reply::error(404, "見つかりません"),
        Err(e) => return upstream_failed(Eco::Npm, &name, None, "meta", &e),
    };
    match file {
        None => npm_meta(&name, &doc, &db, &p, tarball_base(r)),
        Some(file) => npm_tarball(st, f, &name, file, &doc, &db, &p),
    }
}

/// tarball の URL を guard に向け直すツールか（v0.5.18）。向け直すときは guard の `/npm/` の URL を返す。
/// npm は取得先に置き換える（replace-registry-host）ので要らない。pnpm と yarn 2 以降は、パッケージ情報に書かれた
/// tarball の URL をそのまま取りに行く（guard を迂回する）。guard の `/npm/` の形にしておけば、どちらも
/// 取得先から組み立てた URL と同じとみなし、ロックファイルに URL を書かない（pnpm 10.28・12.31、yarn 4.12・4.19 で確認）。
/// bun と yarn 1 はロックファイルに URL をそのまま書く（127.0.0.1 が残る）ので向け直さない（G1t で知らせる）
fn tarball_base(r: &Req) -> Option<String> {
    let ua = r.user_agent;
    // yarn 2 以降は got の既定の User-Agent で来る
    (ua.starts_with("pnpm/") || ua.starts_with("got (")).then(|| format!("http://{}/npm/", r.host))
}

/// パッケージ情報の tarball の URL のうち、上流（registry.npmjs.org）のものを guard に向け直す
fn rewrite_tarballs(d: &mut Value, base: &str) {
    let up = format!("{NPM_UP}/");
    if let Some(vs) = d.get_mut("versions").and_then(Value::as_object_mut) {
        for v in vs.values_mut() {
            if let Some(t) = v.pointer_mut("/dist/tarball") {
                if let Some(rest) = t.as_str().and_then(|s| s.strip_prefix(&up)) {
                    *t = Value::String(format!("{base}{rest}"));
                }
            }
        }
    }
}

fn npm_meta(name: &str, doc: &Value, db: &kanmon_core::mal::MalDb, p: &Policy, base: Option<String>) -> Reply {
    let mut d = doc.clone();
    let res = match guard::filter_npm(&mut d, name, db, p) {
        Ok(x) => x,
        Err(e) => return unverifiable(Eco::Npm, name, None, "meta", &format!("パッケージ情報を読めません: {e}")),
    };
    let mut rep = if res.kept == 0 {
        let why = res.removed.first().map(|(_, r)| r.message()).unwrap_or_else(|| "版がありません".into());
        Reply::error(403, &format!("{name} の版はすべて止めています（{why}）")).with(all_removed(
            Eco::Npm,
            name,
            &res.removed,
        ))
    } else {
        annotate(&mut d, "_kanmonGuard", &res.removed);
        if let Some(b) = &base {
            rewrite_tarballs(&mut d, b);
        }
        let mut r = Reply::json(200, &d);
        r.decisions = filtered(Eco::Npm, name, &res.removed, "パッケージ情報");
        r
    };
    rep.decisions.truncate(20);
    rep
}

/// 全版を外したときの判定（すべて悪性なら reason は malicious）
fn all_removed(eco: Eco, name: &str, removed: &[(String, Reason)]) -> Decision {
    let mal = removed.iter().find_map(|(_, r)| match r {
        Reason::Malicious(id) => Some(id.clone()),
        _ => None,
    });
    let all_mal = !removed.is_empty() && removed.iter().all(|(_, r)| matches!(r, Reason::Malicious(_)));
    Decision {
        eco,
        name: name.into(),
        version: None,
        block: true,
        reason: if all_mal { "malicious" } else { "all_removed" }.into(),
        id: if all_mal { mal } else { None },
        detail: removed.first().map(|(_, r)| r.message()).unwrap_or_default(),
        what: "meta",
    }
}

/// 一部の版を外したとき：悪性の版を外したことだけを知らせる（入れる処理は続くので block ではない。
/// kanmond は filter として扱う）。クールダウンで外したものは日常なので知らせない
fn filtered(eco: Eco, name: &str, removed: &[(String, Reason)], place: &str) -> Vec<Decision> {
    removed
        .iter()
        .filter_map(|(v, r)| match r {
            Reason::Malicious(id) => Some(Decision {
                eco,
                name: name.into(),
                version: Some(v.clone()),
                block: false,
                reason: "malicious".into(),
                id: Some(id.clone()),
                detail: format!("{place}から外しました：{}", r.message()),
                what: "meta",
            }),
            _ => None,
        })
        .collect()
}

fn npm_tarball(
    st: &State,
    f: &dyn Fetcher,
    name: &str,
    file: &str,
    doc: &Value,
    db: &kanmon_core::mal::MalDb,
    p: &Policy,
) -> Reply {
    let Some(ver) = guard::npm_tarball_version(name, file) else {
        return blocked(Eco::Npm, name, None, "tarball", &Reason::Malformed);
    };
    let published = doc.get("time").and_then(|t| t.get(&ver)).and_then(Value::as_str).and_then(guard::parse_time);
    if let Some(r) = guard::judge(db, Eco::Npm, name, &ver, published, p) {
        return blocked(Eco::Npm, name, Some(&ver), "tarball", &r);
    }
    let paused = st.paused();
    let (url, digest) = match guard::npm_dist(doc, &ver) {
        Ok(x) => x,
        Err(e) => return unverifiable(Eco::Npm, name, Some(&ver), "tarball", &format!("{e}")),
    };
    fetch_verified(st, f, Eco::Npm, name, &ver, &url, digest, "tarball", paused, "application/octet-stream")
}

// ---------------------------------------------------------------- PyPI

fn pypi_index(st: &State, f: &dyn Fetcher, r: &Req, raw: &str) -> Reply {
    let Some(name) = unescape(raw) else { return Reply::error(400, "名前の形が正しくありません") };
    if name.is_empty() {
        return Reply::error(404, "全体の索引は扱いません（個別のプロジェクトを指定してください）");
    }
    if !guard::valid_pypi_name(&name) {
        return Reply::error(400, "名前の形が正しくありません");
    }
    let project = normalize(Eco::Pypi, &name);
    let (p, db) = match ready(st) {
        Ok(x) => x,
        Err(m) => return unverifiable(Eco::Pypi, &project, None, "meta", &m),
    };
    let doc = match st.pypi_doc(f, &project) {
        Ok(Some(d)) => d,
        Ok(None) => return Reply::error(404, "見つかりません"),
        Err(e) => return upstream_failed(Eco::Pypi, &project, None, "meta", &e),
    };
    let base = format!("http://{}/pypi/files/", r.host);
    let mut d = (*doc).clone();
    let res = match guard::filter_pypi(&mut d, &project, &db, &p, &base) {
        Ok(x) => x,
        Err(e) => return unverifiable(Eco::Pypi, &project, None, "meta", &format!("索引を読めません: {e}")),
    };
    annotate(&mut d, "_kanmon_guard", &res.removed);
    let mut rep = if r.accept.contains(PYPI_JSON) {
        Reply {
            status: 200,
            ctype: PYPI_JSON,
            body: Body::Bytes(d.to_string().into_bytes()),
            decisions: vec![],
            headers: vec![],
        }
    } else {
        Reply {
            status: 200,
            ctype: "text/html; charset=utf-8",
            body: Body::Bytes(guard::pypi_html(&d, &project).into_bytes()),
            decisions: vec![],
            headers: vec![],
        }
    };
    if res.kept == 0 && !res.removed.is_empty() {
        rep.decisions.push(all_removed(Eco::Pypi, &project, &res.removed));
    } else {
        rep.decisions = filtered(Eco::Pypi, &project, &res.removed, "索引");
    }
    rep.decisions.truncate(20);
    rep
}

fn pypi_file(st: &State, f: &dyn Fetcher, rest: &str) -> Reply {
    let parts: Vec<&str> = rest.splitn(3, '/').collect();
    let [project, sha, filename] = parts[..] else { return Reply::error(404, "見つかりません") };
    let Some(filename) = unescape(filename) else {
        return Reply::error(400, "ファイル名の形が正しくありません");
    };
    if !guard::valid_pypi_name(project) || normalize(Eco::Pypi, project) != project || sha.len() != 64 {
        return Reply::error(400, "パスの形が正しくありません");
    }
    let (p, db) = match ready(st) {
        Ok(x) => x,
        Err(m) => return unverifiable(Eco::Pypi, project, None, "file", &m),
    };
    let doc = match st.pypi_doc(f, project) {
        Ok(Some(d)) => d,
        Ok(None) => return Reply::error(404, "見つかりません"),
        Err(e) => return upstream_failed(Eco::Pypi, project, None, "file", &e),
    };
    // 索引にある（ファイル名と sha256 が両方一致する）ものだけを取る
    let entry = doc.get("files").and_then(Value::as_array).and_then(|fs| {
        fs.iter().find(|x| {
            x.get("filename").and_then(Value::as_str) == Some(filename.as_str())
                && x.get("hashes")
                    .and_then(|h| h.get("sha256"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case(sha))
        })
    });
    let Some(entry) = entry else { return Reply::error(404, "索引にないファイルです") };
    let Some(ver) = guard::pypi_file_version(project, &filename) else {
        return blocked(Eco::Pypi, project, None, "file", &Reason::Malformed);
    };
    let published = entry.get("upload-time").and_then(Value::as_str).and_then(guard::parse_time);
    if let Some(r) = guard::judge(&db, Eco::Pypi, project, &ver, published, &p) {
        return blocked(Eco::Pypi, project, Some(&ver), "file", &r);
    }
    let paused = st.paused();
    let Some(url) = entry.get("url").and_then(Value::as_str) else {
        return unverifiable(Eco::Pypi, project, Some(&ver), "file", "ファイルの URL がありません");
    };
    // 索引の URL は相対のことがある（PEP 503）。pypi.org の索引は絶対 URL を返す
    let url = if url.starts_with("https://") { url.to_string() } else { format!("{PYPI_UP}/{project}/{url}") };
    let ctype = "application/octet-stream";
    fetch_verified(
        st,
        f,
        Eco::Pypi,
        project,
        &ver,
        &url,
        Digest::Sha256Hex(sha.to_ascii_lowercase()),
        "file",
        paused,
        ctype,
    )
}

// ---------------------------------------------------------------- uv（proxy-index）

fn uv_index(st: &State, f: &dyn Fetcher, r: &Req, raw: &str) -> Reply {
    let Some(name) = unescape(raw) else { return Reply::error(400, "名前の形が正しくありません") };
    if name.is_empty() {
        return Reply::error(404, "全体の索引は扱いません（個別のプロジェクトを指定してください）");
    }
    if !guard::valid_pypi_name(&name) {
        return Reply::error(400, "名前の形が正しくありません");
    }
    let project = normalize(Eco::Pypi, &name);
    let (p, db) = match ready(st) {
        Ok(x) => x,
        Err(m) => return unverifiable(Eco::Pypi, &project, None, "meta", &m),
    };
    let doc = match st.pypi_doc(f, &project) {
        Ok(Some(d)) => d,
        Ok(None) => return Reply::error(404, "見つかりません"),
        Err(e) => return upstream_failed(Eco::Pypi, &project, None, "meta", &e),
    };
    let base = format!("http://{}/uv/packages/", r.host);
    let mut d = (*doc).clone();
    let res = match guard::filter_pypi_with(&mut d, &project, &db, &p, guard::FileUrl::UvArtifact(&base)) {
        Ok(x) => x,
        Err(e) => return unverifiable(Eco::Pypi, &project, None, "meta", &format!("索引を読めません: {e}")),
    };
    annotate(&mut d, "_kanmon_guard", &res.removed);
    // uv は JSON（PEP 691）を求める。HTML は返さない
    let mut rep = Reply {
        status: 200,
        ctype: PYPI_JSON,
        body: Body::Bytes(d.to_string().into_bytes()),
        decisions: vec![],
        headers: vec![],
    };
    if res.kept == 0 && !res.removed.is_empty() {
        rep.decisions.push(all_removed(Eco::Pypi, &project, &res.removed));
    } else {
        rep.decisions = filtered(Eco::Pypi, &project, &res.removed, "索引");
    }
    rep.decisions.truncate(20);
    rep
}

/// ファイル名から、索引を引くプロジェクト名の候補を出す（多くて 4 つ）。
/// wheel は最初の `-` の前。sdist は名前に `-` を含みうるので、`-` の位置ごとに前の部分を候補にする
fn uv_project_candidates(filename: &str) -> Vec<String> {
    let mut out = vec![];
    let stem = filename.strip_suffix(".whl").unwrap_or(filename);
    for (i, c) in stem.char_indices() {
        if c == '-' && i > 0 {
            let n = normalize(Eco::Pypi, &stem[..i]);
            if guard::valid_pypi_name(&n) && !out.contains(&n) {
                out.push(n);
            }
            if filename.ends_with(".whl") || out.len() >= 4 {
                break;
            }
        }
    }
    out
}

fn uv_file(st: &State, f: &dyn Fetcher, path: &str) -> Reply {
    if !guard::valid_artifact_path(path) {
        return Reply::error(400, "パスの形が正しくありません");
    }
    let upstream = format!("{}{path}", guard::PYPI_FILES_BASE);
    let filename = path.rsplit('/').next().unwrap_or("");
    let cands = uv_project_candidates(filename);
    if cands.is_empty() {
        return blocked(Eco::Pypi, filename, None, "file", &Reason::Malformed);
    }
    let (p, db) = match ready(st) {
        Ok(x) => x,
        Err(m) => return unverifiable(Eco::Pypi, &cands[0], None, "file", &m),
    };
    // 索引に「同じ URL」で載っているファイルだけを取る（ファイル名とハッシュは索引のものを使う）
    let mut found = None;
    for project in &cands {
        let doc = match st.pypi_doc(f, project) {
            Ok(Some(d)) => d,
            Ok(None) => continue,
            Err(e) => return upstream_failed(Eco::Pypi, project, None, "file", &e),
        };
        let hit = doc.get("files").and_then(Value::as_array).and_then(|fs| {
            fs.iter().find(|x| x.get("url").and_then(Value::as_str) == Some(upstream.as_str())).cloned()
        });
        if let Some(e) = hit {
            found = Some((project.clone(), e));
            break;
        }
    }
    let Some((project, entry)) = found else { return Reply::error(404, "索引にないファイルです") };
    if entry.get("filename").and_then(Value::as_str) != Some(filename) {
        return blocked(Eco::Pypi, &project, None, "file", &Reason::Malformed);
    }
    let Some(sha) = entry
        .get("hashes")
        .and_then(|h| h.get("sha256"))
        .and_then(Value::as_str)
        .filter(|s| s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
    else {
        return unverifiable(Eco::Pypi, &project, None, "file", "索引に sha256 がありません");
    };
    let Some(ver) = guard::pypi_file_version(&project, filename) else {
        return blocked(Eco::Pypi, &project, None, "file", &Reason::Malformed);
    };
    let published = entry.get("upload-time").and_then(Value::as_str).and_then(guard::parse_time);
    if let Some(r) = guard::judge(&db, Eco::Pypi, &project, &ver, published, &p) {
        return blocked(Eco::Pypi, &project, Some(&ver), "file", &r);
    }
    let paused = st.paused();
    fetch_verified(
        st,
        f,
        Eco::Pypi,
        &project,
        &ver,
        &upstream,
        Digest::Sha256Hex(sha),
        "file",
        paused,
        "application/octet-stream",
    )
}

// ---------------------------------------------------------------- RubyGems（compact index、v0.5.19）

const GEM_UP: &str = "https://rubygems.org";

/// bundler（mirror）と gem（sources）の取得先。compact index（bundler 4.0・RubyGems 3.5 で確認）：
/// - `/versions`：全 gem の版の一覧（25 MB。2 回目からは Range と ETag の差分）。中身はそのまま中継する
/// - `/info/<名前>`：版ごとの依存・sha256・公開日時。止める版の行を外す（中身の sha-256 の見出しは付けない）
/// - `/gems/<名前>-<版>.gem`：判定してから、`/info` の sha256 と照合して渡す（ロックファイルで固定した版もここで止まる）
/// - `/quick/Marshal.4.8/…`・`/specs.4.8.gz` 等：gemspec と一覧。本体ではないので中継する（入れる段階の `/gems/` で止める）
fn rubygems(st: &State, f: &dyn Fetcher, r: &Req, rest: &str) -> Reply {
    if r.method != "GET" && r.method != "HEAD" {
        return Reply::error(405, "GET と HEAD だけを扱います");
    }
    let head = r.method == "HEAD";
    match rest {
        "versions" => return gem_relay(st, f, "versions", head, r.relay, "text/plain; charset=utf-8"),
        "specs.4.8.gz" | "latest_specs.4.8.gz" | "prerelease_specs.4.8.gz" => {
            return gem_relay(st, f, rest, head, &[], "application/octet-stream")
        }
        _ => {}
    }
    if let Some(file) = rest.strip_prefix("quick/Marshal.4.8/") {
        if file.ends_with(".gemspec.rz") && !file.contains('/') && file.len() <= 300 {
            return gem_relay(st, f, rest, head, &[], "application/octet-stream");
        }
        return Reply::error(404, "見つかりません");
    }
    if let Some(name) = rest.strip_prefix("info/") {
        if head {
            return Reply::error(405, "GET だけを扱います");
        }
        return gem_info(st, f, name);
    }
    if let Some(file) = rest.strip_prefix("gems/") {
        if head {
            return Reply::error(405, "GET だけを扱います");
        }
        return gem_file(st, f, file);
    }
    // bundler の古い API（/api/v1/dependencies）等は扱わない（bundler は compact index か一覧に切り替える）
    Reply::error(404, "このパスは扱いません（/rubygems/versions・info・gems・quick）")
}

/// 中身を変えずに中継する（`/versions` は Range と ETag も）
fn gem_relay(st: &State, f: &dyn Fetcher, path: &str, head: bool, req: &[(&str, &str)], ctype: &'static str) -> Reply {
    let url = format!("{GEM_UP}/{path}");
    let res = (|| -> Result<(kanmon_net::Relayed, std::fs::File)> {
        let mut file = st.temp_file()?;
        let rel = f.relay(&url, head, req, st.cfg.max_file, &mut file)?;
        file.flush()?;
        file.rewind()?;
        Ok((rel, file))
    })();
    match res {
        Ok((rel, file)) => Reply {
            status: rel.status,
            ctype,
            body: if head { Body::Bytes(vec![]) } else { Body::File(file) },
            decisions: vec![],
            headers: rel.headers.into_iter().filter(|(k, _)| k != "content-type").collect(),
        },
        Err(e) => Reply::error(502, &format!("上流に届きません: {e:#}")),
    }
}

fn gem_info(st: &State, f: &dyn Fetcher, name: &str) -> Reply {
    if !guard::valid_gem_name(name) {
        return Reply::error(400, "名前の形が正しくありません");
    }
    let (p, db) = match ready(st) {
        Ok(x) => x,
        Err(m) => return unverifiable(Eco::Rubygems, name, None, "meta", &m),
    };
    let text = match st.gem_info(f, name) {
        Ok(Some(t)) => t,
        Ok(None) => return Reply::error(404, "見つかりません"),
        Err(e) => return upstream_failed(Eco::Rubygems, name, None, "meta", &e),
    };
    let (out, removed, kept) = guard::filter_gem_info(text.as_str().unwrap_or(""), name, &db, &p);
    // bundler 1.x は ETag を中身の MD5（引用符つき）と照らし、合わなければ止まる（macOS 標準の bundler 1.17.2 で確認）。
    // 新しい bundler は中身の sha-256（repr-digest）を見るので、こちらは付けない（上流の値は外した後の中身と合わない）
    let etag = {
        use md5::Digest as _;
        format!("\"{:x}\"", md5::Md5::digest(out.as_bytes()))
    };
    let mut rep = Reply {
        status: 200,
        ctype: "text/plain; charset=utf-8",
        body: Body::Bytes(out.into_bytes()),
        decisions: vec![],
        headers: vec![("etag".into(), etag)],
    };
    rep.decisions = if kept == 0 && !removed.is_empty() {
        vec![all_removed(Eco::Rubygems, name, &removed)]
    } else {
        filtered(Eco::Rubygems, name, &removed, "版の一覧")
    };
    rep.decisions.truncate(20);
    rep
}

fn gem_file(st: &State, f: &dyn Fetcher, file: &str) -> Reply {
    let cands = guard::gem_file_candidates(file);
    if cands.is_empty() || file.contains('/') || file.len() > 300 {
        return Reply::error(400, "ファイル名の形が正しくありません");
    }
    let (p, db) = match ready(st) {
        Ok(x) => x,
        Err(m) => return unverifiable(Eco::Rubygems, &cands[0].0, None, "file", &m),
    };
    // 名前の候補ごとに /info を引き、platform も含めた版が載っているものを使う
    let mut found = None;
    for (name, full) in &cands {
        match st.gem_info(f, name) {
            Ok(Some(t)) => {
                if let Some(g) = guard::gem_info_entry(t.as_str().unwrap_or(""), full) {
                    found = Some((name.clone(), g));
                    break;
                }
            }
            Ok(None) => {}
            Err(e) => return upstream_failed(Eco::Rubygems, name, None, "file", &e),
        }
    }
    let Some((name, g)) = found else { return Reply::error(404, "版の一覧にない gem です") };
    if let Some(r) = guard::judge(&db, Eco::Rubygems, &name, &g.version, g.created, &p) {
        return blocked(Eco::Rubygems, &name, Some(&g.version), "file", &r);
    }
    let Some(sha) = g.sha256 else {
        return unverifiable(Eco::Rubygems, &name, Some(&g.version), "file", "版の一覧に sha256 がありません");
    };
    let paused = st.paused();
    fetch_verified(
        st,
        f,
        Eco::Rubygems,
        &name,
        &g.version,
        &format!("{GEM_UP}/gems/{file}"),
        Digest::Sha256Hex(sha),
        "file",
        paused,
        "application/octet-stream",
    )
}

// ---------------------------------------------------------------- 共通：取得とハッシュの照合

struct Tee<'a> {
    file: &'a mut std::fs::File,
    v: &'a mut Verifier,
}

impl Write for Tee<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.file.write(b)?;
        self.v.update(&b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[allow(clippy::too_many_arguments)]
fn fetch_verified(
    st: &State,
    f: &dyn Fetcher,
    eco: Eco,
    name: &str,
    ver: &str,
    url: &str,
    digest: Digest,
    what: &'static str,
    paused: Option<Pause>,
    ctype: &'static str,
) -> Reply {
    if !kanmon_net::allowed_url(url) {
        return unverifiable(eco, name, Some(ver), what, &format!("許可していない取得先です: {url}"));
    }
    let res = (|| -> Result<Option<std::fs::File>> {
        let mut file = st.temp_file()?;
        let mut v = Verifier::new(digest);
        f.get_to(url, st.cfg.max_file, &mut Tee { file: &mut file, v: &mut v })?;
        if !v.finish() {
            return Ok(None);
        }
        file.flush()?;
        file.rewind()?;
        Ok(Some(file))
    })();
    let ok = |reason: &str, detail: String| Decision {
        eco,
        name: name.into(),
        version: Some(ver.into()),
        block: false,
        reason: reason.into(),
        id: None,
        detail,
        what,
    };
    match res {
        Ok(Some(file)) => Reply { status: 200, ctype, body: Body::File(file), decisions: vec![], headers: vec![] }
            .with(match paused {
                Some(p) => ok("paused", format!("一時的な素通し中（{} まで）", p.until_text())),
                None => ok("ok", String::new()),
            }),
        Ok(None) => {
            Reply::error(502, "ハッシュが合いません（レジストリの記録と違うファイルが届きました）").with(Decision {
                block: true,
                reason: "hash_mismatch".into(),
                detail: format!("ハッシュが合いません: {url}"),
                ..ok("", String::new())
            })
        }
        Err(e) => match kanmon_net::status_of(&e) {
            Some(404) => Reply::error(404, "見つかりません"),
            _ => upstream_failed(eco, name, Some(ver), what, &e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Cfg;
    use base64::Engine as _;
    use sha2::Digest as _;
    use std::collections::HashMap;
    use std::sync::Mutex;

    pub struct Fake {
        pub m: HashMap<String, Vec<u8>>,
        pub calls: Mutex<Vec<String>>,
    }
    impl Fetcher for Fake {
        fn get(&self, url: &str, max: u64) -> Result<Vec<u8>> {
            self.calls.lock().unwrap().push(url.to_string());
            let d = self
                .m
                .get(url)
                .cloned()
                .ok_or_else(|| anyhow::Error::from(kanmon_net::StatusError { code: 404, url: url.into() }))?;
            // 失敗の真似（v0.5.21）：届かない・上流の 503・それ以外の失敗
            match d.as_slice() {
                b"!unreachable" => return Err(kanmon_net::Unreachable("Dns Failed".into()).into()),
                b"!503" => return Err(kanmon_net::StatusError { code: 503, url: url.into() }.into()),
                b"!tls" => anyhow::bail!("tls connection init failed: invalid peer certificate"),
                _ => {}
            }
            if d.len() as u64 > max {
                anyhow::bail!("大きすぎる");
            }
            Ok(d)
        }
        fn post(&self, url: &str, _: &str, body: &[u8], _: u64) -> Result<(u16, Vec<u8>)> {
            Ok((200, format!("{url} {}", body.len()).into_bytes()))
        }
        fn relay(
            &self,
            url: &str,
            head: bool,
            req: &[(&str, &str)],
            _: u64,
            out: &mut dyn std::io::Write,
        ) -> Result<kanmon_net::Relayed> {
            let hs: Vec<String> = req.iter().map(|(k, v)| format!("{k}={v}")).collect();
            self.calls.lock().unwrap().push(format!("relay {url} head={head} {}", hs.join(" ")));
            let Some(d) = self.m.get(url) else {
                return Ok(kanmon_net::Relayed { status: 404, headers: vec![] });
            };
            let ranged = req.iter().any(|(k, _)| *k == "range");
            if !head {
                out.write_all(if ranged { &d[d.len() - 1..] } else { d })?;
            }
            Ok(kanmon_net::Relayed {
                status: if ranged { 206 } else { 200 },
                headers: vec![("etag".into(), "\"v1\"".into()), ("content-type".into(), "text/plain".into())],
            })
        }
    }

    const NOW: i64 = 1_798_329_600; // 2026-12-27T00:00:00Z

    fn state(dir: &std::path::Path) -> State {
        let db = kanmon_core::mal::MalDb::parse(&format!(
            "KMAL1\t{}\t2\nnpm\tevil\tMAL-1\t*\npypi\tbad-pkg\tMAL-2\tv=1.0\n",
            NOW - 86_400
        ))
        .unwrap();
        let mut cfg = Cfg::for_test(dir);
        cfg.cooldown_s = 3 * 86_400;
        let st = State::new(cfg);
        st.set_mal_for_test(db);
        st.set_now_for_test(NOW);
        st
    }

    fn req<'a>(path: &'a str) -> Req<'a> {
        Req {
            method: "GET",
            path,
            host: "127.0.0.1:18873",
            accept: "",
            user_agent: "npm/10.9.9 node/v22",
            content_type: "",
            relay: &[],
            body: b"",
        }
    }

    fn body(r: &mut Reply) -> Vec<u8> {
        match &mut r.body {
            Body::Bytes(b) => b.clone(),
            Body::File(f) => {
                let mut v = vec![];
                std::io::Read::read_to_end(f, &mut v).unwrap();
                v
            }
        }
    }

    fn integ(d: &[u8]) -> String {
        format!("sha512-{}", base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(d)))
    }

    fn npm_fake() -> Fake {
        let doc = json!({
            "name": "is-number",
            "dist-tags": {"latest": "7.1.0"},
            "versions": {
                "7.0.0": {"dist": {"tarball": "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz", "integrity": integ(b"good")}},
                "7.1.0": {"dist": {"tarball": "https://registry.npmjs.org/is-number/-/is-number-7.1.0.tgz", "integrity": integ(b"new")}},
                "6.0.0": {"dist": {"tarball": "https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz", "integrity": integ(b"good")}}
            },
            "time": {"7.0.0": "2020-01-01T00:00:00Z", "6.0.0": "2019-01-01T00:00:00Z", "7.1.0": "2026-12-26T00:00:00Z"}
        });
        let evil = json!({"name": "evil", "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": {"dist": {"tarball": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz", "integrity": integ(b"x")}}},
            "time": {"1.0.0": "2020-01-01T00:00:00Z"}});
        let mut m = HashMap::new();
        m.insert("https://registry.npmjs.org/is-number".into(), doc.to_string().into_bytes());
        m.insert("https://registry.npmjs.org/evil".into(), evil.to_string().into_bytes());
        m.insert("https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz".into(), b"good".to_vec());
        m.insert("https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz".into(), b"tampered".to_vec());
        Fake { m, calls: Mutex::new(vec![]) }
    }

    #[test]
    fn npm_paths() {
        let d = std::env::temp_dir().join(format!("kg-npm-{}", std::process::id()));
        let st = state(&d);
        let f = npm_fake();
        // packument：クールダウン中の 7.1.0 を消し、latest を 7.0.0 に
        let mut r = handle(&st, &f, &req("/npm/is-number"));
        assert_eq!(r.status, 200);
        let v: Value = serde_json::from_slice(&body(&mut r)).unwrap();
        assert_eq!(v["dist-tags"]["latest"], "7.0.0");
        assert!(v["versions"].get("7.1.0").is_none());
        assert!(v["_kanmonGuard"]["removed"]["7.1.0"].as_str().unwrap().contains("クールダウン"));
        assert!(r.decisions.is_empty());
        // 古い版の tarball は integrity と照合して返す
        let mut r = handle(&st, &f, &req("/npm/is-number/-/is-number-7.0.0.tgz"));
        assert_eq!((r.status, body(&mut r)), (200, b"good".to_vec()));
        assert_eq!(r.decisions[0].reason, "ok");
        // ロックファイルで固定されたクールダウン中の版も止める
        let r = handle(&st, &f, &req("/npm/is-number/-/is-number-7.1.0.tgz"));
        assert_eq!(r.status, 403);
        assert_eq!((r.decisions[0].reason.as_str(), r.decisions[0].block), ("cooldown", true));
        // ハッシュ不一致
        let r = handle(&st, &f, &req("/npm/is-number/-/is-number-6.0.0.tgz"));
        assert_eq!((r.status, r.decisions[0].reason.as_str()), (502, "hash_mismatch"));
        // 悪性（全版）：packument は 403 と、悪性の版を外した知らせ
        let r = handle(&st, &f, &req("/npm/evil"));
        assert_eq!(r.status, 403);
        // すべて悪性なら 1 件の block（reason は malicious）
        assert_eq!(r.decisions.len(), 1);
        assert_eq!((r.decisions[0].reason.as_str(), r.decisions[0].block), ("malicious", true));
        assert_eq!(r.decisions[0].id.as_deref(), Some("MAL-1"));
        let r = handle(&st, &f, &req("/npm/evil/-/evil-1.0.0.tgz"));
        assert_eq!((r.status, r.decisions[0].id.as_deref()), (403, Some("MAL-1")));
        // 上流に無い
        assert_eq!(handle(&st, &f, &req("/npm/nothing-here")).status, 404);
        // 外の名前・壊れたパス・書き込み
        assert_eq!(handle(&st, &f, &Req { host: "evil.example:18873", ..req("/npm/is-number") }).status, 403);
        assert_eq!(handle(&st, &f, &req("/npm/../etc/passwd")).status, 400);
        assert_eq!(handle(&st, &f, &Req { method: "PUT", ..req("/npm/is-number") }).status, 405);
        // audit は中継
        let mut r =
            handle(&st, &f, &Req { method: "POST", body: b"{}", ..req("/npm/-/npm/v1/security/advisories/bulk") });
        assert_eq!(body(&mut r), b"https://registry.npmjs.org/-/npm/v1/security/advisories/bulk 2".to_vec());
        // パッケージ情報はキャッシュから（上流には 1 回ずつ）
        let calls = f.calls.lock().unwrap();
        assert_eq!(calls.iter().filter(|u| u.as_str() == "https://registry.npmjs.org/is-number").count(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn npm_root_tarball_paths() {
        // npx・npm pack は /npm/ を落としてルートに来る
        let d = std::env::temp_dir().join(format!("kg-npmroot-{}", std::process::id()));
        let st = state(&d);
        let f = npm_fake();
        let mut r = handle(&st, &f, &req("/is-number/-/is-number-7.0.0.tgz"));
        assert_eq!((r.status, body(&mut r)), (200, b"good".to_vec()));
        assert_eq!((r.decisions[0].reason.as_str(), r.decisions[0].what), ("ok", "tarball"));
        // 止める動きは /npm/ と同じ（クールダウン・悪性・ハッシュ不一致）
        assert_eq!(handle(&st, &f, &req("/is-number/-/is-number-7.1.0.tgz")).status, 403);
        let r = handle(&st, &f, &req("/evil/-/evil-1.0.0.tgz"));
        assert_eq!((r.status, r.decisions[0].id.as_deref()), (403, Some("MAL-1")));
        assert_eq!(handle(&st, &f, &req("/is-number/-/is-number-6.0.0.tgz")).status, 502);
        // tarball の形でないものは扱わない（パッケージ情報・ほかのパス）
        for p in [
            "/is-number",
            "/-/ping",
            "/is-number/-/x/y.tgz",
            "/a/b/c/-/c-1.0.0.tgz",
            "/is-number/-/.tgz",
            "/_x/-/a.tgz",
        ] {
            assert_eq!(handle(&st, &f, &req(p)).status, 404, "{p}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tarball_urls_for_pnpm_and_yarn() {
        let d = std::env::temp_dir().join(format!("kg-npmua-{}", std::process::id()));
        let st = state(&d);
        let f = npm_fake();
        let tb = |ua: &str| {
            let mut r = handle(&st, &f, &Req { user_agent: ua, ..req("/npm/is-number") });
            let v: Value = serde_json::from_slice(&body(&mut r)).unwrap();
            v["versions"]["7.0.0"]["dist"]["tarball"].as_str().unwrap().to_string()
        };
        // npm・bun・yarn 1 は上流のまま（npm は取得先に置き換える。bun・yarn 1 はロックファイルに URL を書くので向け直さない）
        for ua in ["npm/10.9.9 node/v22", "Bun/1.4.5", "yarn/1.22.22 npm/? node/v22.24.0 linux x64", ""] {
            assert_eq!(tb(ua), "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz", "{ua}");
        }
        // pnpm と yarn 2 以降（got）は guard の /npm/ に向け直す
        for ua in ["pnpm/10.28.0 npm/? node/v22.24.0 linux x64", "got (https://github.com/sindresorhus/got)"] {
            assert_eq!(tb(ua), "http://127.0.0.1:18873/npm/is-number/-/is-number-7.0.0.tgz", "{ua}");
        }
        // 向け直した先で、判定と照合が働く
        let mut r = handle(&st, &f, &req("/npm/is-number/-/is-number-7.0.0.tgz"));
        assert_eq!((r.status, body(&mut r)), (200, b"good".to_vec()));
        // 上流以外の URL（別のレジストリ）は触らない
        let mut v = json!({"versions": {"1.0.0": {"dist": {"tarball": "https://example.org/x/-/x-1.0.0.tgz"}}}});
        rewrite_tarballs(&mut v, "http://127.0.0.1:18873/npm/");
        assert_eq!(v["versions"]["1.0.0"]["dist"]["tarball"], "https://example.org/x/-/x-1.0.0.tgz");
        let _ = std::fs::remove_dir_all(&d);
    }

    fn gem_sha(d: &[u8]) -> String {
        format!("{:x}", sha2::Sha256::digest(d))
    }

    fn gem_fake() -> (Fake, State, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("kg-gem-{}-{}", std::process::id(), rand_tag()));
        let st = state(&d);
        st.set_mal_for_test(
            kanmon_core::mal::MalDb::parse(&format!("KMAL1\t{}\t1\nrubygems\track\tMAL-R\tv=3.1.8\n", NOW - 86_400))
                .unwrap(),
        );
        let (g7, g8, g9) = (b"gem-3.1.7".to_vec(), b"gem-3.1.8".to_vec(), b"gem-3.2.9".to_vec());
        let info = format!(
            "---\n3.1.7 |checksum:{},created_at:2024-07-11T01:00:00Z\n3.1.8 |checksum:{},created_at:2024-10-14T01:00:00Z\n3.2.9 |checksum:{},created_at:2026-12-26T12:00:00Z\n3.1.6 |checksum:{},created_at:2024-05-01T01:00:00Z\n",
            gem_sha(&g7),
            gem_sha(&g8),
            gem_sha(&g9),
            gem_sha(b"other")
        );
        let mut m = HashMap::new();
        m.insert("https://rubygems.org/info/rack".to_string(), info.into_bytes());
        m.insert("https://rubygems.org/gems/rack-3.1.7.gem".to_string(), g7);
        m.insert("https://rubygems.org/gems/rack-3.1.8.gem".to_string(), g8);
        m.insert("https://rubygems.org/gems/rack-3.2.9.gem".to_string(), g9);
        m.insert("https://rubygems.org/gems/rack-3.1.6.gem".to_string(), b"tampered".to_vec());
        m.insert("https://rubygems.org/versions".to_string(), b"created_at: x\n---\nrack 3.1.8 abc\n".to_vec());
        m.insert("https://rubygems.org/quick/Marshal.4.8/rack-3.1.7.gemspec.rz".to_string(), b"spec".to_vec());
        (Fake { m, calls: Mutex::new(vec![]) }, st, d)
    }

    fn rand_tag() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::Relaxed)
    }

    #[test]
    fn rubygems_info_and_gems() {
        let (f, st, d) = gem_fake();
        // /info：悪性の 3.1.8 とクールダウン中の 3.2.9 を外す。中身の sha-256 の見出しは付けない
        let mut r = handle(&st, &f, &req("/rubygems/info/rack"));
        let t = String::from_utf8(body(&mut r)).unwrap();
        assert_eq!(r.status, 200);
        assert!(
            t.starts_with("---\n3.1.7 |") && t.contains("\n3.1.6 |") && !t.contains("3.1.8") && !t.contains("3.2.9"),
            "{t}"
        );
        // ETag は返した中身の MD5（bundler 1.x 用）。repr-digest は付けない
        assert_eq!(r.headers.len(), 1);
        assert_eq!(
            r.headers[0],
            ("etag".to_string(), format!("\"{:x}\"", <md5::Md5 as md5::Digest>::digest(t.as_bytes())))
        );
        assert_eq!(r.decisions.len(), 1);
        assert_eq!((r.decisions[0].reason.as_str(), r.decisions[0].id.as_deref()), ("malicious", Some("MAL-R")));
        // /gems：通す版は sha256 を照合して渡す
        let mut r = handle(&st, &f, &req("/rubygems/gems/rack-3.1.7.gem"));
        assert_eq!((r.status, body(&mut r)), (200, b"gem-3.1.7".to_vec()));
        assert_eq!(
            (r.decisions[0].eco, r.decisions[0].reason.as_str(), r.decisions[0].what),
            (Eco::Rubygems, "ok", "file")
        );
        // ロックファイルで固定した悪性の版・クールダウン中の版は 403、中身の違うものは 502
        let r = handle(&st, &f, &req("/rubygems/gems/rack-3.1.8.gem"));
        assert_eq!((r.status, r.decisions[0].id.as_deref()), (403, Some("MAL-R")));
        assert_eq!(handle(&st, &f, &req("/rubygems/gems/rack-3.2.9.gem")).status, 403);
        let r = handle(&st, &f, &req("/rubygems/gems/rack-3.1.6.gem"));
        assert_eq!((r.status, r.decisions[0].reason.as_str()), (502, "hash_mismatch"));
        // 一覧にない版・形の違うもの
        assert_eq!(handle(&st, &f, &req("/rubygems/gems/rack-9.9.9.gem")).status, 404);
        assert_eq!(handle(&st, &f, &req("/rubygems/gems/rack.gem")).status, 400);
        assert_eq!(handle(&st, &f, &req("/rubygems/info/..%2fx")).status, 400);
        assert_eq!(handle(&st, &f, &req("/rubygems/api/v1/dependencies")).status, 404);
        assert_eq!(handle(&st, &f, &Req { method: "POST", ..req("/rubygems/info/rack") }).status, 405);
        assert_eq!(handle(&st, &f, &Req { method: "HEAD", ..req("/rubygems/gems/rack-3.1.7.gem") }).status, 405);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rubygems_relay() {
        let (f, st, d) = gem_fake();
        // /versions：中身を変えずに中継し、Range と If-None-Match を上流へ渡す。ETag 等は返す
        let relay = [("range", "bytes=10-"), ("if-none-match", "\"v1\"")];
        let mut r = handle(&st, &f, &Req { relay: &relay, ..req("/rubygems/versions") });
        assert_eq!((r.status, body(&mut r)), (206, b"\n".to_vec()));
        assert_eq!(r.headers, [("etag".to_string(), "\"v1\"".to_string())]);
        assert!(
            f.calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c
                    .contains("relay https://rubygems.org/versions head=false range=bytes=10- if-none-match=\"v1\""))
        );
        // gem の HEAD /versions
        let mut r = handle(&st, &f, &Req { method: "HEAD", ..req("/rubygems/versions") });
        assert_eq!((r.status, body(&mut r)), (200, vec![]));
        // gemspec は中継（Range は渡さない）
        let mut r = handle(&st, &f, &Req { relay: &relay, ..req("/rubygems/quick/Marshal.4.8/rack-3.1.7.gemspec.rz") });
        assert_eq!((r.status, body(&mut r)), (200, b"spec".to_vec()));
        assert!(f.calls.lock().unwrap().iter().any(|c| c.ends_with("rack-3.1.7.gemspec.rz head=false ")));
        assert_eq!(handle(&st, &f, &req("/rubygems/quick/Marshal.4.8/x/../y.gemspec.rz")).status, 400);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn npm_root_tarball_shape() {
        assert!(npm_root_tarball("is-number/-/is-number-7.0.0.tgz"));
        assert!(npm_root_tarball("@s/p/-/p-1.0.0.tgz"));
        assert!(!npm_root_tarball("a/b/-/b-1.0.0.tgz"));
        assert!(!npm_root_tarball("is-number"));
        assert!(!npm_root_tarball("-/npm/v1/security/x.tgz"));
        assert!(!npm_root_tarball("a/-/b.zip"));
    }

    #[test]
    fn npm_scoped_and_unverifiable() {
        let d = std::env::temp_dir().join(format!("kg-npm2-{}", std::process::id()));
        let st = state(&d);
        let mut f = npm_fake();
        let doc = f.m["https://registry.npmjs.org/is-number"].clone();
        f.m.insert("https://registry.npmjs.org/@s%2fp".into(), doc);
        assert_eq!(handle(&st, &f, &req("/npm/@s%2fp")).status, 200);
        assert_eq!(handle(&st, &f, &req("/npm/@s/p")).status, 200);
        // 一覧が古い → 止める
        st.set_now_for_test(NOW + 30 * 86_400);
        let r = handle(&st, &f, &req("/npm/is-number"));
        assert_eq!((r.status, r.decisions[0].reason.as_str()), (503, "unverifiable"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn upstream_failures_are_told_apart() {
        let d = std::env::temp_dir().join(format!("kg-unreach-{}", std::process::id()));
        let st = state(&d);
        let mut f = npm_fake();
        for (name, how, want) in
            [("a", "!unreachable", "unreachable"), ("b", "!503", "unreachable"), ("c", "!tls", "unverifiable")]
        {
            f.m.insert(format!("https://registry.npmjs.org/{name}"), how.as_bytes().to_vec());
            let r = handle(&st, &f, &req(&format!("/npm/{name}")));
            assert_eq!((r.status, r.decisions[0].reason.as_str()), (503, want), "{name}");
            assert!(r.decisions[0].block);
        }
        // tarball の取得で届かなかった
        let tb = f.m.keys().find(|k| k.ends_with(".tgz")).cloned().unwrap();
        f.m.insert(tb.clone(), b"!unreachable".to_vec());
        let path = tb.replace("https://registry.npmjs.org/", "/npm/");
        let r = handle(&st, &f, &req(&path));
        assert_eq!(r.decisions[0].reason, "unreachable", "{path}");
        assert!(r.decisions[0].detail.contains("レジストリに届きません"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pause_lets_cooldown_through_but_still_hashes() {
        let d = std::env::temp_dir().join(format!("kg-pause-{}", std::process::id()));
        let st = state(&d);
        let mut f = npm_fake();
        f.m.insert("https://registry.npmjs.org/is-number/-/is-number-7.1.0.tgz".into(), b"new".to_vec());
        st.set_pause_for_test(Some(NOW + 600));
        let mut r = handle(&st, &f, &req("/npm/is-number/-/is-number-7.1.0.tgz"));
        assert_eq!((r.status, body(&mut r)), (200, b"new".to_vec()));
        assert_eq!(r.decisions[0].reason, "paused");
        // 素通し中でもハッシュと悪性の一覧は見る。一覧が古くても手元のもので照合する
        assert_eq!(handle(&st, &f, &req("/npm/is-number/-/is-number-6.0.0.tgz")).status, 502);
        st.set_now_for_test(NOW + 30 * 86_400);
        st.set_pause_for_test(Some(NOW + 30 * 86_400 + 600));
        assert_eq!(handle(&st, &f, &req("/npm/evil/-/evil-1.0.0.tgz")).status, 403);
        assert_eq!(handle(&st, &f, &req("/npm/is-number")).status, 200);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn pypi_paths() {
        let d = std::env::temp_dir().join(format!("kg-pypi-{}", std::process::id()));
        let st = state(&d);
        let sha = |b: &[u8]| sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect::<String>();
        let idx = json!({"meta": {"api-version": "1.1"}, "name": "bad-pkg", "files": [
            {"filename": "bad_pkg-0.9-py3-none-any.whl", "url": "https://files.pythonhosted.org/p/a.whl",
             "hashes": {"sha256": sha(b"wheel")}, "upload-time": "2025-01-01T00:00:00Z"},
            {"filename": "bad_pkg-1.0-py3-none-any.whl", "url": "https://files.pythonhosted.org/p/b.whl",
             "hashes": {"sha256": sha(b"evil")}, "upload-time": "2025-01-01T00:00:00Z"}
        ]});
        let mut m = HashMap::new();
        m.insert("https://pypi.org/simple/bad-pkg/".to_string(), idx.to_string().into_bytes());
        m.insert("https://files.pythonhosted.org/p/a.whl".to_string(), b"wheel".to_vec());
        m.insert("https://files.pythonhosted.org/p/b.whl".to_string(), b"evil".to_vec());
        let f = Fake { m, calls: Mutex::new(vec![]) };
        // JSON の索引
        let mut r = handle(&st, &f, &Req { accept: PYPI_JSON, ..req("/pypi/simple/Bad_Pkg/") });
        assert_eq!((r.status, r.ctype), (200, PYPI_JSON));
        let v: Value = serde_json::from_slice(&body(&mut r)).unwrap();
        assert_eq!(v["files"].as_array().unwrap().len(), 1);
        let url = v["files"][0]["url"].as_str().unwrap().to_string();
        assert!(url.starts_with("http://127.0.0.1:18873/pypi/files/bad-pkg/"));
        // 一部の版だけ悪性：入れる処理は続くので block ではない（kanmond は filter として扱う）
        assert_eq!((r.decisions[0].reason.as_str(), r.decisions[0].block), ("malicious", false));
        // HTML の索引（古い pip）
        let mut r = handle(&st, &f, &req("/pypi/simple/bad-pkg/"));
        assert!(String::from_utf8(body(&mut r)).unwrap().contains("bad_pkg-0.9-py3-none-any.whl#sha256="));
        // ファイル
        let path = url.trim_start_matches("http://127.0.0.1:18873");
        let mut r = handle(&st, &f, &req(path));
        assert_eq!((r.status, body(&mut r)), (200, b"wheel".to_vec()));
        // 索引から外したファイルを直接頼んでも止める
        let p2 = format!("/pypi/files/bad-pkg/{}/bad_pkg-1.0-py3-none-any.whl", sha(b"evil"));
        let r = handle(&st, &f, &req(&p2));
        assert_eq!((r.status, r.decisions[0].reason.as_str()), (403, "malicious"));
        // 索引に無い組み合わせ（ハッシュの付け替え）は 404
        let p3 = format!("/pypi/files/bad-pkg/{}/bad_pkg-0.9-py3-none-any.whl", sha(b"evil"));
        assert_eq!(handle(&st, &f, &req(&p3)).status, 404);
        assert_eq!(handle(&st, &f, &req("/pypi/simple/")).status, 404);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn uv_paths() {
        let d = std::env::temp_dir().join(format!("kg-uv-{}", std::process::id()));
        let st = state(&d);
        let sha = |b: &[u8]| sha2::Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect::<String>();
        let up = |f: &str| format!("https://files.pythonhosted.org/packages/ab/cd/{f}");
        let idx = json!({"meta": {"api-version": "1.1"}, "name": "bad-pkg", "files": [
            {"filename": "bad_pkg-0.9-py3-none-any.whl", "url": up("bad_pkg-0.9-py3-none-any.whl"),
             "hashes": {"sha256": sha(b"wheel")}, "upload-time": "2025-01-01T00:00:00Z"},
            {"filename": "bad_pkg-1.0-py3-none-any.whl", "url": up("bad_pkg-1.0-py3-none-any.whl"),
             "hashes": {"sha256": sha(b"evil")}, "upload-time": "2025-01-01T00:00:00Z"},
            {"filename": "bad-pkg-0.8.tar.gz", "url": up("bad-pkg-0.8.tar.gz"),
             "hashes": {"sha256": sha(b"sdist")}, "upload-time": "2025-01-01T00:00:00Z"},
            {"filename": "bad_pkg-0.7-py3-none-any.whl", "url": up("bad_pkg-0.7-py3-none-any.whl"),
             "hashes": {"sha256": sha(b"wheel07")}, "upload-time": "2025-01-01T00:00:00Z"}
        ]});
        let mut m = HashMap::new();
        m.insert("https://pypi.org/simple/bad-pkg/".to_string(), idx.to_string().into_bytes());
        m.insert(up("bad_pkg-0.9-py3-none-any.whl"), b"wheel".to_vec());
        m.insert(up("bad_pkg-1.0-py3-none-any.whl"), b"evil".to_vec());
        m.insert(up("bad-pkg-0.8.tar.gz"), b"sdist".to_vec());
        m.insert(up("bad_pkg-0.7-py3-none-any.whl"), b"tampered".to_vec());
        let f = Fake { m, calls: Mutex::new(vec![]) };
        // 索引：悪性の 1.0 を消し、URL を /uv/packages/<上流と同じパス> に
        let mut r = handle(&st, &f, &req("/uv/simple/Bad_Pkg/"));
        assert_eq!((r.status, r.ctype), (200, PYPI_JSON));
        let v: Value = serde_json::from_slice(&body(&mut r)).unwrap();
        let urls: Vec<&str> = v["files"].as_array().unwrap().iter().map(|x| x["url"].as_str().unwrap()).collect();
        assert_eq!(urls.len(), 3);
        assert!(urls.contains(&"http://127.0.0.1:18873/uv/packages/ab/cd/bad_pkg-0.9-py3-none-any.whl"));
        // artifact：上流の同じパスを取り、sha256 と照合して返す（wheel と、名前に - を含む sdist）
        let mut r = handle(&st, &f, &req("/uv/packages/ab/cd/bad_pkg-0.9-py3-none-any.whl"));
        assert_eq!((r.status, body(&mut r)), (200, b"wheel".to_vec()));
        let mut r = handle(&st, &f, &req("/uv/packages/ab/cd/bad-pkg-0.8.tar.gz"));
        assert_eq!((r.status, body(&mut r)), (200, b"sdist".to_vec()));
        // ロック済みの悪性の版（索引を通らずに来る）も止める
        let r = handle(&st, &f, &req("/uv/packages/ab/cd/bad_pkg-1.0-py3-none-any.whl"));
        assert_eq!((r.status, r.decisions[0].reason.as_str()), (403, "malicious"));
        // 中身の差し替えはハッシュで止める
        assert_eq!(handle(&st, &f, &req("/uv/packages/ab/cd/bad_pkg-0.7-py3-none-any.whl")).status, 502);
        // 索引に無いパス・形の悪いパス・HEAD
        assert_eq!(handle(&st, &f, &req("/uv/packages/zz/bad_pkg-0.9-py3-none-any.whl")).status, 404);
        assert_eq!(handle(&st, &f, &req("/uv/packages/ab//bad_pkg-0.9-py3-none-any.whl")).status, 400);
        assert_eq!(handle(&st, &f, &req("/uv/packages/ab/%2e%2e/x.whl")).status, 400);
        assert_eq!(
            handle(&st, &f, &Req { method: "HEAD", ..req("/uv/packages/ab/cd/bad_pkg-0.9-py3-none-any.whl") }).status,
            405
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn uv_candidates() {
        assert_eq!(uv_project_candidates("bad_pkg-1.0-py3-none-any.whl"), vec!["bad-pkg"]);
        assert_eq!(uv_project_candidates("zope-interface-5.0.tar.gz"), vec!["zope", "zope-interface"]);
        assert!(uv_project_candidates("x.whl").is_empty());
    }

    #[test]
    fn hosts() {
        assert!(host_ok("127.0.0.1:18873"));
        assert!(host_ok("localhost:18873"));
        assert!(host_ok("[::1]:18873"));
        assert!(host_ok("127.0.0.1"));
        assert!(!host_ok("127.0.0.1.evil.example:18873"));
        assert!(!host_ok(""));
    }
}
