//! kanmon guard（v0.5.10）の判定。レジストリの情報から「入れてはいけない版」を消す純関数。
//!
//! kanmon-guard（手元のレジストリの代理）が使う。通信・ファイルは扱わない（テストしやすくするため）。
//!
//! 判定の順（`judge`）：
//! 1. 既知の悪性パッケージの一覧（OpenSSF Malicious Packages、`mal.rs`）に載る版 → 止める
//! 2. 公開日時が分からない版 → 止める（確かめられないときは止める）
//! 3. 公開から `cooldown_s` 秒未満の版 → 止める（乗っ取りで出た版は数時間〜数日で見つかることが多い【推測】）
//!
//! クールダウンが 0（無効、または `kanmonctl guard pause` の一時的な素通し）のときは 2・3 を見ない。1 は常に見る。
//!
//! npm は packument（パッケージ情報の JSON）から版を消し、`dist-tags` を残った版に付け替える。
//! PyPI は PEP 691 の JSON の索引からファイルを消し、ファイルの URL を代理（guard）に向け直す。
//! 外から来るデータなので、名前・版・ハッシュの形を確かめ、合わないものは消す（悪性側に倒す）。

use crate::mal::{Eco, MalDb};
use anyhow::{anyhow, bail, Result};
use base64::Engine;
use serde_json::Value;
use sha2::Digest as _;

/// 判定の条件
#[derive(Debug, Clone, Copy)]
pub struct Policy {
    /// 公開からこの秒数より新しい版は止める（0 で無効）
    pub cooldown_s: i64,
    /// 今の時刻（UNIX 秒）
    pub now: i64,
}

/// 止めた理由
#[derive(Debug, Clone, PartialEq)]
pub enum Reason {
    /// 既知の悪性パッケージ（OSV の id）
    Malicious(String),
    /// 公開からの経過秒数がクールダウンに満たない
    Cooldown(i64),
    /// 公開日時が分からない
    NoTime,
    /// 版・ファイル名・ハッシュの形が読めない
    Malformed,
}

impl Reason {
    /// イベントに入れる短い符号
    pub fn code(&self) -> &'static str {
        match self {
            Reason::Malicious(_) => "malicious",
            Reason::Cooldown(_) => "cooldown",
            Reason::NoTime => "no_time",
            Reason::Malformed => "malformed",
        }
    }

    /// 利用者に返す説明
    pub fn message(&self) -> String {
        match self {
            Reason::Malicious(id) => format!("既知の悪性パッケージです（{id}）"),
            Reason::Cooldown(age) => {
                format!("公開から {} 時間しかたっていません（クールダウン中）", (*age).max(0) / 3600)
            }
            Reason::NoTime => "公開日時が分からないため確かめられません".into(),
            Reason::Malformed => "版・ファイル名・ハッシュの形が読めません".into(),
        }
    }
}

/// 1 つの版を判定する。止めるなら理由を返す
pub fn judge(mal: &MalDb, eco: Eco, name: &str, version: &str, published: Option<i64>, p: &Policy) -> Option<Reason> {
    if let Some(h) = mal.lookup(eco, name, Some(version)) {
        return Some(Reason::Malicious(h.id));
    }
    // クールダウン 0（無効、または一時的な素通し）なら公開日時は見ない
    if p.cooldown_s <= 0 {
        return None;
    }
    let Some(t) = published else { return Some(Reason::NoTime) };
    let age = p.now - t;
    if age < p.cooldown_s {
        return Some(Reason::Cooldown(age));
    }
    None
}

/// RFC 3339 の時刻を UNIX 秒に
pub fn parse_time(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp())
}

/// 絞り込みの結果
#[derive(Debug, Default, PartialEq)]
pub struct Filtered {
    /// 残った版（PyPI はファイル）の数
    pub kept: usize,
    /// 消した版と理由（PyPI は版ごとに 1 つ）
    pub removed: Vec<(String, Reason)>,
}

/// npm のパッケージ名として受け付けるか（古いパッケージの大文字も通す。パスに使えない文字は拒否）
pub fn valid_npm_name(name: &str) -> bool {
    let ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 214
            && !s.starts_with('.')
            && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~'))
    };
    match name.strip_prefix('@') {
        Some(rest) => match rest.split_once('/') {
            Some((scope, pkg)) => ok(scope) && ok(pkg),
            None => false,
        },
        None => ok(name),
    }
}

/// PyPI のプロジェクト名（正規化前）として受け付けるか
pub fn valid_pypi_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// 版として受け付ける形か
pub fn valid_version(v: &str) -> bool {
    crate::inspect::valid_version(v)
}

fn prerelease(v: &str) -> bool {
    semver::Version::parse(v).map(|x| !x.pre.is_empty()).unwrap_or(true)
}

/// npm の packument から、止める版を消す。`dist-tags` は残った版に付け替える
/// （`latest` は残った版のうち最も新しい正式版、無ければ最も新しい版。ほかのタグは消えた版を指すなら外す）
pub fn filter_npm(doc: &mut Value, name: &str, mal: &MalDb, p: &Policy) -> Result<Filtered> {
    let times: Vec<(String, Option<i64>)> = {
        let versions =
            doc.get("versions").and_then(Value::as_object).ok_or_else(|| anyhow!("versions がありません"))?;
        versions
            .keys()
            .map(|v| (v.clone(), doc.get("time").and_then(|t| t.get(v)).and_then(Value::as_str).and_then(parse_time)))
            .collect()
    };
    let mut out = Filtered::default();
    for (v, t) in &times {
        let r = if valid_version(v) { judge(mal, Eco::Npm, name, v, *t, p) } else { Some(Reason::Malformed) };
        if let Some(r) = r {
            out.removed.push((v.clone(), r));
        }
    }
    let versions = doc.get_mut("versions").and_then(Value::as_object_mut).expect("確認済み");
    for (v, _) in &out.removed {
        versions.remove(v);
    }
    out.kept = versions.len();
    let kept: Vec<String> = versions.keys().cloned().collect();
    let best = |stable_only: bool| {
        kept.iter()
            .filter(|v| !stable_only || !prerelease(v))
            .filter_map(|v| semver::Version::parse(v).ok().map(|s| (s, v.clone())))
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, v)| v)
    };
    let latest = best(true).or_else(|| best(false));
    if let Some(tags) = doc.get_mut("dist-tags").and_then(Value::as_object_mut) {
        let gone: Vec<String> = tags
            .iter()
            .filter(|(_, v)| v.as_str().is_none_or(|s| !kept.iter().any(|k| k == s)))
            .map(|(k, _)| k.clone())
            .collect();
        for k in gone {
            tags.remove(&k);
        }
        if !tags.contains_key("latest") {
            if let Some(l) = latest {
                tags.insert("latest".into(), Value::String(l));
            }
        }
    }
    Ok(out)
}

/// アーカイブの期待するハッシュ
#[derive(Debug, Clone, PartialEq)]
pub enum Digest {
    /// npm の `dist.integrity`（`sha512-` の後ろの base64）
    Sha512B64(String),
    /// npm の古い版の `dist.shasum`（sha1 の 16 進）。integrity が無いときだけ使う
    Sha1Hex(String),
    /// PyPI の sha256（16 進、小文字）
    Sha256Hex(String),
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// npm の版から、tarball の URL と期待するハッシュを取る
pub fn npm_dist(doc: &Value, version: &str) -> Result<(String, Digest)> {
    let d = doc
        .get("versions")
        .and_then(|v| v.get(version))
        .and_then(|v| v.get("dist"))
        .ok_or_else(|| anyhow!("版 {version} がありません"))?;
    let url = d.get("tarball").and_then(Value::as_str).ok_or_else(|| anyhow!("tarball がありません"))?.to_string();
    // integrity は複数のハッシュが空白区切りで並ぶことがある。sha512 を使う
    if let Some(integ) = d.get("integrity").and_then(Value::as_str) {
        if let Some(b) = integ.split_whitespace().find_map(|x| x.strip_prefix("sha512-")) {
            let ok = base64::engine::general_purpose::STANDARD.decode(b).map(|x| x.len() == 64).unwrap_or(false);
            if !ok {
                bail!("integrity の形が正しくありません");
            }
            return Ok((url, Digest::Sha512B64(b.to_string())));
        }
    }
    match d.get("shasum").and_then(Value::as_str) {
        Some(s) if is_hex(s, 40) => Ok((url, Digest::Sha1Hex(s.to_ascii_lowercase()))),
        _ => bail!("ハッシュ（integrity・shasum）がありません"),
    }
}

/// 少しずつ流し込んで、最後に期待するハッシュと比べる
pub struct Verifier {
    want: Digest,
    sha512: sha2::Sha512,
    sha256: sha2::Sha256,
    sha1: sha1::Sha1,
}

impl Verifier {
    pub fn new(want: Digest) -> Self {
        Self { want, sha512: sha2::Sha512::new(), sha256: sha2::Sha256::new(), sha1: sha1::Sha1::new() }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self.want {
            Digest::Sha512B64(_) => self.sha512.update(data),
            Digest::Sha256Hex(_) => self.sha256.update(data),
            Digest::Sha1Hex(_) => self.sha1.update(data),
        }
    }

    /// 一致したら true
    pub fn finish(self) -> bool {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        match &self.want {
            Digest::Sha512B64(w) => base64::engine::general_purpose::STANDARD.encode(self.sha512.finalize()) == *w,
            Digest::Sha256Hex(w) => hex(&self.sha256.finalize()) == w.to_ascii_lowercase(),
            Digest::Sha1Hex(w) => hex(&self.sha1.finalize()) == w.to_ascii_lowercase(),
        }
    }
}

/// npm の tarball のファイル名（`<名前の最後の部分>-<版>.tgz`）から版を取る
pub fn npm_tarball_version(name: &str, file: &str) -> Option<String> {
    let base = name.rsplit('/').next()?;
    let v = file.strip_prefix(base)?.strip_prefix('-')?.strip_suffix(".tgz")?;
    valid_version(v).then(|| v.to_string())
}

/// PyPI の配布ファイル名から版を取る。`project` は PEP 503 で正規化した名前。
/// wheel（`名前-版(-ビルド)?-py-abi-plat.whl`）と、sdist（`名前-版.tar.gz` 等）・egg に対応する
pub fn pypi_file_version(project: &str, filename: &str) -> Option<String> {
    if filename.contains('/') || filename.contains('\\') || filename.starts_with('.') {
        return None;
    }
    let lower = filename.to_ascii_lowercase();
    let stem = if let Some(s) = lower.strip_suffix(".whl").or_else(|| lower.strip_suffix(".egg")) {
        // 名前の中の `-` は `_` に置き換えられているので、最初の `-` で切る
        let (n, rest) = s.split_once('-')?;
        if crate::mal::normalize(Eco::Pypi, n) != project {
            return None;
        }
        let v = rest.split('-').next()?;
        return valid_version(v).then(|| filename[n.len() + 1..n.len() + 1 + v.len()].to_string());
    } else {
        [".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip"].iter().find_map(|e| lower.strip_suffix(e))?
    };
    // sdist：名前に `-` を含みうるので、正規化した前の部分がプロジェクト名と一致する切れ目を探す
    for (i, c) in stem.char_indices().rev() {
        if c == '-' && crate::mal::normalize(Eco::Pypi, &stem[..i]) == project {
            let v = &filename[i + 1..stem.len()];
            return valid_version(v).then(|| v.to_string());
        }
    }
    None
}

/// PyPI の配布ファイルの置き場（uv の proxy-index の上流の artifact の基点）
pub const PYPI_FILES_BASE: &str = "https://files.pythonhosted.org/packages/";

/// 索引のファイルの URL をどこへ向け直すか
#[derive(Debug, Clone, Copy)]
pub enum FileUrl<'a> {
    /// pip 向け：`{基点}{project}/{sha256}/{ファイル名}`
    Guard(&'a str),
    /// uv の proxy-index 向け：上流の `https://files.pythonhosted.org/packages/<パス>` を `{基点}<パス>` にする。
    /// uv はこの基点（artifact-base-url）の下の URL を、uv.lock には上流の URL として書く。
    /// 上流が files.pythonhosted.org でないファイルは向け直せないので消す
    UvArtifact(&'a str),
}

/// files.pythonhosted.org の URL から `/packages/` 以降のパスを取り出す（uv の artifact の経路に使う）。
/// 形の検査：英数字と `._-+/`、`..`・`//`・先頭の `/` は不可、512 文字まで
pub fn uv_artifact_path(url: &str) -> Option<&str> {
    let path = url.strip_prefix(PYPI_FILES_BASE)?;
    valid_artifact_path(path).then_some(path)
}

/// uv の artifact の経路のパスの形
pub fn valid_artifact_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && !path.starts_with('/')
        && !path.contains("..")
        && !path.contains("//")
        && path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/'))
}

/// PEP 691 の JSON の索引から、止めるファイルを消す。残ったファイルの URL は
/// `{file_base}{project}/{sha256}/{ファイル名}` に向け直す（取得のときに guard がもう一度判定する）。
/// 本文の中の metadata（PEP 658・714）の印は外す（代理を通さずに取られないように）
pub fn filter_pypi(doc: &mut Value, project: &str, mal: &MalDb, p: &Policy, file_base: &str) -> Result<Filtered> {
    filter_pypi_with(doc, project, mal, p, FileUrl::Guard(file_base))
}

/// filter_pypi の向け直し先を選べる版
pub fn filter_pypi_with(doc: &mut Value, project: &str, mal: &MalDb, p: &Policy, to: FileUrl) -> Result<Filtered> {
    let files = doc.get_mut("files").and_then(Value::as_array_mut).ok_or_else(|| anyhow!("files がありません"))?;
    let mut out = Filtered::default();
    let mut kept_versions = std::collections::BTreeSet::new();
    let mut removed_versions = std::collections::BTreeMap::new();
    files.retain_mut(|f| {
        let filename = f.get("filename").and_then(Value::as_str).unwrap_or("").to_string();
        let sha = f
            .get("hashes")
            .and_then(|h| h.get("sha256"))
            .and_then(Value::as_str)
            .filter(|s| is_hex(s, 64))
            .map(str::to_ascii_lowercase);
        let ver = pypi_file_version(project, &filename);
        let (Some(ver), Some(sha)) = (ver, sha) else {
            removed_versions.entry(filename).or_insert(Reason::Malformed);
            return false;
        };
        let t = f.get("upload-time").and_then(Value::as_str).and_then(parse_time);
        if let Some(r) = judge(mal, Eco::Pypi, project, &ver, t, p) {
            removed_versions.entry(ver).or_insert(r);
            return false;
        }
        let url = match to {
            FileUrl::Guard(base) => format!("{base}{project}/{sha}/{filename}"),
            FileUrl::UvArtifact(base) => {
                match f.get("url").and_then(Value::as_str).and_then(uv_artifact_path) {
                    Some(path) => format!("{base}{path}"),
                    None => {
                        // files.pythonhosted.org 以外（相対の URL 等）は、guard が上流と同じパスで取れない
                        removed_versions.entry(ver).or_insert(Reason::Malformed);
                        return false;
                    }
                }
            }
        };
        if let Some(o) = f.as_object_mut() {
            for k in ["core-metadata", "dist-info-metadata", "data-dist-info-metadata"] {
                o.remove(k);
            }
            o.insert("url".into(), Value::String(url));
        }
        kept_versions.insert(ver);
        true
    });
    out.kept = files.len();
    // 同じ版のファイルが残っていれば、その版は「消した」に数えない
    out.removed = removed_versions.into_iter().filter(|(v, _)| !kept_versions.contains(v)).collect();
    if let Some(vs) = doc.get_mut("versions").and_then(Value::as_array_mut) {
        let gone: Vec<&String> = out.removed.iter().map(|(v, _)| v).collect();
        vs.retain(|v| v.as_str().is_none_or(|s| !gone.iter().any(|g| *g == s)));
    }
    Ok(out)
}

// ---------------------------------------------------------------- kanmon-guard → kanmond の知らせ

/// 知らせ 1 行の上限
pub const MSG_MAX: usize = 4096;

/// kanmon-guard から kanmond への知らせ（1 行 1 件の JSON）
#[derive(Debug, Clone, PartialEq)]
pub enum GuardMsg {
    Decision {
        ts: i64,
        eco: Eco,
        name: String,
        version: Option<String>,
        block: bool,
        reason: String,
        id: Option<String>,
        detail: String,
        what: String,
        /// 頼んだ側（npm・pip）の送信元ポート。kanmond がプロセスを引く
        client_port: Option<u16>,
    },
    Pause {
        ts: i64,
        until: i64,
    },
    /// 新しい接続から要求が来た（判定の前に送る）。kanmond は、頼んだプロセスが動いているうちに探す。
    /// npm は 1 秒足らずで終わるので、判定の後では間に合わないことがある
    Client {
        ts: i64,
        client_port: u16,
    },
}

const REASONS: &[&str] = &[
    "malicious",
    "cooldown",
    "no_time",
    "malformed",
    "unverifiable",
    "unreachable",
    "hash_mismatch",
    "all_removed",
    "paused",
    "ok",
];

/// 新しい接続の知らせで、guard が「探し終えた」の返事を待っているか（`"ack": true`）。v0.5.12
pub fn wants_ack(line: &str) -> bool {
    line.len() <= MSG_MAX
        && serde_json::from_str::<Value>(line).is_ok_and(|v| {
            v.get("type").and_then(Value::as_str) == Some("client")
                && v.get("ack").and_then(Value::as_bool) == Some(true)
        })
}

/// 知らせを読む。形が合わないものは捨てる（外から来る値として扱う）
pub fn parse_msg(line: &str) -> Result<GuardMsg> {
    if line.len() > MSG_MAX {
        bail!("長すぎます");
    }
    let v: Value = serde_json::from_str(line)?;
    if v.get("v").and_then(Value::as_i64) != Some(1) {
        bail!("版が違います");
    }
    let ts = v.get("ts").and_then(Value::as_i64).ok_or_else(|| anyhow!("ts がありません"))?;
    let text = |k: &str, max: usize| -> Option<String> {
        v.get(k).and_then(Value::as_str).map(|s| s.chars().filter(|c| !c.is_control()).take(max).collect())
    };
    match v.get("type").and_then(Value::as_str) {
        Some("client") => {
            let p = v.get("client_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok());
            Ok(GuardMsg::Client { ts, client_port: p.ok_or_else(|| anyhow!("client_port がありません"))? })
        }
        Some("pause") => {
            let until = v.get("until").and_then(Value::as_i64).ok_or_else(|| anyhow!("until がありません"))?;
            Ok(GuardMsg::Pause { ts, until })
        }
        Some("decision") => {
            let eco = v.get("eco").and_then(Value::as_str).and_then(Eco::parse).ok_or_else(|| anyhow!("eco"))?;
            let name = text("name", 214).ok_or_else(|| anyhow!("name"))?;
            let ok_name = match eco {
                Eco::Npm => valid_npm_name(&name),
                Eco::Pypi => valid_pypi_name(&name),
                Eco::Rubygems => valid_gem_name(&name),
                // guard がまだ扱わないエコシステムの知らせは受けない
                _ => false,
            };
            if !ok_name {
                bail!("名前の形が違います");
            }
            let version = match v.get("version") {
                Some(Value::String(s)) if valid_version(s) => Some(s.clone()),
                None | Some(Value::Null) => None,
                _ => bail!("版の形が違います"),
            };
            let reason =
                text("reason", 32).filter(|r| REASONS.contains(&r.as_str())).ok_or_else(|| anyhow!("reason"))?;
            let what =
                text("what", 16).filter(|w| ["tarball", "file", "meta"].contains(&w.as_str())).unwrap_or_default();
            let id = text("id", 64).filter(|x| x.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
            Ok(GuardMsg::Decision {
                ts,
                eco,
                name,
                version,
                block: v.get("block").and_then(Value::as_bool).unwrap_or(true),
                reason,
                id,
                detail: text("detail", 400).unwrap_or_default(),
                what,
                client_port: v.get("client_port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()),
            })
        }
        _ => bail!("種類が違います"),
    }
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// 絞り込んだ JSON の索引から、PEP 503 の HTML を作る（JSON を受けない古い pip 用）
pub fn pypi_html(doc: &Value, project: &str) -> String {
    let mut s = format!(
        "<!DOCTYPE html>\n<html><head><meta name=\"pypi:repository-version\" content=\"1.1\"><title>Links for {}</title></head><body>\n<h1>Links for {}</h1>\n",
        html_escape(project),
        html_escape(project)
    );
    for f in doc.get("files").and_then(Value::as_array).into_iter().flatten() {
        let (Some(url), Some(name)) = (f.get("url").and_then(Value::as_str), f.get("filename").and_then(Value::as_str))
        else {
            continue;
        };
        let sha = f.get("hashes").and_then(|h| h.get("sha256")).and_then(Value::as_str).unwrap_or("");
        let mut attrs = String::new();
        if let Some(r) = f.get("requires-python").and_then(Value::as_str) {
            attrs.push_str(&format!(" data-requires-python=\"{}\"", html_escape(r)));
        }
        match f.get("yanked") {
            Some(Value::Bool(true)) => attrs.push_str(" data-yanked=\"\""),
            Some(Value::String(r)) => attrs.push_str(&format!(" data-yanked=\"{}\"", html_escape(r))),
            _ => {}
        }
        s.push_str(&format!(
            "<a href=\"{}#sha256={}\"{}>{}</a><br>\n",
            html_escape(url),
            html_escape(sha),
            attrs,
            html_escape(name)
        ));
    }
    s.push_str("</body></html>\n");
    s
}

// ---------------------------------------------------------------- RubyGems（compact index、v0.5.19）

/// RubyGems の gem の名前として使える形か（英数字と `._-`、200 文字まで）
pub fn valid_gem_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 200
        && !n.starts_with(['.', '-'])
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// `/info/<名前>` の 1 行（`<版>[-<platform>] <依存>|checksum:<sha256>,ruby:…,created_at:<時刻>`）
#[derive(Debug, Clone, PartialEq)]
pub struct GemInfoLine {
    /// platform も含めた版（`1.2.3`、`1.2.3-java`）。`.gem` のファイル名の後ろと同じ
    pub full: String,
    /// 一覧と照合する版（platform を外したもの。RubyGems の版に `-` は使えない）
    pub version: String,
    pub sha256: Option<String>,
    pub created: Option<i64>,
}

pub fn parse_gem_info_line(line: &str) -> Option<GemInfoLine> {
    let line = line.trim_end();
    if line.is_empty() || line == "---" {
        return None;
    }
    let full = line.split(' ').next()?.to_string();
    if full.is_empty() || !full.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return None;
    }
    let version = full.split('-').next().unwrap_or(&full).to_string();
    let meta = line.rsplit_once('|').map(|(_, m)| m).unwrap_or("");
    let mut sha256 = None;
    let mut created = None;
    for kv in meta.split(',') {
        if let Some(v) = kv.strip_prefix("checksum:") {
            let v = v.trim().to_ascii_lowercase();
            if v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()) {
                sha256 = Some(v);
            }
        } else if let Some(v) = kv.strip_prefix("created_at:") {
            created = parse_time(v.trim());
        }
    }
    Some(GemInfoLine { full, version, sha256, created })
}

/// `/info/<名前>` から止める版の行を外す。(残した本文, 外した版と理由, 残した版の数)
pub fn filter_gem_info(text: &str, name: &str, mal: &MalDb, p: &Policy) -> (String, Vec<(String, Reason)>, usize) {
    let mut out = String::with_capacity(text.len());
    let mut removed = vec![];
    let mut kept = 0;
    for line in text.lines() {
        match parse_gem_info_line(line) {
            Some(g) => match judge(mal, Eco::Rubygems, name, &g.version, g.created, p) {
                Some(r) => removed.push((g.full, r)),
                None => {
                    kept += 1;
                    out.push_str(line);
                    out.push('\n');
                }
            },
            None => {
                // 見出し（---）と空行はそのまま
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    (out, removed, kept)
}

/// `/info/<名前>` の中から、platform も含めた版が一致する行
pub fn gem_info_entry(text: &str, full: &str) -> Option<GemInfoLine> {
    text.lines().filter_map(parse_gem_info_line).find(|g| g.full == full)
}

/// `.gem` のファイル名（`<名前>-<版>[-<platform>].gem`）から、(名前, platform も含めた版) の候補。
/// 名前にも `-` が入るので、`-` の後ろが数字で始まる位置ごとに分ける（前のものほど名前が短い）
pub fn gem_file_candidates(file: &str) -> Vec<(String, String)> {
    let Some(stem) = file.strip_suffix(".gem") else { return vec![] };
    stem.match_indices('-')
        .map(|(i, _)| (&stem[..i], &stem[i + 1..]))
        .filter(|(n, v)| valid_gem_name(n) && v.starts_with(|c: char| c.is_ascii_digit()))
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .take(4)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DAY: i64 = 86_400;

    fn db() -> MalDb {
        MalDb::parse("KMAL1\t1\t3\nnpm\tevil\tMAL-1\t*\nnpm\tis-number\tMAL-T\tv=7.0.0\npypi\tbad-pkg\tMAL-2\tv=1.0\n")
            .unwrap()
    }

    fn pol() -> Policy {
        Policy { cooldown_s: 3 * DAY, now: parse_time("2026-12-27T00:00:00Z").unwrap() }
    }

    #[test]
    fn rubygems_info() {
        let p = pol();
        let db = MalDb::parse("KMAL1\t1\t1\nrubygems\track\tMAL-R\tv=3.1.8\n").unwrap();
        let info = "---\n3.1.7 |checksum:AA00000000000000000000000000000000000000000000000000000000000001,created_at:2024-07-11T01:00:00Z\n\
3.1.8 |checksum:aa00000000000000000000000000000000000000000000000000000000000002,created_at:2024-10-14T01:00:00Z\n\
3.1.8-java |checksum:aa00000000000000000000000000000000000000000000000000000000000003,created_at:2024-10-14T01:00:00Z\n\
3.2.9 webrick:>= 1.0&< 2|checksum:aa00000000000000000000000000000000000000000000000000000000000004,ruby:>= 2.4.0,created_at:2026-12-26T12:00:00Z\n\
1.0.0 |checksum:aa00000000000000000000000000000000000000000000000000000000000005\n";
        let g = parse_gem_info_line("3.2.9 webrick:>= 1.0&< 2|checksum:AB00000000000000000000000000000000000000000000000000000000000004,ruby:>= 2.4.0,created_at:2026-12-26T12:00:00Z").unwrap();
        assert_eq!((g.full.as_str(), g.version.as_str()), ("3.2.9", "3.2.9"));
        assert_eq!(g.sha256.as_deref(), Some("ab00000000000000000000000000000000000000000000000000000000000004"));
        assert_eq!(g.created, parse_time("2026-12-26T12:00:00Z"));
        assert_eq!(parse_gem_info_line("3.1.8-java |checksum:x").unwrap().version, "3.1.8");
        assert!(parse_gem_info_line("---").is_none());
        let (out, removed, kept) = filter_gem_info(info, "rack", &db, &p);
        // 悪性の 3.1.8（platform 付きも）、公開から 1 日の 3.2.9、公開日時の無い 1.0.0 を外す
        assert_eq!(
            removed.iter().map(|(v, r)| (v.as_str(), r.code())).collect::<Vec<_>>(),
            [("3.1.8", "malicious"), ("3.1.8-java", "malicious"), ("3.2.9", "cooldown"), ("1.0.0", "no_time")]
        );
        assert_eq!(kept, 1);
        assert!(out.starts_with("---\n3.1.7 |"));
        assert_eq!(out.lines().count(), 2);
        assert_eq!(gem_info_entry(info, "3.1.8-java").unwrap().version, "3.1.8");
        assert!(gem_info_entry(info, "9.9.9").is_none());
        // 名前は大文字小文字を区別せずに照合する（一覧の照合と同じ。止める側に倒れる）
        assert!(judge(&db, Eco::Rubygems, "Rack", "3.1.8", Some(0), &Policy { cooldown_s: 0, now: 0 }).is_some());
    }

    #[test]
    fn rubygems_file_names() {
        assert_eq!(gem_file_candidates("rack-3.1.8.gem"), [("rack".into(), "3.1.8".into())]);
        assert_eq!(
            gem_file_candidates("net-http-2-0.1.0-java.gem"),
            [("net-http".into(), "2-0.1.0-java".into()), ("net-http-2".into(), "0.1.0-java".into())]
        );
        assert!(gem_file_candidates("rack.gem").is_empty());
        assert!(gem_file_candidates("rack-3.1.8.tgz").is_empty());
        assert!(valid_gem_name("ruby_parser") && valid_gem_name("activesupport") && valid_gem_name("rack-test"));
        assert!(!valid_gem_name("../x") && !valid_gem_name("a/b") && !valid_gem_name("-x") && !valid_gem_name(""));
    }

    #[test]
    fn judge_order() {
        let p = pol();
        let old = Some(p.now - 30 * DAY);
        assert_eq!(judge(&db(), Eco::Npm, "evil", "1.0.0", old, &p), Some(Reason::Malicious("MAL-1".into())));
        assert_eq!(judge(&db(), Eco::Npm, "ok", "1.0.0", None, &p), Some(Reason::NoTime));
        assert_eq!(judge(&db(), Eco::Npm, "ok", "1.0.0", Some(p.now - 3600), &p), Some(Reason::Cooldown(3600)));
        assert_eq!(judge(&db(), Eco::Npm, "ok", "1.0.0", old, &p), None);
        // クールダウン 0 は無効
        let p0 = Policy { cooldown_s: 0, ..p };
        assert_eq!(judge(&db(), Eco::Npm, "ok", "1.0.0", Some(p.now), &p0), None);
        assert_eq!(judge(&db(), Eco::Npm, "ok", "1.0.0", None, &p0), None);
        assert!(judge(&db(), Eco::Npm, "evil", "1.0.0", None, &p0).is_some());
        assert!(Reason::Cooldown(7300).message().contains("2 時間"));
    }

    #[test]
    fn npm_filter_and_retag() {
        let mut doc = json!({
            "name": "is-number",
            "dist-tags": {"latest": "7.1.0", "next": "8.0.0-rc.1", "old": "6.0.0"},
            "versions": {"6.0.0": {}, "7.0.0": {}, "7.0.1": {}, "7.1.0": {}, "8.0.0-rc.1": {}},
            "time": {"6.0.0": "2020-01-01T00:00:00Z", "7.0.0": "2021-01-01T00:00:00Z", "7.0.1": "2022-01-01T00:00:00Z",
                     "7.1.0": "2026-12-26T12:00:00Z", "8.0.0-rc.1": "2026-12-01T00:00:00Z"}
        });
        let r = filter_npm(&mut doc, "is-number", &db(), &pol()).unwrap();
        assert_eq!(r.kept, 3);
        assert_eq!(r.removed.len(), 2);
        assert!(r.removed.contains(&("7.0.0".into(), Reason::Malicious("MAL-T".into()))));
        assert!(matches!(r.removed.iter().find(|x| x.0 == "7.1.0").unwrap().1, Reason::Cooldown(_)));
        // latest は残った正式版の最新に付け替える。消えていないタグはそのまま
        assert_eq!(doc["dist-tags"], json!({"latest": "7.0.1", "next": "8.0.0-rc.1", "old": "6.0.0"}));
        assert!(doc["versions"].get("7.0.0").is_none());
    }

    #[test]
    fn npm_all_removed_and_broken() {
        let mut doc = json!({"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {}, "../x": {}},
                             "time": {"1.0.0": "2010-01-01T00:00:00Z"}});
        let r = filter_npm(&mut doc, "evil", &db(), &pol()).unwrap();
        assert_eq!(r.kept, 0);
        assert!(r.removed.iter().any(|x| x.1 == Reason::Malformed));
        assert_eq!(doc["dist-tags"], json!({}));
        assert!(filter_npm(&mut json!({"name": "x"}), "x", &db(), &pol()).is_err());
    }

    #[test]
    fn npm_dist_and_verify() {
        let data = b"tarball";
        let b64 = base64::engine::general_purpose::STANDARD.encode(sha2::Sha512::digest(data));
        let doc = json!({"versions": {
            "1.0.0": {"dist": {"tarball": "https://registry.npmjs.org/a/-/a-1.0.0.tgz", "integrity": format!("sha1-xx sha512-{b64}"), "shasum": "0"}},
            "0.1.0": {"dist": {"tarball": "https://registry.npmjs.org/a/-/a-0.1.0.tgz", "shasum": "a9993e364706816aba3e25717850c26c9cd0d89d"}},
            "0.0.1": {"dist": {"tarball": "https://registry.npmjs.org/a/-/a-0.0.1.tgz"}}
        }});
        let (u, d) = npm_dist(&doc, "1.0.0").unwrap();
        assert!(u.ends_with("a-1.0.0.tgz"));
        let mut v = Verifier::new(d.clone());
        v.update(b"tar");
        v.update(b"ball");
        assert!(v.finish());
        let mut v = Verifier::new(d);
        v.update(b"other");
        assert!(!v.finish());
        // sha1 は integrity が無いときだけ（"abc" の sha1）
        let (_, d) = npm_dist(&doc, "0.1.0").unwrap();
        let mut v = Verifier::new(d);
        v.update(b"abc");
        assert!(v.finish());
        assert!(npm_dist(&doc, "0.0.1").is_err());
        assert!(npm_dist(&doc, "9.9.9").is_err());
    }

    #[test]
    fn names_and_files() {
        assert!(valid_npm_name("JSONStream"));
        assert!(valid_npm_name("@types/node"));
        assert!(!valid_npm_name("@types"));
        assert!(!valid_npm_name("../x"));
        assert!(!valid_npm_name(".bin"));
        assert!(valid_pypi_name("Django_REST.framework"));
        assert!(!valid_pypi_name("a/b"));
        assert_eq!(npm_tarball_version("@s/p", "p-1.2.3-beta.1.tgz").as_deref(), Some("1.2.3-beta.1"));
        assert_eq!(npm_tarball_version("is-number", "is-number-7.0.0.tgz").as_deref(), Some("7.0.0"));
        assert_eq!(npm_tarball_version("is-number", "other-7.0.0.tgz"), None);
        assert_eq!(pypi_file_version("bad-pkg", "bad_pkg-1.0-py3-none-any.whl").as_deref(), Some("1.0"));
        assert_eq!(pypi_file_version("bad-pkg", "bad_pkg-1.0-1-py3-none-any.whl").as_deref(), Some("1.0"));
        assert_eq!(pypi_file_version("bad-pkg", "Bad-Pkg-2.0.tar.gz").as_deref(), Some("2.0"));
        assert_eq!(pypi_file_version("a-b-c", "a.b.c-0.1rc1.zip").as_deref(), Some("0.1rc1"));
        assert_eq!(pypi_file_version("requests", "requests-2.0-py2.7.egg").as_deref(), Some("2.0"));
        assert_eq!(pypi_file_version("bad-pkg", "other-1.0.tar.gz"), None);
        assert_eq!(pypi_file_version("bad-pkg", "../bad_pkg-1.0.tar.gz"), None);
    }

    #[test]
    fn guard_messages() {
        let m = parse_msg(r#"{"v":1,"type":"decision","ts":5,"eco":"npm","name":"is-number","version":"7.0.0","block":true,"reason":"malicious","id":"MAL-2025-1","detail":"x\u0007y","what":"tarball","client_port":51234}"#).unwrap();
        assert_eq!(
            m,
            GuardMsg::Decision {
                ts: 5,
                eco: Eco::Npm,
                name: "is-number".into(),
                version: Some("7.0.0".into()),
                block: true,
                reason: "malicious".into(),
                id: Some("MAL-2025-1".into()),
                detail: "xy".into(),
                what: "tarball".into(),
                client_port: Some(51234)
            }
        );
        assert_eq!(
            parse_msg(r#"{"v":1,"type":"pause","ts":1,"until":99}"#).unwrap(),
            GuardMsg::Pause { ts: 1, until: 99 }
        );
        for bad in [
            r#"{"v":2,"type":"pause","ts":1,"until":9}"#,
            r#"{"v":1,"type":"decision","ts":1,"eco":"npm","name":"../x","reason":"ok"}"#,
            r#"{"v":1,"type":"decision","ts":1,"eco":"cargo","name":"x","reason":"ok"}"#,
            r#"{"v":1,"type":"decision","ts":1,"eco":"rubygems","name":"a/b","reason":"ok"}"#,
            r#"{"v":1,"type":"decision","ts":1,"eco":"npm","name":"x","reason":"rm -rf"}"#,
            r#"{"v":1,"type":"decision","ts":1,"eco":"npm","name":"x","version":"1 2","reason":"ok"}"#,
            "not json",
        ] {
            assert!(parse_msg(bad).is_err(), "{bad}");
        }
        assert!(parse_msg(&format!(r#"{{"v":1,"type":"pause","ts":1,"until":9,"p":"{}"}}"#, "a".repeat(5000))).is_err());
        // RubyGems の判定も受ける（v0.5.19）
        let m = parse_msg(r#"{"v":1,"type":"decision","ts":5,"eco":"rubygems","name":"rack","version":"3.1.8","block":true,"reason":"malicious","id":"MAL-TEST-0103","what":"file"}"#).unwrap();
        assert!(matches!(m, GuardMsg::Decision { eco: Eco::Rubygems, block: true, .. }));
    }

    #[test]
    fn pypi_filter_and_html() {
        let h = |c: char| c.to_string().repeat(64);
        let mut doc = json!({
            "meta": {"api-version": "1.1"},
            "name": "bad-pkg",
            "versions": ["0.9", "1.0", "1.1"],
            "files": [
                {"filename": "bad_pkg-0.9-py3-none-any.whl", "url": "https://files.pythonhosted.org/p/a.whl",
                 "hashes": {"sha256": h('a')}, "upload-time": "2025-01-01T00:00:00.000000Z", "core-metadata": {"sha256": h('f')},
                 "requires-python": ">=3.8"},
                {"filename": "bad_pkg-0.9.tar.gz", "url": "https://files.pythonhosted.org/p/a.tgz",
                 "hashes": {"sha256": h('b')}, "upload-time": "2025-01-01T00:00:00Z", "yanked": "broken"},
                {"filename": "bad_pkg-1.0-py3-none-any.whl", "url": "https://files.pythonhosted.org/p/b.whl",
                 "hashes": {"sha256": h('c')}, "upload-time": "2025-02-01T00:00:00Z"},
                {"filename": "bad_pkg-1.1-py3-none-any.whl", "url": "https://files.pythonhosted.org/p/c.whl",
                 "hashes": {"sha256": h('d')}, "upload-time": "2026-12-26T23:00:00Z"},
                {"filename": "bad_pkg-1.2-py3-none-any.whl", "url": "https://files.pythonhosted.org/p/d.whl",
                 "hashes": {}, "upload-time": "2025-02-01T00:00:00Z"}
            ]
        });
        let r = filter_pypi(&mut doc, "bad-pkg", &db(), &pol(), "http://127.0.0.1:18873/pypi/files/").unwrap();
        assert_eq!(r.kept, 2);
        let codes: Vec<(&str, &str)> = r.removed.iter().map(|(v, r)| (v.as_str(), r.code())).collect();
        assert_eq!(
            codes,
            vec![("1.0", "malicious"), ("1.1", "cooldown"), ("bad_pkg-1.2-py3-none-any.whl", "malformed")]
        );
        assert_eq!(doc["versions"], json!(["0.9"]));
        let f0 = &doc["files"][0];
        assert_eq!(
            f0["url"],
            json!(format!("http://127.0.0.1:18873/pypi/files/bad-pkg/{}/bad_pkg-0.9-py3-none-any.whl", h('a')))
        );
        assert!(f0.get("core-metadata").is_none());
        let html = pypi_html(&doc, "bad-pkg");
        assert!(html
            .contains(&format!("bad_pkg-0.9-py3-none-any.whl#sha256={}\" data-requires-python=\"&gt;=3.8\"", h('a'))));
        assert!(html.contains("data-yanked=\"broken\""));
        assert!(!html.contains("files.pythonhosted.org"));
        assert!(filter_pypi(&mut json!({}), "x", &db(), &pol(), "/").is_err());
    }

    #[test]
    fn uv_artifact_urls() {
        assert_eq!(
            uv_artifact_path("https://files.pythonhosted.org/packages/ab/cd/ef/x-1.0-py3-none-any.whl"),
            Some("ab/cd/ef/x-1.0-py3-none-any.whl")
        );
        for bad in [
            "https://files.pythonhosted.org/packages/../x.whl",
            "https://files.pythonhosted.org/packages//x.whl",
            "https://files.pythonhosted.org/packages/a/b c.whl",
            "https://files.pythonhosted.org/packages/a/b%2f.whl",
            "https://evil.example/packages/a/b.whl",
            "http://files.pythonhosted.org/packages/a/b.whl",
        ] {
            assert_eq!(uv_artifact_path(bad), None, "{bad}");
        }
        let good = "a".repeat(40);
        let mut doc = json!({"files": [
            {"filename": "bad_pkg-0.9-py3-none-any.whl", "url": "https://files.pythonhosted.org/packages/ab/cd/bad_pkg-0.9-py3-none-any.whl",
             "hashes": {"sha256": good.repeat(2).chars().take(64).collect::<String>()}, "upload-time": "2020-01-01T00:00:00Z", "core-metadata": true},
            {"filename": "bad_pkg-0.8-py3-none-any.whl", "url": "../../relative/bad_pkg-0.8-py3-none-any.whl",
             "hashes": {"sha256": "b".repeat(64)}, "upload-time": "2020-01-01T00:00:00Z"},
        ]});
        let r = filter_pypi_with(
            &mut doc,
            "bad-pkg",
            &db(),
            &pol(),
            FileUrl::UvArtifact("http://127.0.0.1:18873/uv/packages/"),
        )
        .unwrap();
        assert_eq!(r.kept, 1);
        let f0 = &doc["files"][0];
        assert_eq!(f0["url"], "http://127.0.0.1:18873/uv/packages/ab/cd/bad_pkg-0.9-py3-none-any.whl");
        assert!(f0.get("core-metadata").is_none());
        assert!(r.removed.iter().any(|(v, _)| v == "0.8"));
    }

    #[test]
    fn ack_flag() {
        assert!(wants_ack(r#"{"v":1,"type":"client","ts":1,"client_port":5,"ack":true}"#));
        assert!(!wants_ack(r#"{"v":1,"type":"client","ts":1,"client_port":5}"#));
        assert!(!wants_ack(r#"{"v":1,"type":"pause","ts":1,"until":2,"ack":true}"#));
        assert!(!wants_ack("garbage"));
    }
}
