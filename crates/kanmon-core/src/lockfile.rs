//! ロックファイルの照合（v0.5.12、docs/lockfile.md）。
//!
//! package-lock・pnpm-lock・yarn.lock・uv.lock・poetry.lock・requirements*.txt から、固定された
//! パッケージの名前・版・取得元を読み、既知の悪性パッケージの一覧（v0.5.9）と照合する。
//! - ファイルは外部入力として扱う（大きさの上限、名前・版は切り詰める）。実行はせず、ネットワークにも出ない
//! - 解析は純関数（kanmond・kanmonctl が共通で使う。Linux でテストする）

use crate::mal::{Eco, MalDb};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 1 ファイルの上限
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;
/// 名前・版の長さの上限（これを超えるものは読み飛ばす）
const MAX_FIELD: usize = 256;
/// イベントに載せる「通常以外の取得元」の上限
pub const MAX_ODD: usize = 20;

/// npm の通常のレジストリ
const NPM_REGISTRIES: &[&str] = &["registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com"];
/// PyPI の通常のホスト
const PYPI_HOSTS: &[&str] = &["pypi.org", "files.pythonhosted.org", "pypi.python.org"];
/// RubyGems の通常のホスト
const GEM_HOSTS: &[&str] = &["rubygems.org", "index.rubygems.org"];
/// crates.io の通常の索引（Cargo.lock の source の形）
const CRATES_HOSTS: &[&str] = &["github.com", "index.crates.io", "crates.io"];
/// Composer の配布ファイルの通常のホスト（Packagist の dist は多くが GitHub 等の zip）
const COMPOSER_HOSTS: &[&str] = &[
    "api.github.com",
    "codeload.github.com",
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "repo.packagist.org",
    "packagist.org",
];

/// エコシステムの通常のホスト
fn default_hosts(eco: Eco) -> &'static [&'static str] {
    match eco {
        Eco::Npm => NPM_REGISTRIES,
        Eco::Pypi => PYPI_HOSTS,
        Eco::Rubygems => GEM_HOSTS,
        Eco::Crates => CRATES_HOSTS,
        Eco::Packagist => COMPOSER_HOSTS,
        Eco::Go => &[],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Npm,
    Pnpm,
    Yarn,
    Uv,
    Poetry,
    Requirements,
    /// Gemfile.lock（bundler、v0.5.14）
    Gemfile,
    /// go.sum（v0.5.14）
    GoSum,
    /// Cargo.lock（v0.5.14）
    Cargo,
    /// composer.lock（v0.5.14）
    Composer,
}

impl Format {
    pub fn as_str(&self) -> &'static str {
        match self {
            Format::Npm => "npm",
            Format::Pnpm => "pnpm",
            Format::Yarn => "yarn",
            Format::Uv => "uv",
            Format::Poetry => "poetry",
            Format::Requirements => "requirements",
            Format::Gemfile => "gemfile",
            Format::GoSum => "gosum",
            Format::Cargo => "cargo",
            Format::Composer => "composer",
        }
    }
    pub fn eco(&self) -> Eco {
        match self {
            Format::Npm | Format::Pnpm | Format::Yarn => Eco::Npm,
            Format::Gemfile => Eco::Rubygems,
            Format::GoSum => Eco::Go,
            Format::Cargo => Eco::Crates,
            Format::Composer => Eco::Packagist,
            Format::Uv | Format::Poetry | Format::Requirements => Eco::Pypi,
        }
    }
}

/// ファイル名から形式を決める（対象外は None）
pub fn detect(file_name: &str) -> Option<Format> {
    match file_name {
        "package-lock.json" | "npm-shrinkwrap.json" => Some(Format::Npm),
        "pnpm-lock.yaml" => Some(Format::Pnpm),
        "yarn.lock" => Some(Format::Yarn),
        "uv.lock" => Some(Format::Uv),
        "poetry.lock" => Some(Format::Poetry),
        "Gemfile.lock" | "gems.locked" => Some(Format::Gemfile),
        "go.sum" => Some(Format::GoSum),
        "Cargo.lock" => Some(Format::Cargo),
        "composer.lock" => Some(Format::Composer),
        n if n.starts_with("requirements") && n.ends_with(".txt") && n.len() <= 64 => Some(Format::Requirements),
        _ => None,
    }
}

/// 取得元
#[derive(Debug, Clone, PartialEq)]
pub enum Source {
    /// レジストリ（ホスト。分からなければ None＝既定のレジストリ）
    Registry(Option<String>),
    /// git の取得元（ホスト）
    Git(String),
    /// tarball・配布ファイルの直接の URL（ホスト）
    Url(String),
    /// 手元のパス・ワークスペース（照合しない）
    Local,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pkg {
    pub name: String,
    pub version: String,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub format: Format,
    pub packages: Vec<Pkg>,
    /// 版を固定していない行（requirements の範囲指定等）
    pub unpinned: usize,
    /// ファイルの中に出てくる、ループバック宛の URL（guard 等の手元の代理）
    pub local_urls: bool,
}

/// URL からホストを取り出す（小文字、userinfo・ポートを除く）。`git+https://` 等の前置きも外す
pub fn host_of(url: &str) -> Option<String> {
    let u = url.trim();
    let rest = u.split_once("://").map(|(_, r)| r).or_else(|| {
        // git@github.com:owner/repo.git
        u.split_once('@').filter(|(a, _)| !a.contains('/')).map(|(_, r)| r)
    })?;
    let hostport = rest.split(['/', '?', '#']).next()?;
    let hostport = hostport.rsplit_once('@').map(|(_, h)| h).unwrap_or(hostport);
    let host =
        if let Some(h) = hostport.strip_prefix('[') { h.split(']').next()? } else { hostport.split(':').next()? };
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// ループバックのホスト
pub fn is_loopback_host(h: &str) -> bool {
    h == "localhost" || h == "::1" || h.starts_with("127.") || h.ends_with(".localhost")
}

fn ok_field(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_FIELD && !s.chars().any(|c| c.is_control())
}

fn push(out: &mut Vec<Pkg>, name: &str, version: &str, source: Source) {
    let (name, version) = (name.trim(), version.trim());
    if ok_field(name) && ok_field(version) {
        out.push(Pkg { name: name.to_string(), version: version.to_string(), source });
    }
}

/// テキスト全体にループバック宛の http(s) の URL があるか
fn has_local_url(text: &str) -> bool {
    for (i, _) in text.match_indices("://") {
        let start = text[..i].rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '+')).map(|p| p + 1).unwrap_or(0);
        let scheme = &text[start..i];
        if !scheme.ends_with("http") && !scheme.ends_with("https") {
            continue;
        }
        let end =
            text[i..].find(|c: char| c.is_whitespace() || c == '"' || c == '\'').map(|p| i + p).unwrap_or(text.len());
        if let Some(h) = host_of(&text[start..end]) {
            if is_loopback_host(&h) {
                return true;
            }
        }
    }
    false
}

/// npm の `resolved`・pnpm の tarball 等を取得元に分類する
fn npm_source(resolved: Option<&str>) -> Source {
    let Some(r) = resolved.map(str::trim).filter(|r| !r.is_empty()) else {
        return Source::Registry(None);
    };
    let lower = r.to_ascii_lowercase();
    if lower.starts_with("git")
        || lower.starts_with("github:")
        || lower.starts_with("gitlab:")
        || lower.starts_with("bitbucket:")
    {
        let h = host_of(r).unwrap_or_else(|| lower.split(':').next().unwrap_or("git").to_string());
        return Source::Git(h);
    }
    if lower.starts_with("file:") || lower.starts_with("link:") || lower.starts_with("workspace:") {
        return Source::Local;
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        let h = host_of(r).unwrap_or_default();
        return if NPM_REGISTRIES.contains(&h.as_str()) { Source::Registry(Some(h)) } else { Source::Url(h) };
    }
    Source::Registry(None)
}

// ---------------------------------------------------------------- npm（package-lock.json）

fn parse_npm(text: &str) -> Result<Vec<Pkg>> {
    let v: Value = serde_json::from_str(text).context("JSON として読めません")?;
    let mut out = vec![];
    if let Some(pk) = v.get("packages").and_then(Value::as_object) {
        // lockfileVersion 2・3
        for (path, e) in pk {
            if path.is_empty() || e.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let Some(ver) = e.get("version").and_then(Value::as_str) else { continue };
            let name = e
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| path.rsplit_once("node_modules/").map(|(_, n)| n.to_string()));
            let Some(name) = name else { continue };
            let resolved = e.get("resolved").and_then(Value::as_str);
            let src = if !path.contains("node_modules/") { Source::Local } else { npm_source(resolved) };
            push(&mut out, &name, ver, src);
        }
    } else if let Some(deps) = v.get("dependencies").and_then(Value::as_object) {
        // lockfileVersion 1（入れ子）
        fn walk(deps: &serde_json::Map<String, Value>, out: &mut Vec<Pkg>, depth: usize) {
            if depth > 64 {
                return;
            }
            for (name, e) in deps {
                if let Some(ver) = e.get("version").and_then(Value::as_str) {
                    // git 等は version に URL が入る
                    if ver.contains(':') {
                        push(out, name, ver, npm_source(Some(ver)));
                    } else {
                        push(out, name, ver, npm_source(e.get("resolved").and_then(Value::as_str)));
                    }
                }
                if let Some(d) = e.get("dependencies").and_then(Value::as_object) {
                    walk(d, out, depth + 1);
                }
            }
        }
        walk(deps, &mut out, 0);
    } else {
        bail!("packages も dependencies もありません");
    }
    Ok(out)
}

// ---------------------------------------------------------------- pnpm（pnpm-lock.yaml）

/// pnpm の packages のキーを名前と版に分ける。`/a@1.0.0`・`a@1.0.0(peer@2)`・`/@s/b@1.0.0`・v5 の `/a/1.0.0_peer`
pub fn split_pnpm_key(key: &str) -> Option<(String, String)> {
    let k = key.trim().trim_matches('\'').trim_matches('"');
    let k = k.strip_prefix('/').unwrap_or(k);
    let k = k.split('(').next()?;
    // v5：/name/1.2.3_peer@x（名前の後の「/数字」から版。名前の中に @ はスコープの先頭だけ）
    for (p, _) in k.match_indices('/') {
        if p > 0 && k[p + 1..].starts_with(|c: char| c.is_ascii_digit()) && !k[1..p].contains('@') {
            let v = k[p + 1..].split('_').next()?;
            return Some((k[..p].to_string(), v.to_string()));
        }
    }
    let i = k.rfind('@').filter(|&i| i > 0)?;
    Some((k[..i].to_string(), k[i + 1..].to_string()))
}

fn parse_pnpm(text: &str) -> Result<Vec<Pkg>> {
    let v: serde_yaml::Value = serde_yaml::from_str(text).context("YAML として読めません")?;
    let mut out = vec![];
    let Some(pk) = v.get("packages").and_then(|p| p.as_mapping()) else {
        return Ok(out);
    };
    for (k, e) in pk {
        let Some(key) = k.as_str() else { continue };
        let Some((name, ver)) = split_pnpm_key(key) else { continue };
        let res = e.get("resolution");
        let tarball = res.and_then(|r| r.get("tarball")).and_then(|t| t.as_str());
        let repo = res.and_then(|r| r.get("repo")).and_then(|t| t.as_str());
        let rtype = res.and_then(|r| r.get("type")).and_then(|t| t.as_str());
        let dir = res.and_then(|r| r.get("directory")).and_then(|t| t.as_str());
        let src = if rtype == Some("git") || repo.is_some() {
            Source::Git(repo.and_then(host_of).unwrap_or_else(|| "git".into()))
        } else if dir.is_some() || rtype == Some("directory") {
            Source::Local
        } else if let Some(t) = tarball {
            if t.starts_with("file:") {
                Source::Local
            } else {
                npm_source(Some(t))
            }
        } else {
            Source::Registry(None)
        };
        // 版の欄に URL 等が入る形（v5 の git 依存等）は、取得元だけを見る
        let ver = e.get("version").and_then(|x| x.as_str()).map(str::to_string).unwrap_or(ver);
        push(&mut out, &name, &ver, src);
    }
    Ok(out)
}

// ---------------------------------------------------------------- yarn（v1 classic・v2 以降 Berry）

fn unquote(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(s)
}

/// yarn.lock の項目の見出し（`"a@^1", a@^1.2:`）から名前を取る
fn yarn_name(header: &str) -> Option<String> {
    let first = header.trim_end_matches(':').split(',').next()?;
    let spec = unquote(first);
    let i = spec[1..].find('@').map(|i| i + 1)?;
    Some(spec[..i].to_string())
}

/// yarn.lock の 1 項目（名前・version・resolved（v1）・resolution（Berry））
type YarnItem = (String, Option<String>, Option<String>, Option<String>);

fn parse_yarn(text: &str) -> Result<Vec<Pkg>> {
    let mut out = vec![];
    let mut cur: Option<YarnItem> = None;
    let flush = |c: &mut Option<YarnItem>, out: &mut Vec<Pkg>| {
        if let Some((name, Some(ver), resolved, resolution)) = c.take() {
            let src = if let Some(r) = resolution {
                // Berry：`name@npm:1.2.3`・`name@https://…`・`name@workspace:.` 等
                let proto = r.get(1..).and_then(|x| x.find('@')).map(|i| &r[i + 2..]).unwrap_or("");
                if proto.starts_with("npm:") {
                    Source::Registry(None)
                } else if proto.starts_with("workspace:")
                    || proto.starts_with("link:")
                    || proto.starts_with("portal:")
                    || proto.starts_with("file:")
                    || proto.starts_with("patch:")
                {
                    Source::Local
                } else {
                    npm_source(Some(proto))
                }
            } else {
                npm_source(resolved.as_deref())
            };
            push(out, &name, &ver, src);
        }
    };
    for line in text.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') {
            flush(&mut cur, &mut out);
            if line.starts_with("__metadata") {
                continue;
            }
            cur = yarn_name(line).map(|n| (n, None, None, None));
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        let t = line.trim();
        // 2 段目（dependencies の中身）は読まない
        if line.starts_with("    ") {
            continue;
        }
        let (k, v) = match t.split_once(':') {
            Some((k, v)) if !k.contains(' ') && !k.contains('"') => (k, v.trim()),
            _ => match t.split_once(' ') {
                Some((k, v)) => (k, v.trim()),
                None => continue,
            },
        };
        let v = unquote(v).to_string();
        match k {
            "version" => c.1 = Some(v),
            "resolved" => c.2 = Some(v),
            "resolution" => c.3 = Some(v),
            _ => {}
        }
    }
    flush(&mut cur, &mut out);
    Ok(out)
}

// ---------------------------------------------------------------- uv・poetry（TOML）

fn pypi_registry(url: &str) -> Source {
    let h = host_of(url).unwrap_or_default();
    if PYPI_HOSTS.contains(&h.as_str()) {
        Source::Registry(Some(h))
    } else {
        Source::Url(h)
    }
}

fn parse_uv(text: &str) -> Result<Vec<Pkg>> {
    let v: toml::Value = toml::from_str(text).context("TOML として読めません")?;
    let mut out = vec![];
    for p in v.get("package").and_then(|p| p.as_array()).into_iter().flatten() {
        let (Some(name), Some(ver)) =
            (p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str()))
        else {
            continue;
        };
        let s = p.get("source");
        let get = |k: &str| s.and_then(|s| s.get(k)).and_then(|x| x.as_str());
        let src = if let Some(r) = get("registry") {
            if r.starts_with("http") {
                // 置き場所の URL がレジストリ（ローカルの代理・社内も含む）
                match pypi_registry(r) {
                    Source::Url(h) => Source::Registry(Some(h)),
                    x => x,
                }
            } else {
                Source::Local
            }
        } else if let Some(g) = get("git") {
            Source::Git(host_of(g).unwrap_or_else(|| "git".into()))
        } else if let Some(u) = get("url") {
            Source::Url(host_of(u).unwrap_or_default())
        } else if get("editable").is_some()
            || get("virtual").is_some()
            || get("path").is_some()
            || get("directory").is_some()
        {
            Source::Local
        } else {
            Source::Registry(None)
        };
        push(&mut out, name, ver, src);
    }
    Ok(out)
}

fn parse_poetry(text: &str) -> Result<Vec<Pkg>> {
    let v: toml::Value = toml::from_str(text).context("TOML として読めません")?;
    let mut out = vec![];
    for p in v.get("package").and_then(|p| p.as_array()).into_iter().flatten() {
        let (Some(name), Some(ver)) =
            (p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str()))
        else {
            continue;
        };
        let s = p.get("source");
        let ty = s.and_then(|s| s.get("type")).and_then(|x| x.as_str()).unwrap_or("");
        let url = s.and_then(|s| s.get("url")).and_then(|x| x.as_str()).unwrap_or("");
        let src = match ty {
            "" => Source::Registry(None),
            "git" => Source::Git(host_of(url).unwrap_or_else(|| "git".into())),
            "url" => Source::Url(host_of(url).unwrap_or_default()),
            "directory" | "file" => Source::Local,
            // legacy 等：別の索引（社内・代理）
            _ => match pypi_registry(url) {
                Source::Url(h) => Source::Registry(Some(h)),
                x => x,
            },
        };
        push(&mut out, name, ver, src);
    }
    Ok(out)
}

// ---------------------------------------------------------------- requirements*.txt

fn parse_requirements(text: &str) -> (Vec<Pkg>, usize) {
    let mut out = vec![];
    let mut unpinned = 0;
    let joined = text.replace("\\\r\n", " ").replace("\\\n", " ");
    for line in joined.lines() {
        let l = line.split(" #").next().unwrap_or("").trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with('-') {
            continue;
        }
        let l = l.split(';').next().unwrap_or("").trim();
        // name @ git+https://… の直接参照
        if let Some((n, u)) = l.split_once(" @ ").or_else(|| l.split_once('@').filter(|(_, u)| u.contains("://"))) {
            let n = n.split('[').next().unwrap_or("").trim();
            let u = u.trim();
            let src = if u.starts_with("git+") {
                Source::Git(host_of(u).unwrap_or_else(|| "git".into()))
            } else if u.starts_with("file:") {
                Source::Local
            } else {
                Source::Url(host_of(u).unwrap_or_default())
            };
            push(&mut out, n, "(url)", src);
            continue;
        }
        let spec = l.split_whitespace().next().unwrap_or("");
        let (n, v) = match spec.split_once("===").or_else(|| spec.split_once("==")) {
            Some((n, v)) if !v.contains('*') && !v.contains(',') => (n, v),
            _ => {
                unpinned += 1;
                continue;
            }
        };
        let n = n.split('[').next().unwrap_or("").trim();
        push(&mut out, n, v, Source::Registry(None));
    }
    (out, unpinned)
}

// ---------------------------------------------------------------- Gemfile.lock（bundler）

fn parse_gemfile(text: &str) -> Result<Vec<Pkg>> {
    let mut out = vec![];
    // 節（GEM・GIT・PATH）と、その remote
    let mut section = "";
    let mut remote = String::new();
    let mut in_specs = false;
    let mut seen_any = false;
    for line in text.lines() {
        if !line.starts_with(' ') {
            section = line.trim();
            remote.clear();
            in_specs = false;
            continue;
        }
        if !matches!(section, "GEM" | "GIT" | "PATH") {
            continue;
        }
        if let Some(r) = line.strip_prefix("  remote: ") {
            remote = r.trim().to_string();
            continue;
        }
        if line == "  specs:" {
            in_specs = true;
            continue;
        }
        // 4 字下げが gem、6 字下げはその依存（読まない）
        if in_specs && line.starts_with("    ") && !line.starts_with("     ") {
            let t = line.trim();
            let Some((name, rest)) = t.split_once(" (") else { continue };
            let ver = rest.trim_end_matches(')');
            // 版の後ろのプラットフォーム（1.15.0-x86_64-linux）を外す
            let ver = ver.split('-').next().unwrap_or(ver);
            let src = match section {
                "GIT" => Source::Git(host_of(&remote).unwrap_or_else(|| "git".into())),
                "PATH" => Source::Local,
                _ => Source::Registry(host_of(&remote)),
            };
            push(&mut out, name, ver, src);
            seen_any = true;
        }
    }
    if !seen_any && !text.contains("GEM") {
        bail!("GEM の節がありません");
    }
    Ok(out)
}

// ---------------------------------------------------------------- go.sum

fn parse_gosum(text: &str) -> Result<Vec<Pkg>> {
    let mut out = vec![];
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() != 3 || !f[2].starts_with("h1:") {
            continue;
        }
        // `/go.mod` の行は go.mod だけのハッシュ（中身の取得ではない）
        if f[1].ends_with("/go.mod") {
            continue;
        }
        if seen.insert((f[0], f[1])) {
            push(&mut out, f[0], f[1], Source::Registry(None));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- Cargo.lock

fn parse_cargo(text: &str) -> Result<Vec<Pkg>> {
    let v: toml::Value = toml::from_str(text).context("TOML として読めません")?;
    let mut out = vec![];
    for p in v.get("package").and_then(|p| p.as_array()).into_iter().flatten() {
        let (Some(name), Some(ver)) =
            (p.get("name").and_then(|x| x.as_str()), p.get("version").and_then(|x| x.as_str()))
        else {
            continue;
        };
        let src = match p.get("source").and_then(|x| x.as_str()) {
            None => Source::Local,
            Some(s) if s.starts_with("git+") => Source::Git(host_of(s).unwrap_or_else(|| "git".into())),
            Some(s) if s.starts_with("registry+") || s.starts_with("sparse+") => {
                let url = s.split_once('+').map(|(_, u)| u).unwrap_or(s);
                Source::Registry(host_of(url))
            }
            Some(s) => Source::Url(host_of(s).unwrap_or_default()),
        };
        push(&mut out, name, ver, src);
    }
    Ok(out)
}

// ---------------------------------------------------------------- composer.lock

fn parse_composer(text: &str) -> Result<Vec<Pkg>> {
    let v: Value = serde_json::from_str(text).context("JSON として読めません")?;
    let mut out = vec![];
    for key in ["packages", "packages-dev"] {
        for p in v.get(key).and_then(Value::as_array).into_iter().flatten() {
            let (Some(name), Some(ver)) =
                (p.get("name").and_then(Value::as_str), p.get("version").and_then(Value::as_str))
            else {
                continue;
            };
            let dist = p.get("dist");
            let dtype = dist.and_then(|d| d.get("type")).and_then(Value::as_str).unwrap_or("");
            let durl = dist.and_then(|d| d.get("url")).and_then(Value::as_str).unwrap_or("");
            let stype = p.get("source").and_then(|d| d.get("type")).and_then(Value::as_str).unwrap_or("");
            let surl = p.get("source").and_then(|d| d.get("url")).and_then(Value::as_str).unwrap_or("");
            let src = if dtype == "path" {
                Source::Local
            } else if !durl.is_empty() {
                let h = host_of(durl).unwrap_or_default();
                if COMPOSER_HOSTS.contains(&h.as_str()) {
                    Source::Registry(Some(h))
                } else {
                    Source::Url(h)
                }
            } else if stype == "git" {
                Source::Git(host_of(surl).unwrap_or_else(|| "git".into()))
            } else {
                Source::Registry(None)
            };
            // 版の先頭の v を外す（Packagist の報告は v の無い形が多い）
            let ver = ver.strip_prefix('v').filter(|x| x.starts_with(|c: char| c.is_ascii_digit())).unwrap_or(ver);
            push(&mut out, name, ver, src);
        }
    }
    if v.get("packages").is_none() {
        bail!("packages がありません");
    }
    Ok(out)
}

/// 形式に従って読む
pub fn parse(format: Format, text: &str) -> Result<Parsed> {
    let mut unpinned = 0;
    let packages = match format {
        Format::Npm => parse_npm(text)?,
        Format::Pnpm => parse_pnpm(text)?,
        Format::Yarn => parse_yarn(text)?,
        Format::Uv => parse_uv(text)?,
        Format::Poetry => parse_poetry(text)?,
        Format::Gemfile => parse_gemfile(text)?,
        Format::GoSum => parse_gosum(text)?,
        Format::Cargo => parse_cargo(text)?,
        Format::Composer => parse_composer(text)?,
        Format::Requirements => {
            let (p, u) = parse_requirements(text);
            unpinned = u;
            p
        }
    };
    Ok(Parsed { format, packages, unpinned, local_urls: has_local_url(text) })
}

// ---------------------------------------------------------------- 照合

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LockHit {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_versions: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OddSource {
    pub name: String,
    pub version: String,
    /// git / url / registry
    pub kind: String,
    pub host: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Findings {
    pub packages: usize,
    pub unpinned: usize,
    pub hits: Vec<LockHit>,
    pub odd: Vec<OddSource>,
    /// 通常以外の取得元の件数（odd は上限まで）
    pub odd_total: usize,
    pub local_proxy: bool,
}

/// 照合する。`extra` は通常のレジストリとして扱う社内のホスト
pub fn analyze(p: &Parsed, db: Option<&MalDb>, extra: &[String]) -> Findings {
    let eco = p.format.eco();
    let mut f =
        Findings { packages: p.packages.len(), unpinned: p.unpinned, local_proxy: p.local_urls, ..Default::default() };
    let ok_host = |h: &str| default_hosts(eco).contains(&h) || extra.iter().any(|x| x.eq_ignore_ascii_case(h));
    let mut seen = std::collections::HashSet::new();
    for pkg in &p.packages {
        if !seen.insert((pkg.name.to_ascii_lowercase(), pkg.version.clone())) {
            continue;
        }
        let name = crate::inspect::excerpt_of(&pkg.name);
        let version = crate::inspect::excerpt_of(&pkg.version);
        if pkg.source != Source::Local {
            if let Some(h) = db.and_then(|d| d.lookup(eco, &pkg.name, Some(&pkg.version))) {
                f.hits.push(LockHit {
                    ecosystem: eco.as_str().into(),
                    name: name.clone(),
                    version: version.clone(),
                    id: h.id,
                    all_versions: h.all_versions,
                });
            }
        }
        let odd = match &pkg.source {
            Source::Git(h) => Some(("git", h.clone())),
            Source::Url(h) if is_loopback_host(h) => {
                f.local_proxy = true;
                None
            }
            Source::Url(h) if !ok_host(h) => Some(("url", h.clone())),
            Source::Registry(Some(h)) if is_loopback_host(h) => {
                f.local_proxy = true;
                None
            }
            Source::Registry(Some(h)) if !ok_host(h) => Some(("registry", h.clone())),
            _ => None,
        };
        if let Some((kind, host)) = odd {
            f.odd_total += 1;
            if f.odd.len() < MAX_ODD {
                f.odd.push(OddSource { name, version, kind: kind.into(), host: crate::inspect::excerpt_of(&host) });
            }
        }
    }
    f
}

/// 当たりの集合の要約（同じ当たりを通知し直さないための比較用）
pub fn hits_key(hits: &[LockHit]) -> String {
    let mut v: Vec<String> = hits.iter().map(|h| format!("{}|{}|{}", h.name, h.version, h.id)).collect();
    v.sort();
    v.join(";")
}

/// フォルダをたどるときに入らない名前
pub fn skip_dir(name: &str) -> bool {
    matches!(
        name,
        "node_modules"
            | ".git"
            | ".hg"
            | ".svn"
            | ".venv"
            | "venv"
            | ".tox"
            | ".nox"
            | "target"
            | "dist"
            | "build"
            | ".next"
            | ".nuxt"
            | ".cache"
            | "__pycache__"
            | ".pnpm-store"
            | ".yarn"
            | "site-packages"
            | ".Trash"
            | "Library"
            // bundler・Composer・Go の取り込み先（依存の中のロックファイルは見ない）
            | "vendor"
    )
}

/// たどるときに見る項目の上限（ホームの下が大きくても止まるように）
pub const MAX_VISIT: usize = 200_000;

/// root の下のロックファイルを探す。シンボリックリンクはたどらない。隠しフォルダと `skip_dir` には入らない
pub fn find(root: &std::path::Path, max_depth: usize) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.flatten() {
            visited += 1;
            if visited > MAX_VISIT {
                return out;
            }
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if depth < max_depth && !name.starts_with('.') && !skip_dir(name) {
                    stack.push((e.path(), depth + 1));
                }
            } else if ft.is_file() && detect(name).is_some() {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

/// 1 ファイルを読んで照合する。シンボリックリンク・上限を超えるものは読まない
pub fn scan_file(path: &std::path::Path, db: Option<&MalDb>, extra: &[String]) -> Result<(Format, Findings)> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let format = detect(name).context("対象のロックファイルではありません")?;
    let md = std::fs::symlink_metadata(path).context("読めません")?;
    if !md.file_type().is_file() {
        bail!("通常のファイルではありません");
    }
    if md.len() > MAX_BYTES {
        bail!("大きすぎます（{} MiB 超）", MAX_BYTES >> 20);
    }
    let bytes = std::fs::read(path).context("読めません")?;
    let text = String::from_utf8_lossy(&bytes);
    let parsed = parse(format, &text)?;
    Ok((format, analyze(&parsed, db, extra)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db() -> MalDb {
        // KMAL1 のテスト用の一覧（mal.rs のテストと同じ書式）
        let body = "KMAL1\t1766800000\t3\nnpm\tis-number\tMAL-TEST-0001\tv=7.0.0\nnpm\t@evil/pkg\tMAL-TEST-0002\t*\npypi\tbad-pkg\tMAL-TEST-0003\tv=1.0.0\n";
        MalDb::parse(body).unwrap()
    }

    #[test]
    fn detect_names() {
        assert_eq!(detect("package-lock.json"), Some(Format::Npm));
        assert_eq!(detect("requirements-dev.txt"), Some(Format::Requirements));
        assert_eq!(detect("package.json"), None);
        assert_eq!(detect("Cargo.lock"), Some(Format::Cargo));
        assert_eq!(detect("Gemfile.lock"), Some(Format::Gemfile));
        assert_eq!(detect("go.sum"), Some(Format::GoSum));
        assert_eq!(detect("composer.lock"), Some(Format::Composer));
        assert_eq!(detect("go.mod"), None);
    }

    #[test]
    fn hosts() {
        assert_eq!(host_of("https://registry.npmjs.org/a/-/a-1.tgz").as_deref(), Some("registry.npmjs.org"));
        assert_eq!(host_of("git+ssh://git@github.com/o/r.git#abc").as_deref(), Some("github.com"));
        assert_eq!(host_of("http://127.0.0.1:18873/npm/a").as_deref(), Some("127.0.0.1"));
        assert_eq!(host_of("https://u:p@Example.COM:8443/x").as_deref(), Some("example.com"));
        assert_eq!(host_of("http://[::1]:80/").as_deref(), Some("::1"));
        assert!(is_loopback_host("127.0.0.1") && is_loopback_host("localhost") && !is_loopback_host("10.0.0.1"));
    }

    #[test]
    fn npm_v3_and_alias_and_git() {
        let t = r#"{"lockfileVersion":3,"packages":{
          "":{"name":"app","version":"1.0.0"},
          "node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz","integrity":"sha512-x"},
          "node_modules/a/node_modules/@evil/pkg":{"version":"9.9.9","resolved":"https://registry.npmjs.org/@evil/pkg/-/pkg-9.9.9.tgz"},
          "node_modules/alias":{"name":"lodash","version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
          "node_modules/fromgit":{"version":"1.0.0","resolved":"git+ssh://git@github.com/o/r.git#abc"},
          "node_modules/linked":{"resolved":"packages/linked","link":true},
          "packages/linked":{"name":"linked","version":"0.0.1"}
        }}"#;
        let p = parse(Format::Npm, t).unwrap();
        assert!(p.packages.iter().any(|x| x.name == "lodash" && x.version == "4.17.21"));
        assert!(p.packages.iter().any(|x| x.name == "linked" && x.source == Source::Local));
        let f = analyze(&p, Some(&db()), &[]);
        let ids: Vec<&str> = f.hits.iter().map(|h| h.id.as_str()).collect();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert!(ids.contains(&"MAL-TEST-0001") && ids.contains(&"MAL-TEST-0002"));
        assert!(f.hits.iter().any(|h| h.all_versions));
        assert_eq!(f.odd.len(), 1);
        assert_eq!((f.odd[0].kind.as_str(), f.odd[0].host.as_str()), ("git", "github.com"));
        assert!(!f.local_proxy);
    }

    #[test]
    fn npm_v1_nested() {
        let t = r#"{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"is-number":{"version":"7.0.0"}}},
          "g":{"version":"git+https://github.com/o/g.git#abc"}}}"#;
        let p = parse(Format::Npm, t).unwrap();
        let f = analyze(&p, Some(&db()), &[]);
        assert_eq!(f.hits.len(), 1);
        assert_eq!(f.odd[0].kind, "git");
    }

    #[test]
    fn npm_local_proxy_and_extra_registry() {
        let t = r#"{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","resolved":"http://127.0.0.1:18873/npm/a/-/a-1.0.0.tgz"},
          "node_modules/b":{"version":"1.0.0","resolved":"https://npm.corp.example/b/-/b-1.0.0.tgz"}}}"#;
        let p = parse(Format::Npm, t).unwrap();
        let f = analyze(&p, None, &[]);
        assert!(f.local_proxy);
        assert_eq!(f.odd.len(), 1);
        assert_eq!(f.odd[0].host, "npm.corp.example");
        let f = analyze(&p, None, &["npm.corp.example".into()]);
        assert!(f.odd.is_empty());
    }

    #[test]
    fn pnpm_keys_and_resolution() {
        assert_eq!(split_pnpm_key("/is-number@7.0.0"), Some(("is-number".into(), "7.0.0".into())));
        assert_eq!(split_pnpm_key("@evil/pkg@1.0.0(react@18.0.0)"), Some(("@evil/pkg".into(), "1.0.0".into())));
        assert_eq!(split_pnpm_key("/@s/b/1.2.3_peer@1"), Some(("@s/b".into(), "1.2.3".into())));
        let t = "lockfileVersion: '9.0'\npackages:\n  is-number@7.0.0:\n    resolution: {integrity: sha512-x}\n  '@evil/pkg@1.0.0':\n    resolution: {integrity: sha512-y}\n  fromgit@1.0.0:\n    resolution: {type: git, repo: https://github.com/o/r, commit: abc}\n  t@1.0.0:\n    resolution: {tarball: https://example.net/t.tgz}\n";
        let p = parse(Format::Pnpm, t).unwrap();
        let f = analyze(&p, Some(&db()), &[]);
        assert_eq!(f.hits.len(), 2);
        let kinds: Vec<&str> = f.odd.iter().map(|o| o.kind.as_str()).collect();
        assert_eq!(kinds, vec!["git", "url"]);
    }

    #[test]
    fn yarn_v1_and_berry() {
        let v1 = "# yarn lockfile v1\n\n\"is-number@^7.0.0\", is-number@7.0.0:\n  version \"7.0.0\"\n  resolved \"https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz#abc\"\n  integrity sha512-x\n  dependencies:\n    foo \"^1\"\n\n\"@evil/pkg@^1\":\n  version \"1.0.0\"\n  resolved \"https://example.net/p.tgz\"\n";
        let p = parse(Format::Yarn, v1).unwrap();
        assert_eq!(p.packages.len(), 2);
        let f = analyze(&p, Some(&db()), &[]);
        assert_eq!(f.hits.len(), 2);
        assert_eq!(f.odd.len(), 1);
        let berry = "__metadata:\n  version: 8\n\n\"is-number@npm:^7.0.0\":\n  version: 7.0.0\n  resolution: \"is-number@npm:7.0.0\"\n  checksum: abc\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"app@workspace:.\"\n\n\"g@https://github.com/o/g.git#commit=abc\":\n  version: 1.0.0\n  resolution: \"g@https://github.com/o/g.git#commit=abc\"\n";
        let p = parse(Format::Yarn, berry).unwrap();
        assert_eq!(p.packages.len(), 3);
        let f = analyze(&p, Some(&db()), &[]);
        assert_eq!(f.hits.len(), 1);
        assert_eq!(f.odd.len(), 1);
        assert_eq!(f.odd[0].host, "github.com");
    }

    #[test]
    fn uv_and_poetry() {
        let uv = "version = 1\n\n[[package]]\nname = \"bad-pkg\"\nversion = \"1.0.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n[[package]]\nname = \"viaguard\"\nversion = \"2.0\"\nsource = { registry = \"http://127.0.0.1:18873/pypi/simple\" }\nsdist = { url = \"http://127.0.0.1:18873/pypi/files/viaguard/x/viaguard-2.0.tar.gz\" }\n\n[[package]]\nname = \"g\"\nversion = \"0.1\"\nsource = { git = \"https://github.com/o/g?rev=abc#abc\" }\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n";
        let p = parse(Format::Uv, uv).unwrap();
        let f = analyze(&p, Some(&db()), &[]);
        assert_eq!(f.hits.len(), 1, "PEP 503 の正規化で bad_pkg に当たる");
        assert!(f.local_proxy);
        assert_eq!(f.odd.len(), 1);
        assert_eq!(f.odd[0].kind, "git");
        let po = "[[package]]\nname = \"Bad.Pkg\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"c\"\nversion = \"1\"\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.corp.example/simple\"\nreference = \"corp\"\n";
        let p = parse(Format::Poetry, po).unwrap();
        let f = analyze(&p, Some(&db()), &[]);
        assert_eq!(f.hits.len(), 1);
        assert_eq!(f.odd[0].kind, "registry");
        assert!(analyze(&p, Some(&db()), &["pypi.corp.example".into()]).odd.is_empty());
    }

    #[test]
    fn requirements_lines() {
        let t = "# c\nbad_pkg==1.0.0 \\\n    --hash=sha256:abc\nrequests>=2\nflask[async]==3.0.0 ; python_version >= \"3.9\"\n-r other.txt\ng @ git+https://github.com/o/g.git@v1\n";
        let p = parse(Format::Requirements, t).unwrap();
        assert_eq!(p.unpinned, 1);
        let f = analyze(&p, Some(&db()), &[]);
        assert_eq!(f.packages, 3);
        assert_eq!(f.hits.len(), 1);
        assert_eq!(f.odd.len(), 1);
    }

    fn db2() -> MalDb {
        MalDb::parse(
            "KMAL1\t1\t4\nrubygems\tevil-gem\tMAL-R\tv=1.0.0\ngo\tgithub.com/evil/mod\tMAL-G\tv=v1.2.3\ncrates\tevil-crate\tMAL-C\t*\npackagist\tevil/pkg\tMAL-P\tv=2.0.0\n",
        )
        .unwrap()
    }

    #[test]
    fn gemfile_lock() {
        let t = "GIT\n  remote: https://github.com/o/g.git\n  revision: abc\n  specs:\n    g (0.1.0)\n\nPATH\n  remote: .\n  specs:\n    app (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    evil-gem (1.0.0)\n      rake (>= 10)\n    nokogiri (1.15.0-x86_64-linux)\n    rake (13.0.6)\n\nGEM\n  remote: https://gems.corp.example/\n  specs:\n    inhouse (2.0.0)\n\nPLATFORMS\n  x86_64-linux\n\nBUNDLED WITH\n   2.4.10\n";
        let p = parse(Format::Gemfile, t).unwrap();
        assert!(p.packages.iter().any(|x| x.name == "nokogiri" && x.version == "1.15.0"));
        assert!(!p.packages.iter().any(|x| x.name == "rake" && x.version.starts_with(">=")), "依存の行は読まない");
        let f = analyze(&p, Some(&db2()), &[]);
        assert_eq!(f.hits.len(), 1);
        assert_eq!(f.hits[0].id, "MAL-R");
        let kinds: Vec<(&str, &str)> = f.odd.iter().map(|o| (o.kind.as_str(), o.host.as_str())).collect();
        assert_eq!(kinds, vec![("git", "github.com"), ("registry", "gems.corp.example")]);
    }

    #[test]
    fn go_sum() {
        let t = "github.com/evil/mod v1.2.3 h1:abc=\ngithub.com/evil/mod v1.2.3/go.mod h1:def=\ngolang.org/x/text v0.3.0 h1:xyz=\nbroken line\n";
        let p = parse(Format::GoSum, t).unwrap();
        assert_eq!(p.packages.len(), 2);
        let f = analyze(&p, Some(&db2()), &[]);
        assert_eq!(f.hits.len(), 1);
        assert!(f.odd.is_empty());
    }

    #[test]
    fn cargo_lock() {
        let t = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"evil_crate\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"sparse+https://index.crates.io/\"\n\n[[package]]\nname = \"g\"\nversion = \"0.1.0\"\nsource = \"git+https://gitlab.com/o/g#abc\"\n\n[[package]]\nname = \"c\"\nversion = \"1.0.0\"\nsource = \"sparse+https://cargo.corp.example/index/\"\n";
        let p = parse(Format::Cargo, t).unwrap();
        let f = analyze(&p, Some(&db2()), &[]);
        assert_eq!(f.hits.len(), 1, "evil_crate は evil-crate と同じ名前");
        let kinds: Vec<&str> = f.odd.iter().map(|o| o.kind.as_str()).collect();
        assert_eq!(kinds, vec!["git", "registry"]);
    }

    #[test]
    fn composer_lock() {
        let t = r#"{"packages":[{"name":"evil/pkg","version":"v2.0.0","dist":{"type":"zip","url":"https://api.github.com/repos/evil/pkg/zipball/abc"}},
          {"name":"ok/pkg","version":"1.0.0","dist":{"type":"zip","url":"https://dl.example.net/ok.zip"}},
          {"name":"local/pkg","version":"dev-main","dist":{"type":"path","url":"../local"}}],"packages-dev":[]}"#;
        let p = parse(Format::Composer, t).unwrap();
        let f = analyze(&p, Some(&db2()), &[]);
        assert_eq!(f.hits.len(), 1, "先頭の v を外して照合する");
        assert_eq!(f.odd.len(), 1);
        assert_eq!(f.odd[0].host, "dl.example.net");
        assert!(parse(Format::Composer, "{}").is_err());
    }

    #[test]
    fn find_skips_node_modules_and_symlinks() {
        let d = std::env::temp_dir().join(format!("kg-lock-find-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for sub in ["app", "app/node_modules/x", "app/.hidden", "deep/a/b/c"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        for f in [
            "app/package-lock.json",
            "app/node_modules/x/package-lock.json",
            "app/.hidden/uv.lock",
            "deep/a/b/c/uv.lock",
            "app/README.md",
        ] {
            std::fs::write(d.join(f), r#"{"packages":{}}"#).unwrap();
        }
        std::os::unix::fs::symlink(d.join("app"), d.join("link")).unwrap();
        let got = find(&d, 6);
        assert_eq!(got, vec![d.join("app/package-lock.json"), d.join("deep/a/b/c/uv.lock")]);
        assert_eq!(find(&d, 2), vec![d.join("app/package-lock.json")]);
        assert!(scan_file(&d.join("link/package-lock.json"), None, &[]).is_ok(), "パスの途中のリンクは OS がたどる");
        std::os::unix::fs::symlink(d.join("app/package-lock.json"), d.join("yarn.lock")).unwrap();
        assert!(scan_file(&d.join("yarn.lock"), None, &[]).is_err(), "ファイルそのもののリンクは読まない");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn broken_and_hostile_input() {
        assert!(parse(Format::Npm, "{").is_err());
        assert!(parse(Format::Uv, "[[package").is_err());
        let long = "a".repeat(1000);
        let t = format!(
            r#"{{"packages":{{"node_modules/{long}":{{"version":"1.0.0"}},"node_modules/x":{{"version":"1\u0007"}}}}}}"#
        );
        let p = parse(Format::Npm, &t).unwrap();
        assert!(p.packages.is_empty());
        assert_eq!(hits_key(&[]), "");
        assert!(skip_dir("node_modules") && !skip_dir("src"));
    }
}
