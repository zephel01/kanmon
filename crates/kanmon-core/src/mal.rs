//! 既知の悪性パッケージの一覧（KMAL1）の読み込みと照合（v0.5.9）。
//!
//! 元データは OpenSSF の Malicious Packages（OSV 形式、Apache-2.0）。kanmon-data の CI が
//! `tools/mal-data/build_mal.py` で KMAL1 に縮め、minisign で署名して配る。取得と署名の検証は kanmond（maldata.rs）。
//!
//! 形式（UTF-8 のテキスト、gzip 可）：
//! ```text
//! KMAL1\t<作成時刻 UNIX 秒>\t<行数>
//! <eco>\t<名前>\t<OSV の id>\t<版の指定>
//! ```
//! - eco は `npm` か `pypi`。名前は正規化済み（npm は小文字、PyPI は PEP 503）
//! - 版の指定：`*`（全版）、または `;` 区切りの `v=版,版,…` と `r=型:開始:終了の種類:終了`（型は SEMVER か ECOSYSTEM、
//!   開始が `0` なら最初から、終了の種類は `f`（その版を含まない）・`l`（その版まで）・`-`（上限なし））
//! - 版を比べられないとき（形が崩れている等）は「当たり」とみなす（悪性側に倒す）
//!
//! 外から来るデータなので、行の長さ・件数・フィールドの形を確かめ、合わないものは全体を拒否する。

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::Read;

/// 一覧の署名を確かめる minisign の公開鍵（base64）。kanmon-data の CI の秘密鍵と組。
/// kanmond の `[mal] pubkey`・kanmonctl の `--pubkey` で差し替えられる
/// minisign 2 の SLH-DSA（耐量子）の鍵（2026-12-27 作成）
pub const DEFAULT_PUBKEY: &str = "U0wpFwZqyCZ9c/UmI661iVVqA4nzmozYaUFLrmBvcZilQv0Evx5MTD8F";

/// 展開後の上限（実データは 15MB 前後の見込み）
pub const MAX_RAW: u64 = 128 * 1024 * 1024;
/// 行数の上限
pub const MAX_LINES: usize = 3_000_000;
const MAX_FIELD: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Eco {
    Npm,
    Pypi,
    /// RubyGems（v0.5.14）
    Rubygems,
    /// Go modules（v0.5.14）
    Go,
    /// crates.io（v0.5.14）
    Crates,
    /// Packagist・Composer（v0.5.14）
    Packagist,
}

impl Eco {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "npm" => Some(Eco::Npm),
            "pypi" => Some(Eco::Pypi),
            "rubygems" | "gem" => Some(Eco::Rubygems),
            "go" => Some(Eco::Go),
            "crates" | "crates.io" | "cargo" => Some(Eco::Crates),
            "packagist" | "composer" => Some(Eco::Packagist),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Eco::Npm => "npm",
            Eco::Pypi => "pypi",
            Eco::Rubygems => "rubygems",
            Eco::Go => "go",
            Eco::Crates => "crates",
            Eco::Packagist => "packagist",
        }
    }
}

/// 名前の正規化。npm は小文字（スコープ付きもそのまま小文字に）、PyPI は PEP 503（小文字、`-_.` の連続を `-`）、
/// RubyGems・Packagist は小文字、crates.io は小文字で `_` を `-` に、Go はモジュールのパスをそのまま（大文字小文字を区別）
pub fn normalize(eco: Eco, name: &str) -> String {
    if eco == Eco::Go {
        return name.trim().to_string();
    }
    let n = name.trim().to_ascii_lowercase();
    match eco {
        Eco::Npm | Eco::Rubygems | Eco::Packagist | Eco::Go => n,
        Eco::Crates => n.replace('_', "-"),
        Eco::Pypi => {
            let mut out = String::with_capacity(n.len());
            let mut sep = false;
            for c in n.chars() {
                if matches!(c, '-' | '_' | '.') {
                    sep = true;
                } else {
                    if sep && !out.is_empty() {
                        out.push('-');
                    }
                    sep = false;
                    out.push(c);
                }
            }
            out
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum End {
    /// その版を含まない
    Fixed(String),
    /// その版まで含む
    LastAffected(String),
    None,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Range {
    pub semver: bool,
    /// None は最初から
    pub introduced: Option<String>,
    pub end: End,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub id: String,
    pub all: bool,
    pub versions: Vec<String>,
    pub ranges: Vec<Range>,
}

/// 当たったときの情報
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub id: String,
    /// 全版が悪性として載っている
    pub all_versions: bool,
}

#[derive(Debug, Default)]
pub struct MalDb {
    /// 作成時刻（UNIX 秒）
    pub generated: i64,
    map: HashMap<(Eco, String), Vec<Entry>>,
    lines: usize,
}

fn field_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_FIELD && !s.chars().any(char::is_control)
}

fn parse_spec(spec: &str) -> Result<(bool, Vec<String>, Vec<Range>)> {
    if spec == "*" {
        return Ok((true, vec![], vec![]));
    }
    let mut versions = vec![];
    let mut ranges = vec![];
    for part in spec.split(';') {
        if let Some(v) = part.strip_prefix("v=") {
            for x in v.split(',') {
                if !field_ok(x) {
                    bail!("版の形が違います");
                }
                versions.push(x.to_string());
            }
        } else if let Some(r) = part.strip_prefix("r=") {
            let f: Vec<&str> = r.splitn(4, ':').collect();
            if f.len() != 4 {
                bail!("範囲の形が違います");
            }
            let semver = match f[0] {
                "SEMVER" => true,
                "ECOSYSTEM" => false,
                _ => bail!("範囲の型が違います"),
            };
            let introduced = match f[1] {
                "0" => None,
                x if field_ok(x) => Some(x.to_string()),
                _ => bail!("範囲の開始が違います"),
            };
            let end = match (f[2], f[3]) {
                ("f", x) if field_ok(x) => End::Fixed(x.to_string()),
                ("l", x) if field_ok(x) => End::LastAffected(x.to_string()),
                ("-", "") => End::None,
                _ => bail!("範囲の終わりが違います"),
            };
            ranges.push(Range { semver, introduced, end });
        } else {
            bail!("版の指定が違います");
        }
    }
    if versions.is_empty() && ranges.is_empty() {
        bail!("版の指定が空です");
    }
    Ok((false, versions, ranges))
}

/// 本体と署名（minisign）を確かめて読む。古い形式（事前ハッシュなし）の署名は受けない
pub fn verify_and_decode(body: &[u8], sig: &str, pubkey: &str) -> Result<MalDb> {
    let pk = minisign_verify::PublicKey::from_base64(pubkey.trim())
        .map_err(|e| anyhow::anyhow!("公開鍵を読めません: {e}"))?;
    let sig = minisign_verify::Signature::decode(sig).map_err(|e| anyhow::anyhow!("署名を読めません: {e}"))?;
    pk.verify(body, &sig, false).map_err(|e| anyhow::anyhow!("署名が合いません: {e}"))?;
    MalDb::from_bytes(body)
}

/// 置き場所の本体（`mal.kmal.gz`）と署名（`mal.kmal.gz.minisig`）を読む
pub fn load_file(body_path: &std::path::Path, pubkey: &str) -> Result<MalDb> {
    if pubkey.trim().is_empty() {
        bail!("署名の公開鍵が未設定です");
    }
    let body = std::fs::read(body_path).with_context(|| format!("{} を読めません", body_path.display()))?;
    let sig_path = std::path::PathBuf::from(format!("{}.minisig", body_path.display()));
    let sig = std::fs::read_to_string(&sig_path).with_context(|| format!("{} を読めません", sig_path.display()))?;
    verify_and_decode(&body, &sig, pubkey)
}

impl MalDb {
    /// gzip なら展開して読む
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let raw = if bytes.starts_with(&[0x1f, 0x8b]) {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(bytes).take(MAX_RAW + 1).read_to_end(&mut out).context("gzip の展開")?;
            if out.len() as u64 > MAX_RAW {
                bail!("展開後のサイズが上限を超えています");
            }
            out
        } else {
            if bytes.len() as u64 > MAX_RAW {
                bail!("サイズが上限を超えています");
            }
            bytes.to_vec()
        };
        let text = std::str::from_utf8(&raw).context("UTF-8 ではありません")?;
        Self::parse(text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut it = text.lines();
        let head = it.next().context("空です")?;
        let h: Vec<&str> = head.split('\t').collect();
        if h.len() != 3 || h[0] != "KMAL1" {
            bail!("KMAL1 ではありません");
        }
        let generated: i64 = h[1].parse().context("作成時刻")?;
        let count: usize = h[2].parse().context("行数")?;
        if count > MAX_LINES {
            bail!("行数が上限を超えています");
        }
        let mut db = MalDb { generated, ..Default::default() };
        // 知らないエコシステムの行（新しい一覧を古い版が読んだとき）は読み飛ばす。行数には数える
        let mut skipped = 0usize;
        for (i, line) in it.enumerate() {
            if line.is_empty() {
                continue;
            }
            if db.lines >= MAX_LINES {
                bail!("行数が上限を超えています");
            }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() != 4 || !f[..3].iter().all(|x| field_ok(x)) || f[3].is_empty() || f[3].len() > 64 * 1024 {
                bail!("{} 行目の形が違います", i + 2);
            }
            let Some(eco) = Eco::parse(f[0]) else {
                skipped += 1;
                continue;
            };
            let (all, versions, ranges) = parse_spec(f[3]).with_context(|| format!("{} 行目", i + 2))?;
            db.map.entry((eco, normalize(eco, f[1]))).or_default().push(Entry {
                id: f[2].to_string(),
                all,
                versions,
                ranges,
            });
            db.lines += 1;
        }
        if db.lines + skipped != count {
            bail!("行数が合いません（見出し {count}・実際 {}）", db.lines + skipped);
        }
        Ok(db)
    }

    pub fn len(&self) -> usize {
        self.lines
    }

    pub fn is_empty(&self) -> bool {
        self.lines == 0
    }

    /// 名前だけで当たる報告があるか（版を問わない）
    pub fn has_name(&self, eco: Eco, name: &str) -> bool {
        self.map.contains_key(&(eco, normalize(eco, name)))
    }

    /// 名前と版で照合する。`version` が None なら「全版が悪性」の報告だけを見る
    pub fn lookup(&self, eco: Eco, name: &str, version: Option<&str>) -> Option<Hit> {
        let entries = self.map.get(&(eco, normalize(eco, name)))?;
        for e in entries {
            if e.all {
                return Some(Hit { id: e.id.clone(), all_versions: true });
            }
            let Some(v) = version else { continue };
            if e.versions.iter().any(|x| same_version(eco, x, v)) || e.ranges.iter().any(|r| in_range(eco, r, v)) {
                return Some(Hit { id: e.id.clone(), all_versions: false });
            }
        }
        None
    }
}

fn same_version(eco: Eco, a: &str, b: &str) -> bool {
    a == b || matches!(cmp_version(eco, true, a, b), Some(std::cmp::Ordering::Equal))
}

/// 範囲に入るか。比べられないときは true（悪性側に倒す）
pub fn in_range(eco: Eco, r: &Range, v: &str) -> bool {
    use std::cmp::Ordering::*;
    if let Some(i) = &r.introduced {
        match cmp_version(eco, r.semver, v, i) {
            Some(Less) => return false,
            Some(_) => {}
            None => return true,
        }
    }
    match &r.end {
        End::None => true,
        End::Fixed(f) => !matches!(cmp_version(eco, r.semver, v, f), Some(Greater | Equal)),
        End::LastAffected(l) => !matches!(cmp_version(eco, r.semver, v, l), Some(Greater)),
    }
}

/// 版を比べる。npm（SEMVER）は SemVer 2.0、PyPI は PEP 440 の公開版の主な形。比べられないときは None
pub fn cmp_version(eco: Eco, semver: bool, a: &str, b: &str) -> Option<std::cmp::Ordering> {
    // Go・crates.io の版は SemVer（Go は先頭に v）
    if matches!(eco, Eco::Npm | Eco::Go | Eco::Crates) || semver {
        let pa = semver::Version::parse(a.trim().trim_start_matches(['v', '='])).ok()?;
        let pb = semver::Version::parse(b.trim().trim_start_matches(['v', '='])).ok()?;
        return Some(pa.cmp(&pb));
    }
    Some(pep440_key(a)?.cmp(&pep440_key(b)?))
}

/// PEP 440 の版を比べるためのキー：エポック・リリース・(a/b/rc の順位, 番号)・post・(dev の有無, 番号)
type Pep440Key = (u64, Vec<u64>, (u8, u64), u64, (u8, u64));

/// PEP 440 の版を比べるためのキー（ローカル版は無視）
fn pep440_key(v: &str) -> Option<Pep440Key> {
    let v = v.trim().to_ascii_lowercase();
    let v = v.split('+').next()?.trim_start_matches('v');
    let (epoch, rest) = match v.split_once('!') {
        Some((e, r)) => (e.parse().ok()?, r),
        None => (0, v),
    };
    // リリースの数字の部分
    let n = rest.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(rest.len());
    let rel: Vec<u64> = rest[..n].trim_end_matches('.').split('.').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let mut rel = rel;
    while rel.len() > 1 && rel.last() == Some(&0) {
        rel.pop();
    }
    let mut tail = rest[n..].trim_start_matches(['.', '-', '_']);
    let num = |s: &str| -> (u64, usize) {
        let s2 = s.trim_start_matches(['.', '-', '_']);
        let skip = s.len() - s2.len();
        let d = s2.find(|c: char| !c.is_ascii_digit()).unwrap_or(s2.len());
        (s2[..d].parse().unwrap_or(0), skip + d)
    };
    // pre：0=dev のみ、1=a、2=b、3=rc、4=なし（正式）
    let mut pre = (4u8, 0u64);
    for (k, rank) in [("alpha", 1), ("a", 1), ("beta", 2), ("b", 2), ("rc", 3), ("c", 3), ("pre", 3), ("preview", 3)] {
        if let Some(t) = tail.strip_prefix(k) {
            let (x, used) = num(t);
            pre = (rank, x);
            tail = t[used..].trim_start_matches(['.', '-', '_']);
            break;
        }
    }
    let mut post = 0u64;
    for k in ["post", "rev", "r"] {
        if let Some(t) = tail.strip_prefix(k) {
            let (x, used) = num(t);
            post = x + 1;
            tail = t[used..].trim_start_matches(['.', '-', '_']);
            break;
        }
    }
    // dev：無いときは最大（同じ版の dev より後）
    let mut dev = (1u8, 0u64);
    if let Some(t) = tail.strip_prefix("dev") {
        let (x, used) = num(t);
        dev = (0, x);
        tail = &t[used..];
        if pre.0 == 4 && post == 0 {
            pre = (0, 0); // 1.0.dev1 は 1.0a1 より前
        }
    }
    if !tail.is_empty() {
        return None;
    }
    Some((epoch, rel, pre, post, dev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    const DB: &str = "KMAL1\t1798300000\t6\n\
npm\t@evil/pkg\tMAL-1\t*\n\
npm\tleft-pad-x\tMAL-2\tv=1.0.1,1.0.2\n\
npm\tranged\tMAL-3\tr=SEMVER:1.2.0:f:1.3.0\n\
pypi\tbad-pkg\tMAL-4\tv=0.1.0;r=ECOSYSTEM:2.0:l:2.1\n\
pypi\tall-bad\tMAL-5\t*\n\
npm\tweird\tMAL-6\tr=SEMVER:0:-:\n";

    #[test]
    fn parse_and_lookup() {
        let db = MalDb::parse(DB).unwrap();
        assert_eq!((db.generated, db.len()), (1798300000, 6));
        assert_eq!(db.lookup(Eco::Npm, "@Evil/PKG", Some("9.9.9")).unwrap().id, "MAL-1");
        assert!(db.lookup(Eco::Npm, "@evil/pkg", None).unwrap().all_versions);
        assert_eq!(db.lookup(Eco::Npm, "left-pad-x", Some("1.0.2")).unwrap().id, "MAL-2");
        assert!(db.lookup(Eco::Npm, "left-pad-x", Some("1.0.3")).is_none());
        assert!(db.lookup(Eco::Npm, "left-pad-x", None).is_none(), "版の分からない照合は全版の報告だけ");
        assert!(db.lookup(Eco::Npm, "ranged", Some("1.2.5")).is_some());
        assert!(db.lookup(Eco::Npm, "ranged", Some("1.3.0")).is_none(), "fixed の版は含まない");
        assert!(db.lookup(Eco::Npm, "ranged", Some("1.1.9")).is_none());
        // PyPI の名前の正規化（PEP 503）
        assert_eq!(db.lookup(Eco::Pypi, "Bad_Pkg", Some("0.1.0")).unwrap().id, "MAL-4");
        assert_eq!(db.lookup(Eco::Pypi, "bad.pkg", Some("2.1")).unwrap().id, "MAL-4", "last_affected を含む");
        assert!(db.lookup(Eco::Pypi, "bad-pkg", Some("2.1.1")).is_none());
        assert!(db.lookup(Eco::Pypi, "bad-pkg", Some("1.9")).is_none());
        assert!(db.lookup(Eco::Pypi, "ALL--bad", Some("1")).is_some());
        assert!(db.lookup(Eco::Npm, "weird", Some("0.0.1")).is_some(), "開始 0・上限なし");
        assert!(db.lookup(Eco::Npm, "nothing", Some("1.0.0")).is_none());
        assert!(db.has_name(Eco::Npm, "left-pad-x"));
        // 比べられない版は当たりに倒す
        assert!(db.lookup(Eco::Npm, "ranged", Some("not-a-version")).is_some());
    }

    #[test]
    fn rejects_broken_input() {
        assert!(MalDb::parse("").is_err());
        assert!(MalDb::parse("KMAL2\t1\t0\n").is_err());
        assert!(MalDb::parse("KMAL1\t1\t2\nnpm\ta\tMAL-1\t*\n").is_err(), "行数が合わない");
        // 知らないエコシステムの行は読み飛ばす（行数には数える）
        let db = MalDb::parse("KMAL1\t1\t2\nmaven\ta\tMAL-1\t*\nnpm\tb\tMAL-2\t*\n").unwrap();
        assert_eq!(db.len(), 1);
        assert!(db.lookup(Eco::Npm, "b", None).is_some());
        assert!(MalDb::parse("KMAL1\t1\t1\nnpm\ta\tMAL-1\n").is_err(), "列が足りない");
        assert!(MalDb::parse("KMAL1\t1\t1\nnpm\ta\tMAL-1\tr=SEMVER:0:x:1\n").is_err());
        assert!(MalDb::parse("KMAL1\t1\t1\nnpm\ta\u{7}\tMAL-1\t*\n").is_err(), "制御文字");
        assert!(MalDb::parse("KMAL1\t1\t9999999\n").is_err(), "行数の上限");
        // gzip
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
        gz.write_all(DB.as_bytes()).unwrap();
        assert_eq!(MalDb::from_bytes(&gz.finish().unwrap()).unwrap().len(), 6);
    }

    #[test]
    fn names_and_versions() {
        assert_eq!(normalize(Eco::Pypi, "Foo.Bar__baz"), "foo-bar-baz");
        assert_eq!(normalize(Eco::Npm, "@Scope/Name"), "@scope/name");
        let c = |a, b| cmp_version(Eco::Pypi, false, a, b);
        assert_eq!(c("1.0", "1.0.0"), Some(Equal));
        assert_eq!(c("1.0a1", "1.0"), Some(Less));
        assert_eq!(c("1.0rc1", "1.0b2"), Some(Greater));
        assert_eq!(c("1.0.post1", "1.0"), Some(Greater));
        assert_eq!(c("1.0.dev1", "1.0a1"), Some(Less));
        assert_eq!(c("1!0.1", "2.0"), Some(Greater), "エポック");
        assert_eq!(c("1.0+local", "1.0"), Some(Equal));
        assert_eq!(c("1.0-weird-x", "1.0"), None);
        assert_eq!(cmp_version(Eco::Npm, true, "1.0.0-beta.1", "1.0.0"), Some(Less));
    }

    #[test]
    fn signatures_both_algorithms() {
        // minisign 2 の既定（SLH-DSA）と、従来の Ed25519 の両方を受ける
        for alg in [minisign::KeyAlgorithm::SlhDsa, minisign::KeyAlgorithm::Ed25519] {
            let kp = minisign::KeyPair::generate_unencrypted_keypair(alg).unwrap();
            let sig = minisign::sign(Some(&kp.pk), &kp.sk, std::io::Cursor::new(DB.as_bytes()), None, None).unwrap();
            let db = verify_and_decode(DB.as_bytes(), &sig.to_string(), &kp.pk.to_base64()).unwrap();
            assert_eq!(db.len(), 6);
            assert!(verify_and_decode(DB.replace("MAL-1", "MAL-9").as_bytes(), &sig.to_string(), &kp.pk.to_base64())
                .is_err());
        }
        // 埋め込みの公開鍵が読める形であること
        assert!(minisign_verify::PublicKey::from_base64(DEFAULT_PUBKEY).is_ok());
    }

    /// 実データ（build_mal.py の出力）を読めるか。`KANMON_MAL_FILE=… cargo test -p kanmon-core real_data -- --ignored`
    #[test]
    #[ignore]
    fn real_data() {
        let p = std::env::var("KANMON_MAL_FILE").expect("KANMON_MAL_FILE");
        let t = std::time::Instant::now();
        let db = MalDb::from_bytes(&std::fs::read(p).unwrap()).unwrap();
        eprintln!("{} 件 {:?}", db.len(), t.elapsed());
        assert!(db.len() > 100_000);
    }

    #[test]
    fn other_ecosystems() {
        let db = MalDb::parse(
            "KMAL1\t1\t4\nrubygems\tevil-gem\tMAL-R\tv=1.0.0\ngo\tgithub.com/Evil/mod\tMAL-G\tr=SEMVER:1.2.0:f:1.3.0\ncrates\tevil-crate\tMAL-C\t*\npackagist\tevil/pkg\tMAL-P\tv=2.0.0\n",
        )
        .unwrap();
        assert_eq!(db.lookup(Eco::Rubygems, "Evil-Gem", Some("1.0.0")).unwrap().id, "MAL-R");
        assert!(db.lookup(Eco::Go, "github.com/Evil/mod", Some("v1.2.5")).is_some(), "Go は v 付きの SemVer");
        assert!(db.lookup(Eco::Go, "github.com/Evil/mod", Some("v1.3.0")).is_none());
        assert!(db.lookup(Eco::Go, "github.com/evil/mod", Some("v1.2.5")).is_none(), "Go のパスは大文字小文字を区別");
        assert!(db.lookup(Eco::Crates, "evil_crate", Some("0.1.0")).is_some(), "crates.io は _ と - を同じに扱う");
        assert!(db.lookup(Eco::Packagist, "Evil/Pkg", Some("2.0.0")).is_some());
        assert_eq!(Eco::parse("crates.io"), Some(Eco::Crates));
        assert_eq!(Eco::parse("gem"), Some(Eco::Rubygems));
    }
}
