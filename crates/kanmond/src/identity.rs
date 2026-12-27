//! プロセス識別（設計書 §6）：署名／パッケージ／SHA-256、安定キー（proc_key）。
//! 結果は (dev, inode, mtime, size) でキャッシュする。

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct Identity {
    /// apple / app_store / developer_id / signed_other / invalid / adhoc / unsigned / package / unmanaged / unknown
    pub status: String,
    pub team_id: Option<String>,
    pub signing_id: Option<String>,
    pub package: Option<String>,
    pub sha256: Option<String>,
    pub file_age_s: Option<i64>,
    /// 署名の検証に失敗したとき、署名の後に変わったファイル（バンドルからの相対パス）
    pub changed_files: Vec<kanmon_core::event::ChangedFile>,
    /// changed_files の組の指紋
    pub changes_digest: Option<String>,
    /// 検証に失敗したときの codesign の終了コードと出力（kanmond.log に残す。イベントには入れない）
    pub verify_log: Option<String>,
}

const MAX_HASH_BYTES: u64 = 512 * 1024 * 1024;

pub fn sha256_file(path: &str) -> Option<String> {
    let mut f = std::fs::File::open(path).ok()?;
    if f.metadata().ok()?.len() > MAX_HASH_BYTES {
        return None;
    }
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex::encode(h.finalize()))
}

/// `codesign -dvvv` の出力（stderr）を解析
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_codesign(text: &str) -> Identity {
    let mut id = Identity::default();
    if text.contains("code object is not signed") {
        id.status = "unsigned".into();
        return id;
    }
    let mut authorities = vec![];
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("Identifier=") {
            id.signing_id = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("TeamIdentifier=") {
            let v = v.trim();
            if v != "not set" {
                id.team_id = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("Authority=") {
            authorities.push(v.trim().to_string());
        }
    }
    let adhoc = text.lines().any(|l| l.trim() == "Signature=adhoc") || text.contains("flags=0x2(adhoc)");
    id.status = if adhoc {
        "adhoc"
    } else if authorities.iter().any(|a| a == "Software Signing") {
        "apple"
    } else if authorities.iter().any(|a| a.starts_with("Apple Mac OS Application Signing")) {
        "app_store"
    } else if authorities.iter().any(|a| a.starts_with("Developer ID Application")) {
        "developer_id"
    } else if !authorities.is_empty() {
        "signed_other"
    } else {
        "unknown"
    }
    .into();
    id
}

/// `dpkg-query -S` の出力 `pkg:arch: /path` → `pkg`
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn parse_dpkg_s(text: &str) -> Option<String> {
    let line = text.lines().find(|l| !l.starts_with("diversion"))?;
    let (pkgs, _) = line.split_once(": ")?;
    Some(pkgs.split(',').next()?.trim().to_string())
}

#[cfg(target_os = "macos")]
fn platform_identity(path: &str) -> Identity {
    let out = Command::new("/usr/bin/codesign").args(["-dvvv", path]).output();
    let mut id = match out {
        Ok(o) => parse_codesign(&String::from_utf8_lossy(&o.stderr)),
        Err(_) => Identity { status: "unknown".into(), ..Default::default() },
    };
    // 署名済みなら改ざんの有無を検証（失敗＝invalid）。
    // OS が封印して検証している領域（SSV・Cryptex）は対象外：書き換えには SIP の無効化が必要で、
    // かつ Cryptex 内の Apple 純正バイナリは codesign --verify --strict が失敗することがある（誤検知）。
    if !matches!(id.status.as_str(), "unsigned" | "unknown") && !os_sealed_path(path) {
        let verify = |strict: bool| {
            let mut c = Command::new("/usr/bin/codesign");
            c.arg("--verify");
            if strict {
                c.arg("--strict");
            }
            c.arg(path).output().map(|o| o.status.success()).unwrap_or(false)
        };
        // --strict だけ失敗するもの（バンドル構造の細かい差）は改ざんとはみなさない
        if !verify(true) && !verify(false) {
            // 失敗の理由を、実行ファイルのパスと、その .app のパスの両方で取る。
            // 変わったのがコード以外のファイルだけなら、コードは改ざんされていない（v0.5.5）。
            // 設定のファイル（plist・json 等）はアプリの動きを変えうるので、画像・文字列より重く扱う
            let detail = |p: &str| {
                Command::new("/usr/bin/codesign")
                    .args(["--verify", "--verbose=2", p])
                    .output()
                    // 変わったファイルの行（file added: 等）は、実行環境によって stdout に出る（launchd から動かすと
                    // stderr には「a sealed resource is missing or invalid」だけが出た。2026-12 実機）。両方を合わせて読む
                    .map(|o| (o.status.code().unwrap_or(-1), verify_output(&o.stderr, &o.stdout)))
                    .unwrap_or((-1, String::new()))
            };
            let mut outs = vec![(path.to_string(), detail(path))];
            if let Some(app) = app_bundle_of(path) {
                let d = detail(&app);
                outs.push((app, d));
            }
            judge_verify_failure(&mut id, path, &outs);
        }
    }
    id
}

/// コード以外と見なすファイルの拡張子（実行されないもの）。スクリプトや拡張子の無いファイルは入れない
const DATA_EXTS: &[&str] = &[
    "strings",
    "stringsdict",
    "plist",
    "nib",
    "storyboardc",
    "car",
    "png",
    "jpg",
    "jpeg",
    "gif",
    "tiff",
    "icns",
    "svg",
    "pdf",
    "json",
    "xml",
    "txt",
    "rtf",
    "html",
    "css",
    "ttf",
    "otf",
    "mov",
    "mp3",
    "mp4",
    "wav",
    "caf",
    "aiff",
];

/// 検証に失敗したときの codesign の出力（パスごとの終了コードと出力）から、署名の状態・変わったファイル・
/// ログの行を決める（純関数。Linux でもテストする）
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn judge_verify_failure(id: &mut Identity, path: &str, outs: &[(String, (i32, String))]) {
    // どちらかでコード以外だけと分かれば、その方を採る（.app はバンドル全体を確かめる）
    let (class, d) = outs
        .iter()
        .map(|(_, (_, d))| (classify_change(d), d.as_str()))
        .min_by_key(|(c, _)| *c as u8)
        .unwrap_or((ChangeClass::Code, ""));
    // ad-hoc 署名（実質未署名）は、検証の結果で軽い状態に替えない（S2 の点を逃がさない）。変わったファイルは記録する
    if id.status != "adhoc" {
        id.status = match class {
            ChangeClass::Data => "resources_modified",
            ChangeClass::Config => "config_modified",
            ChangeClass::Code => "invalid",
        }
        .into();
    }
    id.changed_files = changed_files(d, bundle_root(path).as_deref());
    id.changes_digest = changes_digest(&id.changed_files);
    id.verify_log = Some(
        outs.iter()
            .map(|(p, (rc, d))| format!("codesign --verify {p} → 終了コード {rc}：{}", d.trim().replace('\n', " / ")))
            .collect::<Vec<_>>()
            .join(" ｜ ")
            .chars()
            .take(2000)
            .collect(),
    );
}

/// codesign --verify の stderr と stdout を合わせる（どちらに理由の行が出ても読めるように）
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn verify_output(stderr: &[u8], stdout: &[u8]) -> String {
    let mut s = String::from_utf8_lossy(stderr).into_owned();
    let out = String::from_utf8_lossy(stdout);
    if !out.trim().is_empty() {
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        s.push_str(&out);
    }
    s
}

/// アプリの動きを変えうる「設定」のデータ（実行はされないが読み込まれて動きが変わる）
const CONFIG_EXTS: &[&str] = &["plist", "json", "xml"];

/// 署名の後の変更の重さ。小さいほど軽い
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeClass {
    /// 画像・文字列等のデータだけ
    Data = 0,
    /// 設定のデータ（plist・json・xml）を含むが、コードは含まない
    Config = 1,
    /// コードを含む、または理由が読めない
    Code = 2,
}

/// `file modified: ` 等の行から（種類, 絶対パス）を取り出す
fn change_lines(stderr: &str) -> Vec<(&'static str, &str)> {
    stderr
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            [("modified", "file modified: "), ("added", "file added: "), ("missing", "file missing: ")]
                .iter()
                .find_map(|(k, p)| l.strip_prefix(p).map(|f| (*k, f)))
        })
        .collect()
}

/// `codesign --verify --verbose=2` の失敗の出力から、変更の重さを決める。
/// `Contents/Resources/` の下の、実行されないデータのファイルの変更・追加・欠落だけなら Data か Config
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn classify_change(stderr: &str) -> ChangeClass {
    if !stderr.contains("a sealed resource is missing or invalid") {
        return ChangeClass::Code;
    }
    let files = change_lines(stderr);
    if files.is_empty() {
        return ChangeClass::Code;
    }
    let mut config = false;
    for (_, f) in &files {
        let ext = f.rsplit_once('.').map(|x| x.1.to_ascii_lowercase()).unwrap_or_default();
        let data = f.contains(".app/Contents/Resources/")
            && DATA_EXTS.contains(&ext.as_str())
            && !f.contains(".framework/")
            && !f.contains(".bundle/");
        if !data {
            return ChangeClass::Code;
        }
        config |= CONFIG_EXTS.contains(&ext.as_str());
    }
    if config {
        ChangeClass::Config
    } else {
        ChangeClass::Data
    }
}

/// `/X.app/Contents/MacOS/X` → `/X.app`（アプリの実行ファイルでなければ None）
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn app_bundle_of(path: &str) -> Option<String> {
    let i = path.find(".app/Contents/MacOS/")?;
    Some(path[..i + 4].to_string())
}

/// 変わったファイルのパスを相対にする基準（`/X.app/`）
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn bundle_root(path: &str) -> Option<String> {
    app_bundle_of(path).map(|a| format!("{a}/"))
}

const MAX_CHANGED: usize = 50;
const MAX_CHANGED_HASH_BYTES: u64 = 16 * 1024 * 1024;

/// 変わったファイルの一覧（最大 50 件）。追加・変更は SHA-256 も取る（16MiB まで）
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn changed_files(stderr: &str, root: Option<&str>) -> Vec<kanmon_core::event::ChangedFile> {
    let mut v: Vec<_> = change_lines(stderr)
        .into_iter()
        .take(MAX_CHANGED)
        .map(|(k, f)| {
            let sha256 = (k != "missing")
                .then(|| std::fs::metadata(f).ok().filter(|m| m.is_file() && m.len() <= MAX_CHANGED_HASH_BYTES))
                .flatten()
                .and_then(|_| sha256_file(f));
            let rel = root.and_then(|r| f.strip_prefix(r)).unwrap_or(f);
            kanmon_core::event::ChangedFile { path: rel.to_string(), change: k.to_string(), sha256 }
        })
        .collect();
    v.sort_by(|a, b| a.path.cmp(&b.path));
    v
}

/// 変わったファイルの組の指紋。空なら None
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn changes_digest(files: &[kanmon_core::event::ChangedFile]) -> Option<String> {
    if files.is_empty() {
        return None;
    }
    let mut h = Sha256::new();
    for f in files {
        h.update(f.path.as_bytes());
        h.update(b"\t");
        h.update(f.change.as_bytes());
        h.update(b"\t");
        h.update(f.sha256.as_deref().unwrap_or("-").as_bytes());
        h.update(b"\n");
    }
    Some(hex::encode(h.finalize()))
}

/// macOS が封印・検証している読み取り専用の領域（Signed System Volume・Cryptex）
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn os_sealed_path(path: &str) -> bool {
    ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/"]
        .iter()
        .any(|p| path.starts_with(p))
}

#[cfg(target_os = "linux")]
fn platform_identity(path: &str) -> Identity {
    let mut candidates = vec![path.to_string()];
    // usr-merge：/usr/bin/x が /bin/x として登録されている場合がある
    if let Some(rest) = path.strip_prefix("/usr") {
        candidates.push(rest.to_string());
    } else {
        candidates.push(format!("/usr{path}"));
    }
    for c in candidates {
        if let Ok(o) = Command::new("dpkg-query").args(["-S", &c]).output() {
            if o.status.success() {
                if let Some(p) = parse_dpkg_s(&String::from_utf8_lossy(&o.stdout)) {
                    return Identity { status: "package".into(), package: Some(p), ..Default::default() };
                }
            }
        }
        if let Ok(o) = Command::new("rpm").args(["-qf", "--qf", "%{NAME}", &c]).output() {
            if o.status.success() {
                let p = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if !p.is_empty() {
                    return Identity { status: "package".into(), package: Some(p), ..Default::default() };
                }
            }
        }
    }
    Identity { status: "unmanaged".into(), ..Default::default() }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_identity(_path: &str) -> Identity {
    Identity { status: "unknown".into(), ..Default::default() }
}

#[derive(Default)]
pub struct IdCache {
    /// 値は（識別、調べた時刻）
    map: HashMap<(u64, u64, i64, u64), (Identity, i64)>,
}

/// 署名の検証に失敗したものは、実行ファイルが同じでもバンドルの中が変わりうるので、この秒数で調べ直す
const RECHECK_FAILED_S: i64 = 600;

impl IdCache {
    /// `read_path`：ハッシュ計算に使うパス（Linux は /proc/<pid>/exe で削除済みでも読める）
    /// `display_path`：署名・パッケージ照会に使う実パス
    pub fn identify(&mut self, read_path: &str, display_path: &str, deleted: bool) -> Identity {
        use std::os::unix::fs::MetadataExt;
        let Ok(md) = std::fs::metadata(read_path) else {
            return Identity { status: "unknown".into(), ..Default::default() };
        };
        let key = (md.dev(), md.ino(), md.mtime(), md.size());
        let now = chrono::Utc::now().timestamp();
        if let Some((id, at)) = self.map.get(&key) {
            let failed = id.changes_digest.is_some()
                || matches!(id.status.as_str(), "invalid" | "resources_modified" | "config_modified");
            if !(failed && now - at >= RECHECK_FAILED_S) {
                let mut id = id.clone();
                id.file_age_s = Some(now - md.mtime());
                return id;
            }
        }
        let mut id = if deleted {
            Identity { status: "unmanaged".into(), ..Default::default() }
        } else {
            platform_identity(display_path)
        };
        id.sha256 = sha256_file(read_path);
        id.file_age_s = Some(now - md.mtime());
        if self.map.len() > 20_000 {
            self.map.clear();
        }
        self.map.insert(key, (id.clone(), now));
        id
    }
}

/// インタプリタ判定。`names` は設定の interpreters。戻り値はスクリプト（無ければ None）
pub fn interpreter_script(exe_name: &str, args: &[String], names: &[String]) -> Option<Option<String>> {
    let base = exe_name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let is_interp = names.iter().any(|n| n == exe_name || n == base);
    if !is_interp {
        return None;
    }
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "-c" || a == "-e" || a == "--eval" || a == "-m" {
            return Some(Some(match a.as_str() {
                "-m" => format!("module:{}", it.next().cloned().unwrap_or_default()),
                _ => "<inline>".to_string(),
            }));
        }
        if a == "-" {
            return Some(Some("<stdin>".to_string()));
        }
        if a.starts_with('-') {
            continue;
        }
        return Some(Some(a.clone()));
    }
    Some(None)
}

/// 安定識別キー
pub fn proc_key(id: &Identity, exe: Option<&str>, script: Option<&str>) -> String {
    let base = match (id.status.as_str(), &id.signing_id, &id.package, &id.sha256) {
        ("apple" | "app_store" | "developer_id" | "signed_other", Some(sid), _, _) => {
            format!("sig:{}:{}", id.team_id.as_deref().unwrap_or("apple"), sid)
        }
        ("package", _, Some(p), _) => format!("pkg:{}:{}", p, exe.unwrap_or("?")),
        (_, _, _, Some(h)) => format!("sha256:{h}"),
        _ => format!("path:{}", exe.unwrap_or("?")),
    };
    match script {
        Some(s) => format!("{base}|script:{s}"),
        None => base,
    }
}

/// kanmon 自身の kanmonctl として扱う場所（導入スクリプトと deb/rpm が入れる所）
pub const OWN_VIEWER_PATHS: [&str; 2] = ["/usr/local/bin/kanmonctl", "/usr/bin/kanmonctl"];

/// 決まった場所の kanmonctl で、ファイルも置き場所も root だけが書き換えられるか（v0.5.8）。
/// 利用者が書ける所なら、別のものに差し替えられるので kanmon 自身とはみなさない
pub fn is_own_viewer_binary(exe: &str) -> bool {
    if !OWN_VIEWER_PATHS.contains(&exe) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path = std::path::Path::new(exe);
        let (Ok(f), Some(Ok(d))) = (std::fs::symlink_metadata(path), path.parent().map(std::fs::metadata)) else {
            return false;
        };
        f.file_type().is_file() && root_only_writable(f.uid(), f.mode()) && root_only_writable(d.uid(), d.mode())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// kanmon guard（v0.5.10）として扱う場所（導入スクリプトと deb/rpm が入れる所）
pub const OWN_GUARD_PATHS: [&str; 2] = ["/usr/local/sbin/kanmon-guard", "/usr/sbin/kanmon-guard"];

/// 決まった場所の kanmon-guard で、ファイルも置き場所も root だけが書き換えられるか（v0.5.10）
pub fn is_own_guard_binary(exe: &str) -> bool {
    if !OWN_GUARD_PATHS.contains(&exe) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let path = std::path::Path::new(exe);
        let (Ok(f), Some(Ok(d))) = (std::fs::symlink_metadata(path), path.parent().map(std::fs::metadata)) else {
            return false;
        };
        f.file_type().is_file() && root_only_writable(f.uid(), f.mode()) && root_only_writable(d.uid(), d.mode())
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// 持ち主が root で、グループとその他に書き込みが無い
pub fn root_only_writable(uid: u32, mode: u32) -> bool {
    uid == 0 && mode & 0o022 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codesign_variants() {
        let apple = "Executable=/usr/bin/curl\nIdentifier=com.apple.curl\nFormat=Mach-O universal\nCodeDirectory v=20400 size=1 flags=0x0(none)\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\nAuthority=Apple Root CA\nTeamIdentifier=not set\n";
        let i = parse_codesign(apple);
        assert_eq!((i.status.as_str(), i.signing_id.as_deref(), i.team_id), ("apple", Some("com.apple.curl"), None));
        let dev = "Identifier=com.microsoft.VSCode\nAuthority=Developer ID Application: Microsoft Corporation (UBF8T346G9)\nAuthority=Developer ID Certification Authority\nTeamIdentifier=UBF8T346G9\n";
        let i = parse_codesign(dev);
        assert_eq!((i.status.as_str(), i.team_id.as_deref()), ("developer_id", Some("UBF8T346G9")));
        let adhoc = "Identifier=updater\nCodeDirectory v=20400 size=200 flags=0x20002(adhoc,linker-signed)\nSignature=adhoc\nTeamIdentifier=not set\n";
        assert_eq!(parse_codesign(adhoc).status, "adhoc");
        assert_eq!(parse_codesign("/tmp/x: code object is not signed at all\n").status, "unsigned");
    }

    #[test]
    fn sealed_paths() {
        assert!(os_sealed_path("/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/x"));
        assert!(os_sealed_path("/usr/libexec/nsurlsessiond"));
        assert!(!os_sealed_path("/usr/local/bin/x"));
        assert!(!os_sealed_path("/Applications/Foo.app/Contents/MacOS/Foo"));
        assert!(!os_sealed_path("/private/tmp/x"));
    }

    #[test]
    fn dpkg() {
        assert_eq!(parse_dpkg_s("curl: /usr/bin/curl\n").as_deref(), Some("curl"));
        assert_eq!(parse_dpkg_s("libc6:arm64: /usr/lib/x\n").as_deref(), Some("libc6:arm64"));
    }

    #[test]
    fn interpreters() {
        let names: Vec<String> = ["python", "node", "bash"].iter().map(|s| s.to_string()).collect();
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            interpreter_script("python3.12", &a(&["python3", "-u", "/tmp/x.py"]), &names),
            Some(Some("/tmp/x.py".into()))
        );
        assert_eq!(interpreter_script("bash", &a(&["bash", "-c", "curl x"]), &names), Some(Some("<inline>".into())));
        assert_eq!(
            interpreter_script("python3", &a(&["python3", "-m", "http.server"]), &names),
            Some(Some("module:http.server".into()))
        );
        assert_eq!(interpreter_script("curl", &a(&["curl"]), &names), None);
        assert_eq!(
            interpreter_script("python3", &a(&["python3", "-", "/tmp/out"]), &names),
            Some(Some("<stdin>".into()))
        );
    }

    #[test]
    fn keys() {
        let i = Identity { status: "unmanaged".into(), sha256: Some("ab".into()), ..Default::default() };
        assert_eq!(proc_key(&i, Some("/tmp/x"), None), "sha256:ab");
        let p = Identity { status: "package".into(), package: Some("curl".into()), ..Default::default() };
        assert_eq!(proc_key(&p, Some("/usr/bin/curl"), Some("s")), "pkg:curl:/usr/bin/curl|script:s");
    }

    #[test]
    fn resources_only() {
        let ws = "/Applications/X.app: a sealed resource is missing or invalid
file modified: /Applications/X.app/Contents/Resources/ja.lproj/InfoPlist.strings
file modified: /Applications/X.app/Contents/Resources/en.lproj/InfoPlist.strings
";
        assert_ne!(classify_change(ws), ChangeClass::Code);
        // コード（dylib・スクリプト・拡張子なし・MacOS の下）が混ざれば偽
        for bad in [
            "file modified: /Applications/X.app/Contents/MacOS/X",
            "file modified: /Applications/X.app/Contents/Resources/helper.dylib",
            "file added: /Applications/X.app/Contents/Resources/run.sh",
            "file modified: /Applications/X.app/Contents/Resources/tool",
            "file modified: /Applications/X.app/Contents/Frameworks/Y.framework/Resources/Info.plist",
        ] {
            assert_eq!(classify_change(&format!("{ws}{bad}\n")), ChangeClass::Code, "{bad}");
        }
        assert_eq!(classify_change("/Applications/X.app: code object is not signed at all"), ChangeClass::Code);
        assert_eq!(
            classify_change("/Applications/X.app: a sealed resource is missing or invalid\n"),
            ChangeClass::Code
        );
    }

    #[test]
    fn classify_and_judge() {
        // 実機（ATOK）：ヘルプの中に画像が後から足された。実行ファイルのパスで検証した出力
        let atok = "/Library/Input Methods/ATOK36.app/Contents/MacOS/ATOK36: a sealed resource is missing or invalid
file added: /Library/Input Methods/ATOK36.app/Contents/Resources/ATOK.help/Contents/Resources/Japanese.lproj/gfx/m_sync_update.gif
file added: /Library/Input Methods/ATOK36.app/Contents/Resources/ATOK.help/Contents/Resources/Japanese.lproj/gfx/m_sync_normal.gif
";
        assert_eq!(classify_change(atok), ChangeClass::Data);
        let cfg = "/Applications/X.app: a sealed resource is missing or invalid
file modified: /Applications/X.app/Contents/Resources/settings.json
file modified: /Applications/X.app/Contents/Resources/ja.lproj/Localizable.strings
";
        assert_eq!(classify_change(cfg), ChangeClass::Config);
        assert_eq!(
            classify_change("/Applications/X.app: invalid signature (code or signature have been modified)"),
            ChangeClass::Code
        );

        let exe = "/Library/Input Methods/ATOK36.app/Contents/MacOS/ATOK36";
        assert_eq!(app_bundle_of(exe).as_deref(), Some("/Library/Input Methods/ATOK36.app"));
        assert_eq!(app_bundle_of("/usr/local/bin/x"), None);

        // 実行ファイルのパスの出力が読めなくても、.app の出力でデータだけと分かればそちらを採る
        let mut id = Identity::default();
        let outs = vec![
            (exe.to_string(), (1, "something unexpected".to_string())),
            ("/Library/Input Methods/ATOK36.app".to_string(), (1, atok.to_string())),
        ];
        judge_verify_failure(&mut id, exe, &outs);
        assert_eq!(id.status, "resources_modified");
        assert_eq!(id.changed_files.len(), 2);
        assert_eq!(
            id.changed_files[0].path,
            "Contents/Resources/ATOK.help/Contents/Resources/Japanese.lproj/gfx/m_sync_normal.gif"
        );
        assert_eq!(id.changed_files[0].change, "added");
        let d1 = id.changes_digest.clone().unwrap();
        let log = id.verify_log.clone().unwrap();
        assert!(log.contains("終了コード 1") && log.contains("m_sync_update.gif") && !log.contains('\n'));

        // 同じ組なら指紋は同じ、1 件増えれば変わる
        let mut id2 = Identity::default();
        judge_verify_failure(&mut id2, exe, &[(exe.to_string(), (1, atok.to_string()))]);
        assert_eq!(id2.changes_digest.as_deref(), Some(d1.as_str()));
        let more = format!("{atok}file added: /Library/Input Methods/ATOK36.app/Contents/Resources/x.plist\n");
        judge_verify_failure(&mut id2, exe, &[(exe.to_string(), (1, more))]);
        assert_eq!(id2.status, "config_modified");
        assert_ne!(id2.changes_digest.as_deref(), Some(d1.as_str()));

        // コードが混ざれば invalid（.app の側も同じなら）
        let code = format!("{atok}file modified: /Library/Input Methods/ATOK36.app/Contents/MacOS/ATOK36\n");
        let mut id3 = Identity::default();
        judge_verify_failure(
            &mut id3,
            exe,
            &[(exe.to_string(), (1, code.clone())), ("/Library/Input Methods/ATOK36.app".into(), (1, code))],
        );
        assert_eq!(id3.status, "invalid");
        assert_eq!(id3.changed_files.len(), 3);

        // 理由の行が stdout に出た場合（launchd から動かした kanmond の実機）も、合わせて読めばデータだけと分かる
        let (first, rest) = atok.split_once('\n').unwrap();
        let joined = verify_output(format!("{first}\n").as_bytes(), rest.as_bytes());
        assert_eq!(classify_change(&joined), ChangeClass::Data);
        assert_eq!(classify_change(&verify_output(first.as_bytes(), b"")), ChangeClass::Code);

        // ad-hoc 署名は、データだけの変更でも adhoc のまま（変わったファイルは記録する）
        let mut id4 = Identity { status: "adhoc".into(), ..Default::default() };
        judge_verify_failure(&mut id4, exe, &[(exe.to_string(), (1, atok.to_string()))]);
        assert_eq!(id4.status, "adhoc");
        assert_eq!(id4.changed_files.len(), 2);
    }

    #[test]
    fn own_viewer_needs_fixed_path_and_root_only_write() {
        assert!(root_only_writable(0, 0o100755));
        assert!(!root_only_writable(501, 0o100755), "利用者が持つファイル");
        assert!(!root_only_writable(0, 0o100775), "グループが書ける");
        assert!(!root_only_writable(0, 0o040777), "誰でも書ける置き場所");
        assert!(!is_own_viewer_binary("/tmp/kanmonctl"), "決まった場所以外");
        assert!(!is_own_viewer_binary("/home/x/kanmon/target/release/kanmonctl"));
    }
}
