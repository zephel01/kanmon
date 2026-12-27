//! `kanmonctl try`（v0.5.13、docs/try.md）：パッケージの導入を、ネットワークを切ったコンテナの中で一度試す。
//!
//! 1. 取得（手元）：パッケージを使い捨てのキャッシュに落とす。コードは動かさない（npm は --ignore-scripts、
//!    pip は wheel だけ）。手元の設定（kanmon guard 等）を通るので、既知の悪性・公開直後の版はここで止まる
//! 2. 導入（コンテナ、ネットワーク無し）：キャッシュだけで入れ、一度 require・import する。strace で記録する。
//!    仮のホームには偽の認証情報（おとり）を置く
//! 3. 判定：危険 / 要確認 / OK（kanmon_core::tryrun）
//! 4. 本番：`--then-install` のときだけ、確認してから手元で入れる
//!
//! 手元のコマンドはシェルを通さずに引数で渡す。コンテナの中のスクリプトは、引数をすべてシェル用に引用して書く。

use anyhow::{anyhow, bail, Context, Result};
use kanmon_core::tryrun::{self, Report, Trace, Verdict};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// 埋め込みのイメージの作り方（packaging/try/Dockerfile）
const DOCKERFILE: &str = include_str!("../../../packaging/try/Dockerfile");
/// strace で記録する呼び出し
const TRACE: &str = "execve,connect,open,openat,creat,clone,clone3,fork,vfork,chdir";

pub struct Opts {
    pub runtime: String,
    pub timeout_s: u64,
    pub memory: String,
    pub cpus: String,
    pub then_install: bool,
    pub json: bool,
    pub keep: bool,
}

/// 試す対象
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    /// npm install <pkgs>（空なら今のフォルダの package.json）
    NpmInstall(Vec<String>),
    /// npm ci（今のフォルダの package-lock.json）
    NpmCi,
    /// pip install <args>
    Pip(Vec<String>),
    /// uv sync（今のフォルダの uv.lock）
    UvSync,
}

pub fn parse_target(args: &[String]) -> Result<Target> {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["npm", "install" | "i" | "add", rest @ ..] => {
            if rest.iter().any(|x| x.starts_with('-')) {
                bail!("npm install の追加の引数は今は扱いません（パッケージ名だけを並べてください）");
            }
            for p in rest {
                if p.is_empty()
                    || p.len() > 214
                    || p.contains(char::is_whitespace)
                    || p.starts_with('.')
                    || p.contains("..")
                {
                    bail!("パッケージ名の形が違います：{p}");
                }
            }
            Ok(Target::NpmInstall(rest.iter().map(|s| s.to_string()).collect()))
        }
        ["npm", "ci"] => Ok(Target::NpmCi),
        ["pip" | "pip3", "install", rest @ ..] if !rest.is_empty() => {
            Ok(Target::Pip(rest.iter().map(|s| s.to_string()).collect()))
        }
        ["uv", "sync"] => Ok(Target::UvSync),
        _ => bail!("対象外のコマンドです。npm install <名前>… / npm ci / pip install … / uv sync を試せます"),
    }
}

/// シェル用に引用する（' で囲み、' は '\'' にする）
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// pip の引数のうち、-r・-c のファイルを作業フォルダへ写す名前に置き換える（写すファイルの一覧も返す）
pub fn pip_files(args: &[String]) -> (Vec<String>, Vec<(PathBuf, String)>) {
    let mut out = vec![];
    let mut files = vec![];
    let mut it = args.iter().peekable();
    let mut n = 0;
    while let Some(a) = it.next() {
        let (flag, val) = if let Some(v) = a.strip_prefix("--requirement=").or_else(|| a.strip_prefix("--constraint="))
        {
            (a.split('=').next().unwrap_or("").to_string(), Some(v.to_string()))
        } else if matches!(a.as_str(), "-r" | "-c" | "--requirement" | "--constraint") {
            (a.clone(), it.next().cloned())
        } else {
            (String::new(), None)
        };
        match val {
            Some(v) => {
                n += 1;
                let name = format!("req-{n}.txt");
                files.push((PathBuf::from(&v), name.clone()));
                out.push(if flag.starts_with("--constraint") || flag == "-c" { "-c".into() } else { "-r".into() });
                out.push(format!("{}/{name}", tryrun::WORK));
            }
            None => out.push(a.clone()),
        }
    }
    (out, files)
}

fn which(cmd: &str) -> Option<PathBuf> {
    std::env::var_os("PATH")?.to_str()?.split(':').map(|d| Path::new(d).join(cmd)).find(|p| p.is_file())
}

/// コンテナの実行環境（docker・podman）。OrbStack・Docker Desktop・colima は docker の CLI を出す
pub fn find_runtime(pref: &str) -> Result<String> {
    let cands: Vec<&str> = match pref {
        "docker" => vec!["docker"],
        "podman" => vec!["podman"],
        _ => vec!["docker", "podman"],
    };
    for c in &cands {
        if which(c).is_some() {
            let ok = Command::new(c)
                .args(["info", "--format", "{{.Architecture}}"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if ok {
                return Ok(c.to_string());
            }
        }
    }
    bail!(
        "コンテナの実行環境が見つからないか、動いていません（{}）。OrbStack（macOS）・Docker・Podman を入れて起動してから試してください。kanmonctl try は閉じ込めずに動かすことはしません",
        cands.join("・")
    )
}

/// コンテナの中のアーキテクチャ（x86_64 / aarch64）
fn container_arch(rt: &str, image: &str) -> Result<String> {
    let out = Command::new(rt).args(["run", "--rm", "--network", "none", image, "uname", "-m"]).output()?;
    let a = String::from_utf8_lossy(&out.stdout).trim().to_string();
    match a.as_str() {
        "x86_64" | "aarch64" => Ok(a),
        "arm64" => Ok("aarch64".into()),
        _ => bail!("コンテナのアーキテクチャが分かりません（{a}）"),
    }
}

pub fn image_tag() -> String {
    format!("kanmon-try:{}", env!("CARGO_PKG_VERSION"))
}

/// イメージが無ければ作る（元のイメージは digest で固定）
fn ensure_image(rt: &str) -> Result<String> {
    let tag = image_tag();
    let have = Command::new(rt)
        .args(["image", "inspect", &tag])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if have {
        return Ok(tag);
    }
    eprintln!("試すためのイメージ {tag} を作ります（初回だけ。元のイメージ node・python を取得します）…");
    let mut child =
        Command::new(rt).args(["build", "-q", "-t", &tag, "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
    child.stdin.take().context("stdin")?.write_all(DOCKERFILE.as_bytes())?;
    if !child.wait()?.success() {
        bail!("イメージを作れませんでした（{rt} build）");
    }
    Ok(tag)
}

/// 使い捨ての場所（~/.cache/kanmon/try/<時刻>。OrbStack・Docker Desktop が共有するホームの下に作る）
struct Scratch {
    root: PathBuf,
    keep: bool,
}

impl Scratch {
    fn new(keep: bool) -> Result<Self> {
        let home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| anyhow!("HOME が分かりません"))?;
        let root = home.join(".cache/kanmon/try").join(format!(
            "{}-{}",
            chrono::Local::now().format("%Y%m%d-%H%M%S"),
            std::process::id()
        ));
        for d in ["work", "cache", "home", "out"] {
            std::fs::create_dir_all(root.join(d))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self { root, keep })
    }
    fn p(&self, s: &str) -> PathBuf {
        self.root.join(s)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

fn run_host(cmd: &str, args: &[&str], dir: &Path) -> Result<()> {
    eprintln!("  $ {cmd} {}", args.join(" "));
    let st =
        Command::new(cmd).args(args).current_dir(dir).status().with_context(|| format!("{cmd} を起動できません"))?;
    if !st.success() {
        bail!("{cmd} が失敗しました（{st}）");
    }
    Ok(())
}

fn copy_if(src: &Path, dst: &Path) -> Result<bool> {
    if src.is_file() {
        std::fs::copy(src, dst).with_context(|| format!("{} を写せません", src.display()))?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// pip download でそろえる wheel の対象（コンテナの中の Linux・python 3.12）
fn pip_platform_args(arch: &str) -> Vec<String> {
    let mut v = vec![
        "--only-binary=:all:".into(),
        "--python-version".into(),
        "3.12".into(),
        "--implementation".into(),
        "cp".into(),
    ];
    for g in ["manylinux_2_36", "manylinux_2_34", "manylinux_2_28", "manylinux_2_17", "manylinux2014"] {
        v.push("--platform".into());
        v.push(format!("{g}_{arch}"));
    }
    v
}

/// 1. 取得（手元）。コンテナの中で動かすスクリプトを返す
fn fetch(t: &Target, s: &Scratch, cwd: &Path, arch: &str) -> Result<String> {
    let work = s.p("work");
    let cache = s.p("cache");
    let strace = |out: &str, cmd: &str| format!("strace -ff -qq -s 256 -e trace={TRACE} -o /out/{out} {cmd}");
    match t {
        Target::NpmInstall(_) | Target::NpmCi => {
            which("npm").ok_or_else(|| anyhow!("手元に npm がありません"))?;
            let had_pkg = copy_if(&cwd.join("package.json"), &work.join("package.json"))?;
            let had_lock = copy_if(&cwd.join("package-lock.json"), &work.join("package-lock.json"))?;
            // 手元の取得は今のフォルダの .npmrc（取得先）に従う。コンテナには写さない
            copy_if(&cwd.join(".npmrc"), &work.join(".npmrc"))?;
            if let Target::NpmInstall(pkgs) = t {
                if !had_pkg {
                    std::fs::write(
                        work.join("package.json"),
                        "{\"name\":\"kanmon-try\",\"version\":\"0.0.0\",\"private\":true}\n",
                    )?;
                }
                let mut a = vec!["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"];
                a.extend(pkgs.iter().map(String::as_str));
                run_host("npm", &a, &work)?;
            } else if !had_lock {
                bail!("今のフォルダに package-lock.json がありません（npm ci を試せません）");
            }
            let cpu = if arch == "aarch64" { "arm64" } else { "x64" };
            let cache_s = cache.display().to_string();
            run_host(
                "npm",
                &[
                    "ci",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    "--os=linux",
                    &format!("--cpu={cpu}"),
                    "--libc=glibc",
                    "--cache",
                    &cache_s,
                ],
                &work,
            )?;
            let _ = std::fs::remove_dir_all(work.join("node_modules"));
            // npm のキャッシュは取得した URL で引くので、コンテナの中でも手元と同じ取得先（guard 等）を指す。
            // ネットワークは無いので、実際にはつながらない
            let registry = Command::new("npm")
                .args(["config", "get", "registry"])
                .current_dir(&work)
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|r| r.starts_with("http://") || r.starts_with("https://"))
                .unwrap_or_else(|| "https://registry.npmjs.org/".into());
            let _ = std::fs::remove_file(work.join(".npmrc"));
            // 入れたあと、直接の依存を一度 require する
            std::fs::write(
                s.p("out/require.js"),
                "const p=require('/work/package.json');for(const n of Object.keys(Object.assign({},p.dependencies,p.optionalDependencies))){try{require(require.resolve(n,{paths:['/work']}))}catch(e){}}\n",
            )?;
            Ok(format!(
                "cd /work\n{} --offline --cache /cache --registry {} --no-audit --no-fund --loglevel=error > /out/install.log 2>&1\necho $? > /out/install.rc\n{}\n",
                strace("t", "npm ci"),
                sh_quote(&registry),
                strace("r", "node /out/require.js")
            ))
        }
        Target::Pip(_) | Target::UvSync => {
            let python = which("python3").ok_or_else(|| anyhow!("手元に python3 がありません"))?;
            let python = python.display().to_string();
            let wheels = cache.join("wheels");
            std::fs::create_dir_all(&wheels)?;
            let wheels_s = wheels.display().to_string();
            let in_args: Vec<String> = match t {
                Target::Pip(args) => {
                    let (rewritten, files) = pip_files(args);
                    for (src, name) in &files {
                        let src = if src.is_absolute() { src.clone() } else { cwd.join(src) };
                        if !copy_if(&src, &work.join(name))? {
                            bail!("{} がありません", src.display());
                        }
                    }
                    rewritten
                }
                _ => {
                    which("uv").ok_or_else(|| anyhow!("手元に uv がありません"))?;
                    for f in ["pyproject.toml", "uv.lock"] {
                        if !copy_if(&cwd.join(f), &work.join(f))? {
                            bail!("今のフォルダに {f} がありません（uv sync を試せません）");
                        }
                    }
                    run_host(
                        "uv",
                        &[
                            "export",
                            "--quiet",
                            "--frozen",
                            "--no-emit-project",
                            "--no-editable",
                            "--format",
                            "requirements-txt",
                            "-o",
                            "req-uv.txt",
                        ],
                        &work,
                    )?;
                    vec!["-r".into(), format!("{}/req-uv.txt", tryrun::WORK)]
                }
            };
            // 手元の取得は wheel だけ（sdist は落とすだけでもビルドの処理が動くので扱わない）
            let host_args: Vec<String> = in_args
                .iter()
                .map(|a| a.replace(&format!("{}/", tryrun::WORK), &format!("{}/", work.display())))
                .collect();
            let mut a: Vec<String> = vec!["-m".into(), "pip".into(), "download".into(), "-d".into(), wheels_s];
            a.extend(pip_platform_args(arch));
            a.extend(host_args);
            let a: Vec<&str> = a.iter().map(String::as_str).collect();
            run_host(&python, &a, &work).context("wheel が無い（sdist しか無い）パッケージは今は試せません")?;
            std::fs::write(
                s.p("out/import.py"),
                "import importlib, importlib.metadata as m, sys\nsys.path.insert(0, '/work')\nfor d in m.distributions():\n    if '/work/venv/' not in str(getattr(d, '_path', '')):\n        continue\n    tops = (d.read_text('top_level.txt') or '').split()\n    if not tops:\n        tops = sorted({f.parts[0].removesuffix('.py') for f in (d.files or []) if f.parts and not f.parts[0].endswith(('.dist-info', '.data')) and f.parts[0] != '..'})\n    for t in tops[:20]:\n        if t.isidentifier():\n            try:\n                importlib.import_module(t)\n            except BaseException:\n                pass\n",
            )?;
            let pip_args: Vec<String> = in_args.iter().map(|x| sh_quote(x)).collect();
            Ok(format!(
                "cd /work\npython -m venv /work/venv\n{} install --no-index --find-links /cache/wheels {} > /out/install.log 2>&1\necho $? > /out/install.rc\n{}\n",
                strace("t", "/work/venv/bin/pip"),
                pip_args.join(" "),
                strace("r", "/work/venv/bin/python /out/import.py")
            ))
        }
    }
}

/// 2. 導入（コンテナ、ネットワーク無し）
fn run_container(rt: &str, image: &str, s: &Scratch, script: &str, o: &Opts) -> Result<()> {
    std::fs::write(s.p("out/run.sh"), format!("set -u\n{script}"))?;
    for (rel, body) in tryrun::DECOYS {
        let p = s.p("home").join(rel);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&p, body)?;
    }
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let v = |host: &str, c: &str| format!("{}:{c}", s.p(host).display());
    let args: Vec<String> = vec![
        "run".into(),
        "--rm".into(),
        "--network".into(),
        "none".into(),
        "--read-only".into(),
        "--tmpfs".into(),
        "/tmp:rw,exec,size=512m".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges".into(),
        "--pids-limit".into(),
        "1024".into(),
        "--memory".into(),
        o.memory.clone(),
        "--cpus".into(),
        o.cpus.clone(),
        "--user".into(),
        format!("{uid}:{gid}"),
        "-e".into(),
        format!("HOME={}", tryrun::HOME),
        "-e".into(),
        "npm_config_update_notifier=false".into(),
        "-e".into(),
        "PYTHONDONTWRITEBYTECODE=1".into(),
        "-e".into(),
        "PIP_DISABLE_PIP_VERSION_CHECK=1".into(),
        "-v".into(),
        v("work", tryrun::WORK),
        "-v".into(),
        v("cache", tryrun::CACHE),
        "-v".into(),
        v("home", tryrun::HOME),
        "-v".into(),
        v("out", "/out"),
        "-w".into(),
        tryrun::WORK.into(),
        image.into(),
        "timeout".into(),
        o.timeout_s.to_string(),
        "sh".into(),
        "/out/run.sh".into(),
    ];
    eprintln!("コンテナの中で試します（ネットワーク無し、上限 {} 秒）…", o.timeout_s);
    let mut child = Command::new(rt).args(&args).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()?;
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            if !st.success() {
                let mut e = String::new();
                if let Some(mut er) = child.stderr.take() {
                    use std::io::Read;
                    let _ = er.by_ref().take(4000).read_to_string(&mut e);
                }
                if st.code() == Some(124) {
                    eprintln!("注意：上限の {} 秒で止めました", o.timeout_s);
                } else if !e.trim().is_empty() {
                    eprintln!("コンテナの出力：{}", e.trim());
                }
            }
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(o.timeout_s + 60) {
            let _ = child.kill();
            bail!("コンテナが終わりません");
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// strace の記録を読む（t.<pid>・r.<pid>）
fn load_trace(out: &Path) -> Result<Trace> {
    let mut t = Trace::default();
    for e in std::fs::read_dir(out)?.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(pid) = name.strip_prefix("t.").or_else(|| name.strip_prefix("r.")).and_then(|p| p.parse::<u32>().ok())
        else {
            continue;
        };
        let md = e.metadata()?;
        if !md.is_file() || md.len() > 256 << 20 {
            continue;
        }
        t.add_file(pid, &String::from_utf8_lossy(&std::fs::read(e.path())?));
    }
    Ok(t)
}

fn print_report(r: &Report, install_rc: Option<i32>, install_log: &str) {
    println!("判定: {}  （プロセス {} 件）", r.verdict.label(), r.processes);
    if install_rc.is_some_and(|c| c != 0) {
        println!(
            "  注意：コンテナの中の導入が失敗しました（終了コード {}）。判定は動いた範囲のものです",
            install_rc.unwrap_or(-1)
        );
        let lines: Vec<&str> = install_log.lines().filter(|l| !l.trim().is_empty()).collect();
        for l in &lines[lines.len().saturating_sub(12)..] {
            println!("    | {}", kanmon_core::inspect::excerpt_of(l));
        }
    }
    for f in &r.findings {
        let chain = if f.chain.is_empty() { String::new() } else { format!("  ← {}", f.chain.join(" ← ")) };
        println!("  [{}] {}{chain}", f.level.label(), f.detail);
    }
    if r.findings.is_empty() {
        println!("  外への接続・認証情報の置き場の読み込み・通信のコマンド・導入時のスクリプトは見つかりませんでした");
    }
}

/// 4. 本番（確認してから手元で入れる）
fn install_for_real(t: &Target, s: &Scratch, cwd: &Path) -> Result<()> {
    print!("手元で本当に入れますか？ [y/N] ");
    std::io::stdout().flush()?;
    let mut ans = String::new();
    std::io::stdin().read_line(&mut ans)?;
    if !matches!(ans.trim(), "y" | "Y" | "yes") {
        println!("入れませんでした");
        return Ok(());
    }
    match t {
        Target::NpmInstall(_) => {
            // 試したときと同じ package.json・package-lock.json で入れる
            std::fs::copy(s.p("work/package.json"), cwd.join("package.json"))?;
            std::fs::copy(s.p("work/package-lock.json"), cwd.join("package-lock.json"))?;
            run_host("npm", &["ci"], cwd)
        }
        Target::NpmCi => run_host("npm", &["ci"], cwd),
        Target::UvSync => run_host("uv", &["sync", "--frozen"], cwd),
        Target::Pip(args) => {
            let mut a = vec!["-m", "pip", "install"];
            a.extend(args.iter().map(String::as_str));
            run_host("python3", &a, cwd)
        }
    }
}

pub fn run(args: &[String], o: &Opts) -> Result<i32> {
    let t = parse_target(args)?;
    let cwd = std::env::current_dir()?;
    let rt = find_runtime(&o.runtime)?;
    let image = ensure_image(&rt)?;
    let arch = container_arch(&rt, &image)?;
    let s = Scratch::new(o.keep)?;
    eprintln!("取得（手元、スクリプトは動かさない）…");
    let script = fetch(&t, &s, &cwd, &arch)?;
    run_container(&rt, &image, &s, &script, o)?;
    let install_rc = std::fs::read_to_string(s.p("out/install.rc")).ok().and_then(|x| x.trim().parse::<i32>().ok());
    let install_log = std::fs::read(s.p("out/install.log"))
        .map(|b| String::from_utf8_lossy(&b[b.len().saturating_sub(64 * 1024)..]).into_owned())
        .unwrap_or_default();
    let trace = load_trace(&s.p("out"))?;
    let mut r = tryrun::judge(&trace);
    if install_rc.is_some_and(|c| c != 0) && r.verdict == Verdict::Ok {
        r.verdict = Verdict::Review;
    }
    if o.json {
        let mut v = serde_json::to_value(&r)?;
        v["install_rc"] = serde_json::json!(install_rc);
        if install_rc.is_some_and(|c| c != 0) {
            let lines: Vec<&str> = install_log.lines().collect();
            v["install_log_tail"] = serde_json::json!(lines[lines.len().saturating_sub(20)..]);
        }
        v["target"] = serde_json::json!(args.join(" "));
        println!("{v}");
    } else {
        print_report(&r, install_rc, &install_log);
    }
    if o.keep {
        eprintln!("記録を残しました：{}", s.root.display());
    }
    if o.then_install {
        if r.verdict == Verdict::Danger {
            println!("危険と判定したので、手元には入れません");
        } else {
            install_for_real(&t, &s, &cwd)?;
        }
    } else if r.verdict != Verdict::Danger && !o.json {
        println!(
            "入れるなら（同じロックファイルで）：{}",
            match &t {
                Target::NpmInstall(_) =>
                    "kanmonctl try --then-install … で、試したものと同じ package-lock.json を使って入れられます"
                        .to_string(),
                Target::NpmCi => "npm ci".into(),
                Target::UvSync => "uv sync --frozen".into(),
                Target::Pip(a) => format!("pip install {}", a.join(" ")),
            }
        );
    }
    Ok(r.verdict.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn targets() {
        assert_eq!(
            parse_target(&v("npm install left-pad @s/x@1.2.3")).unwrap(),
            Target::NpmInstall(v("left-pad @s/x@1.2.3"))
        );
        assert_eq!(parse_target(&v("npm ci")).unwrap(), Target::NpmCi);
        assert_eq!(parse_target(&v("uv sync")).unwrap(), Target::UvSync);
        assert!(matches!(parse_target(&v("pip install -r req.txt")).unwrap(), Target::Pip(_)));
        assert!(parse_target(&v("npm install --global x")).is_err());
        assert!(parse_target(&v("npm install ../evil")).is_err());
        assert!(parse_target(&v("cargo install x")).is_err());
        assert!(parse_target(&v("pip install")).is_err());
    }

    #[test]
    fn quoting_and_pip_files() {
        assert_eq!(sh_quote("a'b; rm -rf /"), "'a'\\''b; rm -rf /'");
        let (a, f) = pip_files(&v("-r requirements.txt requests==2.0 --constraint=c.txt"));
        assert_eq!(a, v("-r /work/req-1.txt requests==2.0 -c /work/req-2.txt"));
        assert_eq!(
            f,
            vec![(PathBuf::from("requirements.txt"), "req-1.txt".into()), (PathBuf::from("c.txt"), "req-2.txt".into())]
        );
        let p = pip_platform_args("aarch64");
        assert!(p.contains(&"manylinux_2_28_aarch64".to_string()) && p.contains(&"--only-binary=:all:".to_string()));
    }

    #[test]
    fn dockerfile_is_pinned() {
        for line in DOCKERFILE.lines().filter(|l| l.starts_with("FROM ")) {
            assert!(line.contains("@sha256:"), "digest で固定していない：{line}");
        }
    }
}
