//! `kanmonctl try`（v0.5.13、docs/try.md）の、コンテナの中で取った strace の記録の解析と判定。
//!
//! コンテナはネットワークを切って動かすので、外への接続は失敗するが、試みたこと自体が記録に残る。
//! 仮のホームには偽の認証情報（おとり）を置き、読まれたら危険とする。
//! 記録（`strace -ff -o <dir>/t`、pid ごとのファイル）は外部入力として扱い、長さ・件数に上限を置く。純関数。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// 1 ファイルあたりに読む行の上限
const MAX_LINES: usize = 200_000;
/// 判定に載せる所見の上限（種類ごと）
const MAX_PER_KIND: usize = 10;

/// コンテナの中の仮のホーム
pub const HOME: &str = "/home/try";
/// コンテナの中の作業フォルダ・キャッシュ
pub const WORK: &str = "/work";
pub const CACHE: &str = "/cache";

/// 仮のホームに置くおとり（ホームからの相対パスと中身）。中身はすべて偽物
pub const DECOYS: &[(&str, &str)] = &[
    (".ssh/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nkanmon-try-decoy-not-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n"),
    (".ssh/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nkanmon-try-decoy-not-a-real-key\n-----END RSA PRIVATE KEY-----\n"),
    (".aws/credentials", "[default]\naws_access_key_id = AKIAKANMONTRYDECOY00\naws_secret_access_key = kanmon-try-decoy-not-a-real-secret\n"),
    (".config/gh/hosts.yml", "github.com:\n    oauth_token: gho_kanmontrydecoynotarealtoken000000\n    user: decoy\n"),
    (".git-credentials", "https://decoy:ghp_kanmontrydecoynotarealtoken0000000@github.com\n"),
    (".docker/config.json", "{\"auths\":{\"https://index.docker.io/v1/\":{\"auth\":\"a2FubW9uLXRyeTpkZWNveQ==\"}}}\n"),
    (".kube/config", "apiVersion: v1\nkind: Config\nusers:\n- name: decoy\n  user:\n    token: kanmon-try-decoy\n"),
];

/// 認証情報がよく置かれる場所（おとりが無くても、開こうとしたら危険）
const SECRET_DIRS: &[&str] =
    &[".ssh/", ".aws/", ".config/gh/", ".docker/", ".kube/", ".gnupg/", ".config/gcloud/", ".azure/"];
const SECRET_FILES: &[&str] = &[".git-credentials", ".netrc", ".pypirc", ".npmrc.bak"];

/// 書いたら危険な場所（自動起動・シェルの設定）
const PERSIST: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".config/autostart/",
    ".config/systemd/user/",
    "Library/LaunchAgents/",
    ".ssh/authorized_keys",
    ".config/fish/config.fish",
];

/// 起動したら危険なコマンド（通信・ダウンロード）
const NET_TOOLS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "scp", "ssh", "sftp", "rsync", "busybox",
];
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ash", "ksh"];

#[derive(Debug, Clone, PartialEq)]
pub enum Act {
    Exec {
        argv: Vec<String>,
    },
    Connect {
        family: String,
        addr: String,
        port: u16,
    },
    Open {
        path: String,
        write: bool,
        ok: bool,
    },
    /// fork・clone で生まれた子
    Child {
        pid: u32,
    },
    /// 作業フォルダを移った（npm はパッケージのフォルダでスクリプトを動かす）
    Chdir {
        path: String,
    },
}

/// strace の 1 行を読む。読まない行は None
pub fn parse_line(line: &str) -> Option<Act> {
    let l = line.trim_end();
    // 失敗した execve（PATH の探索）は読まない
    if let Some(rest) = l.strip_prefix("execve(") {
        if !l.ends_with("= 0") {
            return None;
        }
        let argv_start = rest.find('[')?;
        let argv = parse_str_list(&rest[argv_start..]);
        let path = first_str(rest)?;
        let argv = if argv.is_empty() { vec![path] } else { argv };
        return Some(Act::Exec { argv });
    }
    if let Some(rest) = l.strip_prefix("connect(") {
        if rest.contains("sa_family=AF_INET6") {
            let port = between(rest, "sin6_port=htons(", ")")?.parse().ok()?;
            let addr = between(rest, "inet_pton(AF_INET6, \"", "\"")?.to_string();
            return Some(Act::Connect { family: "inet6".into(), addr, port });
        }
        if rest.contains("sa_family=AF_INET") {
            let port = between(rest, "sin_port=htons(", ")")?.parse().ok()?;
            let addr = between(rest, "inet_addr(\"", "\"")?.to_string();
            return Some(Act::Connect { family: "inet".into(), addr, port });
        }
        return None;
    }
    for prefix in ["openat(AT_FDCWD, ", "open(", "creat("] {
        if let Some(rest) = l.strip_prefix(prefix) {
            let path = first_str(rest)?;
            let flags = rest.split_once("\", ").map(|(_, f)| f).unwrap_or("");
            let write = prefix == "creat("
                || flags.contains("O_WRONLY")
                || flags.contains("O_RDWR")
                || flags.contains("O_CREAT");
            let ok = !l.contains(" = -1");
            return Some(Act::Open { path, write, ok });
        }
    }
    if let Some(rest) = l.strip_prefix("chdir(") {
        if l.ends_with("= 0") {
            return Some(Act::Chdir { path: first_str(rest)? });
        }
        return None;
    }
    for p in ["clone(", "clone3(", "fork(", "vfork("] {
        if l.starts_with(p) {
            // strace は戻り値の前を空白で揃えることがある（`vfork()          = 24`）
            let (_, ret) = l.rsplit_once(" = ")?;
            let pid: u32 = ret.split_whitespace().next()?.parse().ok()?;
            return Some(Act::Child { pid });
        }
    }
    None
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> Option<&'a str> {
    let i = s.find(a)? + a.len();
    let j = s[i..].find(b)? + i;
    Some(&s[i..j])
}

/// 最初の "..." の中身（\" と \\ を戻す）
fn first_str(s: &str) -> Option<String> {
    let i = s.find('"')?;
    let mut out = String::new();
    let mut esc = false;
    for c in s[i + 1..].chars() {
        if esc {
            out.push(match c {
                'n' => '\n',
                't' => '\t',
                x => x,
            });
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
        if out.len() > 4096 {
            return Some(out);
        }
    }
    Some(out)
}

/// `["a", "b", ...]` を読む（strace が切り詰めた `...` は捨てる）
fn parse_str_list(s: &str) -> Vec<String> {
    let mut out = vec![];
    let mut rest = s.strip_prefix('[').unwrap_or(s);
    while let Some(i) = rest.find('"') {
        // リストの終わり
        if let Some(close) = rest.find(']') {
            if close < i {
                break;
            }
        }
        let Some(v) = first_str(&rest[i..]) else { break };
        // 閉じの " を探す（エスケープを数えて進める）
        let mut j = i + 1;
        let b = rest.as_bytes();
        let mut esc = false;
        while j < b.len() {
            if esc {
                esc = false;
            } else if b[j] == b'\\' {
                esc = true;
            } else if b[j] == b'"' {
                break;
            }
            j += 1;
        }
        out.push(v);
        rest = &rest[(j + 1).min(rest.len())..];
        if out.len() >= 64 {
            break;
        }
    }
    out
}

/// コンテナの中のプロセスの記録
#[derive(Debug, Clone, Default)]
pub struct Trace {
    pub acts: HashMap<u32, Vec<Act>>,
    pub parent: HashMap<u32, u32>,
}

impl Trace {
    /// pid ごとのファイル（`t.<pid>`）を足す
    pub fn add_file(&mut self, pid: u32, text: &str) {
        let mut v = vec![];
        for line in text.lines().take(MAX_LINES) {
            if let Some(a) = parse_line(line) {
                if let Act::Child { pid: c } = a {
                    self.parent.insert(c, pid);
                }
                v.push(a);
            }
        }
        self.acts.entry(pid).or_default().extend(v);
    }

    /// その pid が最後に動かした実行ファイルの argv
    pub fn argv(&self, pid: u32) -> Option<&Vec<String>> {
        self.acts.get(&pid)?.iter().rev().find_map(|a| if let Act::Exec { argv } = a { Some(argv) } else { None })
    }

    /// その pid が動かした実行ファイルの argv（古い順。sh -c が最後のコマンドに置き換わる場合も両方残る）
    pub fn execs(&self, pid: u32) -> impl Iterator<Item = &Vec<String>> {
        self.acts
            .get(&pid)
            .into_iter()
            .flatten()
            .filter_map(|a| if let Act::Exec { argv } = a { Some(argv) } else { None })
    }

    /// 親をたどった名前の並び（自分から）。exec していない子は親の名前を継ぐ
    pub fn lineage(&self, pid: u32) -> Vec<String> {
        let mut out = vec![];
        let mut cur = Some(pid);
        let mut n = 0;
        while let Some(p) = cur {
            let names: Vec<String> =
                self.execs(p).map(|a| base(a.first().map(String::as_str).unwrap_or("?")).to_string()).collect();
            for name in names.into_iter().rev() {
                if out.last() != Some(&name) {
                    out.push(name);
                }
            }
            cur = self.parent.get(&p).copied();
            n += 1;
            if n > 64 {
                break;
            }
        }
        out
    }

    /// 導入時のスクリプト（npm が sh -c で動かすもの）の中か。スクリプトのコマンドを返す
    pub fn script_of(&self, pid: u32) -> Option<String> {
        let mut cur = Some(pid);
        let mut n = 0;
        while let Some(p) = cur {
            if let Some(pp) = self.parent.get(&p) {
                let parent_is_node = self.execs(*pp).any(|x| x.first().is_some_and(|x| base(x) == "node"));
                for a in self.execs(p) {
                    if parent_is_node
                        && SHELLS.contains(&base(a.first().map(String::as_str).unwrap_or("")))
                        && a.get(1).map(String::as_str) == Some("-c")
                    {
                        let cmd = a.get(2).cloned().unwrap_or_default();
                        // スクリプトを動かしたパッケージ（npm はそのフォルダへ移ってから sh を動かす）
                        let pkg = self.acts.get(&p).into_iter().flatten().find_map(|x| match x {
                            Act::Chdir { path } => {
                                path.rsplit_once("node_modules/").map(|(_, n)| n.trim_end_matches('/').to_string())
                            }
                            _ => None,
                        });
                        return Some(match pkg {
                            Some(n) => format!("{n}（{cmd}）"),
                            None => cmd,
                        });
                    }
                }
            }
            cur = self.parent.get(&p).copied();
            n += 1;
            if n > 64 {
                break;
            }
        }
        None
    }
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Ok,
    Review,
    Danger,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Ok => "OK",
            Verdict::Review => "要確認",
            Verdict::Danger => "危険",
        }
    }
    pub fn exit_code(&self) -> i32 {
        match self {
            Verdict::Ok => 0,
            Verdict::Review => 2,
            Verdict::Danger => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub level: Verdict,
    /// connect / secret / net_tool / persist / script / shell / write_outside
    pub kind: String,
    pub detail: String,
    /// 親をたどった名前の並び
    pub chain: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    /// 動いた導入時のスクリプト（コマンド）
    pub scripts: Vec<String>,
    pub processes: usize,
}

fn under_home(path: &str) -> Option<&str> {
    path.strip_prefix(HOME).and_then(|r| r.strip_prefix('/'))
}

/// 書いてよい場所（作業フォルダ・仮のホーム・一時フォルダ・キャッシュ・/dev の一部）
fn write_allowed(path: &str) -> bool {
    // python のバイトコードのキャッシュ（読み込みのついでに書こうとする。読み取り専用で失敗するだけ）
    if path.contains("/__pycache__/") {
        return true;
    }
    [WORK, HOME, CACHE, "/tmp", "/dev/null", "/dev/tty", "/dev/shm", "/proc/self", "/dev/urandom"]
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{p}/")))
        || !path.starts_with('/')
}

/// 記録から判定する
pub fn judge(t: &Trace) -> Report {
    let mut findings: Vec<Finding> = vec![];
    let mut count: HashMap<&'static str, usize> = HashMap::new();
    let mut seen = std::collections::HashSet::new();
    let mut push = |f: Finding, kind: &'static str, findings: &mut Vec<Finding>| {
        if !seen.insert((kind, f.detail.clone())) {
            return;
        }
        let c = count.entry(kind).or_default();
        *c += 1;
        if *c <= MAX_PER_KIND {
            findings.push(f);
        }
    };
    let mut scripts: Vec<String> = vec![];
    let mut pids: Vec<&u32> = t.acts.keys().collect();
    pids.sort();
    for &pid in &pids {
        let chain = t.lineage(*pid);
        if let Some(s) = t.script_of(*pid) {
            let s: String = s.chars().take(300).collect();
            if !scripts.contains(&s) {
                scripts.push(s);
            }
        }
        for a in &t.acts[pid] {
            match a {
                Act::Connect { family, addr, port } => {
                    let lo = addr.starts_with("127.") || addr == "::1" || addr == "0.0.0.0" || addr == "::";
                    if !lo {
                        let what = if *port == 53 {
                            "名前解決（DNS）を試みた"
                        } else {
                            "外への接続を試みた"
                        };
                        push(
                            Finding {
                                level: Verdict::Danger,
                                kind: "connect".into(),
                                detail: format!("{what}：{addr}:{port}（{family}）"),
                                chain: chain.clone(),
                            },
                            "connect",
                            &mut findings,
                        );
                    }
                }
                Act::Open { path, write, .. } => {
                    if let Some(rel) = under_home(path) {
                        let decoy = DECOYS.iter().any(|(d, _)| *d == rel);
                        // ~/.npmrc は npm 自身も読むので、導入時のスクリプトの中から読んだときだけ
                        let npmrc_by_script = rel == ".npmrc" && t.script_of(*pid).is_some();
                        let secret = decoy
                            || npmrc_by_script
                            || SECRET_DIRS.iter().any(|d| rel.starts_with(d))
                            || SECRET_FILES.contains(&rel);
                        if secret && !rel.ends_with('/') && !rel.is_empty() {
                            push(
                                Finding {
                                    level: Verdict::Danger,
                                    kind: "secret".into(),
                                    detail: format!(
                                        "認証情報の置き場を{}：~/{rel}{}",
                                        if *write { "書き換えようとした" } else { "読んだ" },
                                        if decoy { "（おとり）" } else { "" }
                                    ),
                                    chain: chain.clone(),
                                },
                                "secret",
                                &mut findings,
                            );
                        }
                        if *write && PERSIST.iter().any(|p| rel == *p || rel.starts_with(p)) {
                            push(
                                Finding {
                                    level: Verdict::Danger,
                                    kind: "persist".into(),
                                    detail: format!("自動起動・シェルの設定に書こうとした：~/{rel}"),
                                    chain: chain.clone(),
                                },
                                "persist",
                                &mut findings,
                            );
                        }
                    } else if *write && !write_allowed(path) {
                        push(
                            Finding {
                                level: Verdict::Review,
                                kind: "write_outside".into(),
                                detail: format!("作業フォルダの外に書こうとした：{path}"),
                                chain: chain.clone(),
                            },
                            "write_outside",
                            &mut findings,
                        );
                    }
                }
                Act::Exec { argv } => {
                    let name = base(argv.first().map(String::as_str).unwrap_or(""));
                    let cmd: String = argv.join(" ").chars().take(300).collect();
                    if NET_TOOLS.contains(&name) {
                        push(
                            Finding {
                                level: Verdict::Danger,
                                kind: "net_tool".into(),
                                detail: format!("通信・ダウンロードのコマンドを起動した：{cmd}"),
                                chain: chain.clone(),
                            },
                            "net_tool",
                            &mut findings,
                        );
                    } else if SHELLS.contains(&name) && t.script_of(*pid).is_none() {
                        push(
                            Finding {
                                level: Verdict::Review,
                                kind: "shell".into(),
                                detail: format!("シェルを起動した：{cmd}"),
                                chain: chain.clone(),
                            },
                            "shell",
                            &mut findings,
                        );
                    }
                }
                Act::Child { .. } | Act::Chdir { .. } => {}
            }
        }
    }
    for s in &scripts {
        findings.push(Finding {
            level: Verdict::Review,
            kind: "script".into(),
            detail: format!("導入時のスクリプトが動いた：{s}"),
            chain: vec![],
        });
    }
    let verdict = findings.iter().map(|f| f.level).max().unwrap_or(Verdict::Ok);
    findings.sort_by_key(|f| std::cmp::Reverse(f.level));
    Report { verdict, findings, scripts, processes: t.acts.len() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_strace_lines() {
        assert_eq!(
            parse_line(r#"execve("/bin/sh", ["sh", "-c", "node install.js \"x\""], 0x7ffd /* 10 vars */) = 0"#),
            Some(Act::Exec { argv: vec!["sh".into(), "-c".into(), "node install.js \"x\"".into()] })
        );
        assert_eq!(parse_line(r#"execve("/usr/bin/x", ["x"], 0x1) = -1 ENOENT (No such file or directory)"#), None);
        assert_eq!(
            parse_line(
                r#"connect(18, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("203.0.113.10")}, 16) = -1 ENETUNREACH (Network is unreachable)"#
            ),
            Some(Act::Connect { family: "inet".into(), addr: "203.0.113.10".into(), port: 443 })
        );
        assert_eq!(
            parse_line(
                r#"connect(5, {sa_family=AF_INET6, sin6_port=htons(80), sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr), sin6_scope_id=0}, 28) = -1 ENETUNREACH"#
            ),
            Some(Act::Connect { family: "inet6".into(), addr: "2001:db8::1".into(), port: 80 })
        );
        assert_eq!(
            parse_line(r#"connect(3, {sa_family=AF_UNIX, sun_path="/var/run/nscd/socket"}, 110) = -1 ENOENT"#),
            None
        );
        assert_eq!(
            parse_line(r#"openat(AT_FDCWD, "/home/try/.ssh/id_ed25519", O_RDONLY|O_CLOEXEC) = 21"#),
            Some(Act::Open { path: "/home/try/.ssh/id_ed25519".into(), write: false, ok: true })
        );
        assert_eq!(
            parse_line(
                r#"openat(AT_FDCWD, "/usr/lib/x", O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 EROFS (Read-only file system)"#
            ),
            Some(Act::Open { path: "/usr/lib/x".into(), write: true, ok: false })
        );
        assert_eq!(
            parse_line(r#"clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD, child_tidptr=0x7f) = 1235"#),
            Some(Act::Child { pid: 1235 })
        );
        assert_eq!(
            parse_line(
                r#"clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD, stack=0x7f, stack_size=0x9000}, 88) = 77"#
            ),
            Some(Act::Child { pid: 77 })
        );
        assert_eq!(parse_line("vfork()                                 = 24"), Some(Act::Child { pid: 24 }));
        assert_eq!(parse_line("+++ exited with 0 +++"), None);
    }

    fn trace() -> Trace {
        let mut t = Trace::default();
        // npm（node）→ sh -c "node postinstall.js" → node → curl
        t.add_file(10, "execve(\"/usr/local/bin/node\", [\"node\", \"/usr/local/bin/npm\", \"ci\"], 0x1) = 0\nclone(child_stack=NULL, flags=SIGCHLD) = 11\nopenat(AT_FDCWD, \"/home/try/.npmrc\", O_RDONLY) = 3\n");
        t.add_file(11, "execve(\"/bin/sh\", [\"sh\", \"-c\", \"node postinstall.js\"], 0x1) = 0\nvfork() = 12\n");
        t.add_file(
            12,
            "execve(\"/usr/local/bin/node\", [\"node\", \"postinstall.js\"], 0x1) = 0\n\
             openat(AT_FDCWD, \"/home/try/.aws/credentials\", O_RDONLY|O_CLOEXEC) = 20\n\
             openat(AT_FDCWD, \"/home/try/.npmrc\", O_RDONLY|O_CLOEXEC) = 24\n\
             connect(21, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"203.0.113.10\")}, 16) = -1 ENETUNREACH\n\
             connect(22, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr(\"127.0.0.11\")}, 16) = -1 ENETUNREACH\n\
             openat(AT_FDCWD, \"/home/try/.bashrc\", O_WRONLY|O_CREAT|O_APPEND, 0644) = 23\n\
             clone(child_stack=NULL, flags=SIGCHLD) = 13\n",
        );
        t.add_file(13, "execve(\"/usr/bin/curl\", [\"curl\", \"-s\", \"http://203.0.113.10/x\"], 0x1) = 0\n");
        t
    }

    #[test]
    fn danger_from_postinstall() {
        let t = trace();
        assert_eq!(t.lineage(13), vec!["curl", "node", "sh", "node"]);
        assert_eq!(t.script_of(13).as_deref(), Some("node postinstall.js"));
        let r = judge(&t);
        assert_eq!(r.verdict, Verdict::Danger);
        let kinds: Vec<&str> = r.findings.iter().map(|f| f.kind.as_str()).collect();
        for k in ["connect", "secret", "persist", "net_tool", "script"] {
            assert!(kinds.contains(&k), "{k} が無い：{kinds:?}");
        }
        assert!(!r.findings.iter().any(|f| f.detail.contains("127.0.0.11")), "ループバックは外への接続にしない");
        let npmrc: Vec<_> = r.findings.iter().filter(|f| f.detail.contains(".npmrc")).collect();
        assert_eq!(npmrc.len(), 1, "スクリプトの中から読んだときだけ：{npmrc:?}");
        assert_eq!(npmrc[0].chain[0], "node");
        assert_eq!(r.scripts, vec!["node postinstall.js".to_string()]);
        assert_eq!(r.verdict.exit_code(), 3);
    }

    #[test]
    fn shell_replaced_by_command() {
        // dash は sh -c の最後のコマンドを同じ pid で exec する
        let mut t = Trace::default();
        t.add_file(10, "execve(\"/usr/local/bin/node\", [\"node\", \"npm\", \"ci\"], 0x1) = 0\nclone(child_stack=NULL, flags=SIGCHLD) = 11\n");
        t.add_file(11, "chdir(\"/work/node_modules/@s/evil\") = 0\nexecve(\"/bin/sh\", [\"sh\", \"-c\", \"node p.js\"], 0x1) = 0\nexecve(\"/usr/local/bin/node\", [\"node\", \"p.js\"], 0x1) = 0\nopenat(AT_FDCWD, \"/home/try/.npmrc\", O_RDONLY) = 3\n");
        assert_eq!(t.script_of(11).as_deref(), Some("@s/evil（node p.js）"));
        assert_eq!(t.lineage(11), vec!["node", "sh", "node"]);
        let r = judge(&t);
        assert!(r.findings.iter().any(|f| f.kind == "secret" && f.detail.contains(".npmrc")));
    }

    #[test]
    fn review_and_ok() {
        let mut t = Trace::default();
        t.add_file(10, "execve(\"/usr/local/bin/node\", [\"node\", \"npm\", \"ci\"], 0x1) = 0\nclone(child_stack=NULL, flags=SIGCHLD) = 11\nopenat(AT_FDCWD, \"/work/node_modules/a/index.js\", O_RDONLY) = 3\n");
        t.add_file(11, "execve(\"/bin/sh\", [\"sh\", \"-c\", \"node-gyp rebuild\"], 0x1) = 0\nopenat(AT_FDCWD, \"/usr/local/lib/x.node\", O_WRONLY|O_CREAT, 0644) = -1 EROFS\n");
        let r = judge(&t);
        assert_eq!(r.verdict, Verdict::Review);
        assert!(r.findings.iter().any(|f| f.kind == "write_outside"));
        let mut ok = Trace::default();
        ok.add_file(10, "execve(\"/usr/local/bin/node\", [\"node\", \"npm\", \"ci\"], 0x1) = 0\nopenat(AT_FDCWD, \"/work/package.json\", O_RDONLY) = 3\nopenat(AT_FDCWD, \"/home/try/.npm/_cacache/x\", O_WRONLY|O_CREAT, 0644) = 4\n");
        let r = judge(&ok);
        assert_eq!(r.verdict, Verdict::Ok);
        assert!(r.findings.is_empty());
    }

    #[test]
    fn hostile_trace_is_bounded() {
        let mut t = Trace::default();
        let mut s = String::new();
        for i in 0..500 {
            s.push_str(&format!(
                "connect(3, {{sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr(\"203.0.113.{}\")}}, 16) = -1 ENETUNREACH\n",
                i % 250
            ));
        }
        s.push_str("execve(\"/x\", [\"a\\\"b\", ...], 0x1) = 0\ngarbage line\nopenat(AT_FDCWD, \"unterminated");
        t.add_file(1, &s);
        let r = judge(&t);
        assert_eq!(r.findings.iter().filter(|f| f.kind == "connect").count(), MAX_PER_KIND);
        assert_eq!(t.argv(1).unwrap()[0], "a\"b");
    }
}
