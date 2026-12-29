//! レジストリ（PyPI・npm）からの取得。kanmonctl inspect（v0.5.0〜）と kanmon-guard（v0.5.10〜）が共有する。
//!
//! - https のみ。許可するホストは pypi.org・files.pythonhosted.org・registry.npmjs.org・rubygems.org だけ。
//!   リダイレクトは自分で判定し、許可リストの外へは行かない
//! - TLS の検証は外さない。同梱のルート証明書に加え、OS に入っている証明書（社内の TLS 検査の証明書等。
//!   `SSL_CERT_FILE` も効く）も信頼する
//! - 環境変数の代理（`HTTPS_PROXY` 等）は使う（社内の代理を通るため）。代理を通っても TLS は上流と結ぶ
//! - 応答の大きさに上限を置く。上限を超えたら途中で打ち切ってエラーにする

use anyhow::{anyhow, bail, Result};
use std::io::{Read, Write};
use std::time::Duration;

pub const ALLOWED_HOSTS: &[&str] = &["pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "rubygems.org"];

/// そのまま中継した応答（RubyGems の `/versions` 等。v0.5.19）
#[derive(Debug, Default)]
pub struct Relayed {
    pub status: u16,
    /// 中継してよい応答の見出し（小文字の名前）だけ
    pub headers: Vec<(String, String)>,
}

/// 中継で上流へ渡してよい要求の見出し（範囲の取得と、変わっていなければ 304 のため）
pub const RELAY_REQ_HEADERS: &[&str] = &["range", "if-none-match", "if-modified-since", "if-range"];
/// 中継で利用者へ返してよい応答の見出し
pub const RELAY_RESP_HEADERS: &[&str] =
    &["content-range", "accept-ranges", "etag", "last-modified", "repr-digest", "content-type"];

/// 上流が 2xx・3xx 以外を返した（404 等を呼び出し側で見分けるため）
#[derive(Debug)]
pub struct StatusError {
    pub code: u16,
    pub url: String,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}: {}", self.code, self.url)
    }
}

impl std::error::Error for StatusError {}

/// エラーが上流の HTTP の状態（404 等）なら、その番号
pub fn status_of(e: &anyhow::Error) -> Option<u16> {
    e.downcast_ref::<StatusError>().map(|s| s.code)
}

/// 取得口。テストではメモリ上の偽物に差し替える
pub trait Fetcher: Send + Sync {
    fn get(&self, url: &str, max: u64) -> Result<Vec<u8>>;

    /// `Accept` を指定して取る（PyPI の JSON の索引等）。既定は `get`
    fn get_accept(&self, url: &str, _accept: &str, max: u64) -> Result<Vec<u8>> {
        self.get(url, max)
    }

    /// 取ったものを書き出す（大きいアーカイブをメモリに持たないため）。書いたバイト数を返す
    fn get_to(&self, url: &str, max: u64, out: &mut dyn Write) -> Result<u64> {
        let d = self.get(url, max)?;
        out.write_all(&d)?;
        Ok(d.len() as u64)
    }

    /// そのまま中継する（GET か HEAD。`req` は `RELAY_REQ_HEADERS` のものだけ渡す。リダイレクトはたどらない）。
    /// 206・304・416 等もエラーにせず、状態番号と許した見出しを返す。本文は `out` に書く（HEAD は書かない）
    fn relay(
        &self,
        _url: &str,
        _head: bool,
        _req: &[(&str, &str)],
        _max: u64,
        _out: &mut dyn Write,
    ) -> Result<Relayed> {
        bail!("中継は使えません")
    }

    /// POST（npm audit の問い合わせの中継）。状態番号と本文を返す
    fn post(&self, _url: &str, _content_type: &str, _body: &[u8], _max: u64) -> Result<(u16, Vec<u8>)> {
        bail!("POST は使えません")
    }
}

/// URL が https で、許可したホスト（ポート指定・利用者情報なし）か
pub fn allowed_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    !host.contains('@') && !host.contains(':') && ALLOWED_HOSTS.contains(&host.to_ascii_lowercase().as_str())
}

/// TLS の設定。検証そのものは外さない
fn tls_config() -> std::sync::Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS の既定の版")
        .with_root_certificates(roots)
        .with_no_client_auth();
    std::sync::Arc::new(cfg)
}

pub struct HttpFetcher {
    agent: ureq::Agent,
}

impl Default for HttpFetcher {
    fn default() -> Self {
        Self::new(concat!("kanmon/", env!("CARGO_PKG_VERSION")))
    }
}

impl HttpFetcher {
    /// `user_agent` は取得元の名乗り（`kanmonctl/0.5.10 (inspect)` 等）
    pub fn new(user_agent: &str) -> Self {
        let agent = ureq::AgentBuilder::new()
            .tls_config(tls_config())
            .https_only(true)
            .try_proxy_from_env(true)
            .redirects(0)
            .timeout_connect(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .user_agent(user_agent)
            .build();
        Self { agent }
    }

    /// リダイレクトを許可リストの中だけたどり、最後の応答を返す
    fn open(&self, url: &str, accept: Option<&str>) -> Result<ureq::Response> {
        let mut cur = url.to_string();
        for _ in 0..5 {
            if !allowed_url(&cur) {
                bail!("許可していない取得先です: {cur}");
            }
            let mut req = self.agent.get(&cur);
            if let Some(a) = accept {
                req = req.set("Accept", a);
            }
            let resp = match req.call() {
                Ok(r) => r,
                Err(ureq::Error::Status(code, r)) if (300..400).contains(&code) => r,
                Err(ureq::Error::Status(code, _)) => return Err(StatusError { code, url: cur }.into()),
                Err(e) => return Err(anyhow!("取得できません: {e}")),
            };
            if (300..400).contains(&resp.status()) {
                let loc = resp.header("location").ok_or_else(|| anyhow!("リダイレクト先がありません"))?;
                cur = if loc.starts_with('/') {
                    let host = cur.trim_start_matches("https://").split('/').next().unwrap_or("");
                    format!("https://{host}{loc}")
                } else {
                    loc.to_string()
                };
                continue;
            }
            return Ok(resp);
        }
        bail!("リダイレクトが多すぎます")
    }
}

/// 上限つきで書き出す
fn copy_limited(r: impl Read, max: u64, out: &mut dyn Write) -> Result<u64> {
    let mut r = r.take(max + 1);
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        let k = r.read(&mut buf)?;
        if k == 0 {
            break;
        }
        n += k as u64;
        if n > max {
            bail!("応答が大きすぎます（上限 {max} バイト）");
        }
        out.write_all(&buf[..k])?;
    }
    Ok(n)
}

impl Fetcher for HttpFetcher {
    fn get(&self, url: &str, max: u64) -> Result<Vec<u8>> {
        let mut v = vec![];
        self.get_to(url, max, &mut v)?;
        Ok(v)
    }

    fn get_accept(&self, url: &str, accept: &str, max: u64) -> Result<Vec<u8>> {
        let mut v = vec![];
        copy_limited(self.open(url, Some(accept))?.into_reader(), max, &mut v)?;
        Ok(v)
    }

    fn get_to(&self, url: &str, max: u64, out: &mut dyn Write) -> Result<u64> {
        copy_limited(self.open(url, None)?.into_reader(), max, out)
    }

    fn relay(&self, url: &str, head: bool, req: &[(&str, &str)], max: u64, out: &mut dyn Write) -> Result<Relayed> {
        if !allowed_url(url) {
            bail!("許可していない取得先です: {url}");
        }
        let mut r = if head { self.agent.head(url) } else { self.agent.get(url) };
        // 範囲は圧縮前のバイトで数えるので、圧縮しないで受け取る
        r = r.set("Accept-Encoding", "identity");
        for (k, v) in req {
            if RELAY_REQ_HEADERS.contains(&k.to_ascii_lowercase().as_str()) && !v.is_empty() && v.len() <= 200 {
                r = r.set(k, v);
            }
        }
        let resp = match r.call() {
            Ok(x) => x,
            Err(ureq::Error::Status(_, x)) => x,
            Err(e) => return Err(anyhow!("取得できません: {e}")),
        };
        let status = resp.status();
        let headers =
            RELAY_RESP_HEADERS.iter().filter_map(|h| resp.header(h).map(|v| (h.to_string(), v.to_string()))).collect();
        if !head {
            copy_limited(resp.into_reader(), max, out)?;
        }
        Ok(Relayed { status, headers })
    }

    fn post(&self, url: &str, content_type: &str, body: &[u8], max: u64) -> Result<(u16, Vec<u8>)> {
        if !allowed_url(url) {
            bail!("許可していない送り先です: {url}");
        }
        let resp = match self.agent.post(url).set("Content-Type", content_type).send_bytes(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(anyhow!("送れません: {e}")),
        };
        let code = resp.status();
        let mut v = vec![];
        copy_limited(resp.into_reader(), max, &mut v)?;
        Ok((code, v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert!(allowed_url("https://pypi.org/pypi/x/json"));
        assert!(allowed_url("https://files.pythonhosted.org/packages/a/b.whl"));
        assert!(allowed_url("https://REGISTRY.npmjs.org/x"));
        assert!(allowed_url("https://rubygems.org/info/rack"));
        assert!(!allowed_url("https://index.rubygems.org.evil.example/x"));
        assert!(!allowed_url("http://pypi.org/x"));
        assert!(!allowed_url("https://pypi.org.evil.example/x"));
        assert!(!allowed_url("https://user@pypi.org/x"));
        assert!(!allowed_url("https://pypi.org:8443/x"));
        assert!(!allowed_url("https://203.0.113.9/x"));
    }

    #[test]
    fn limited_copy() {
        let mut out = vec![];
        assert_eq!(copy_limited(&b"abcdef"[..], 6, &mut out).unwrap(), 6);
        assert!(copy_limited(&b"abcdefg"[..], 6, &mut vec![]).is_err());
    }

    #[test]
    fn status_error_is_visible() {
        let e: anyhow::Error = StatusError { code: 404, url: "https://pypi.org/x".into() }.into();
        assert_eq!(status_of(&e), Some(404));
        assert!(e.to_string().contains("HTTP 404"));
        assert_eq!(status_of(&anyhow!("other")), None);
    }
}
