//! 既知の悪性パッケージの一覧（KMAL1）の取得（v0.5.9）。
//!
//! 取得元は kanmon-data の Release「mal-data」（元データは OpenSSF Malicious Packages）。毎日取り直す。
//! この一覧は警告と（将来の guard で）入れさせない判断の根拠になるので、ASN より守りを固くする：
//! - https のみ・TLS 検証は外さない・大きさの上限・`.sha256` を先に取って変わっていなければ本体は取らない
//! - **minisign の署名を確かめる**（公開鍵は実行ファイルに埋め込み。設定で差し替え可）。署名の無い・合わないものは使わない
//! - **古いデータへの巻き戻しを拒む**（作成時刻が手元より古いものは使わない）
//! - 形式の検査に通らないものは使わない。失敗したら前回分を使い続ける。一時ファイル → rename
//!
//! 読むのは kanmonctl（inspect・mal）なので、置き場所と本体は誰でも読める（0755 / 0644）。中身は公開データ。

use crate::config::Config;
use anyhow::{bail, Context, Result};
use kanmon_core::mal::MalDb;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

/// 圧縮した本体の上限（実データは約 2.3MB、2026-12）
const MAX_GZ: u64 = 64 * 1024 * 1024;
/// 署名の上限（SLH-DSA の署名は約 8KB）
const MAX_SIG: u64 = 64 * 1024;

pub fn data_path(cfg: &Config) -> PathBuf {
    cfg.mal.dir().join("mal.kmal.gz")
}

/// 端末ごとのずらし（0〜6 時間）
fn jitter_s(cfg: &Config) -> u64 {
    let h = Sha256::digest(format!("mal:{}", cfg.data_dir.display()).as_bytes());
    u64::from_le_bytes(h[..8].try_into().unwrap_or_default()) % (6 * 3600)
}

fn due(cfg: &Config) -> bool {
    match std::fs::metadata(data_path(cfg)).and_then(|m| m.modified()) {
        Ok(t) => {
            let age = SystemTime::now().duration_since(t).unwrap_or_default();
            age > Duration::from_secs(cfg.mal.refresh_hours.max(1) as u64 * 3600 + jitter_s(cfg))
        }
        Err(_) => true,
    }
}

fn get(url: &str, max: u64) -> Result<Vec<u8>> {
    if !url.starts_with("https://") {
        bail!("https 以外からは取りません: {url}");
    }
    let resp = ureq::get(url).timeout(Duration::from_secs(60)).call()?;
    if !resp.get_url().starts_with("https://") {
        bail!("リダイレクトの先が https ではありません");
    }
    let mut buf = Vec::new();
    resp.into_reader().take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        bail!("サイズ上限超過");
    }
    Ok(buf)
}

pub use kanmon_core::mal::verify_and_decode;

fn write_atomic(path: &std::path::Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn ensure_dir(cfg: &Config) -> Result<PathBuf> {
    let d = cfg.mal.dir();
    // 親は root の umask（022）で作られる（/var/cache/kanmon 等）。置き場所だけを kanmonctl（利用者）が読めるようにする
    std::fs::create_dir_all(&d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(d)
}

/// 取り直す。変わっていなければ Ok(None)、更新したら件数
fn fetch(cfg: &Config) -> Result<Option<usize>> {
    let pubkey = cfg.mal.pubkey();
    if pubkey.trim().is_empty() {
        bail!("署名の公開鍵が未設定です（[mal] pubkey）");
    }
    let d = ensure_dir(cfg)?;
    let dest = data_path(cfg);
    let sha_file = d.join("mal.sha256");
    let want = crate::asndata::parse_sha(&String::from_utf8_lossy(&get(&format!("{}.sha256", cfg.mal.url), 1024)?))
        .context(".sha256 の形式が違います")?;
    let have = std::fs::read_to_string(&sha_file).ok().and_then(|t| crate::asndata::parse_sha(&t));
    if have.as_deref() == Some(want.as_str()) && dest.exists() {
        std::fs::File::options().append(true).open(&dest)?.set_modified(SystemTime::now())?;
        return Ok(None);
    }
    let body = get(&cfg.mal.url, MAX_GZ)?;
    if hex::encode(Sha256::digest(&body)) != want {
        bail!("SHA-256 が一致しません");
    }
    let sig = get(&format!("{}.minisig", cfg.mal.url), MAX_SIG)?;
    let sig = String::from_utf8(sig).context("署名が UTF-8 ではありません")?;
    let db = verify_and_decode(&body, &sig, &pubkey)?;
    // 巻き戻しを拒む：手元のほうが新しければ使わない
    if let Some(cur) = load(cfg) {
        if db.generated < cur.generated {
            bail!("取得したデータ（作成 {}）が手元（{}）より古いので使いません", db.generated, cur.generated);
        }
    }
    write_atomic(&d.join("mal.kmal.gz.minisig"), sig.as_bytes())?;
    write_atomic(&dest, &body)?;
    write_atomic(&sha_file, format!("{want}\n").as_bytes())?;
    Ok(Some(db.len()))
}

/// mal2（全エコシステム）が取れないとき（kanmon-data がまだ配っていない等）に使う、npm・PyPI だけの一覧
pub fn fallback_url(url: &str) -> Option<String> {
    url.strip_suffix("/mal2.kmal.gz").map(|b| format!("{b}/mal.kmal.gz"))
}

/// 期限が来ていれば取り直す（ブロッキング。別スレッドから呼ぶ）
pub fn refresh(cfg: &Config) -> bool {
    if !cfg.mal.enabled || cfg.mal.file.is_some() || !due(cfg) {
        return false;
    }
    let mut r = fetch(cfg);
    if let (Err(e), Some(fb)) = (&r, fallback_url(&cfg.mal.url)) {
        logln!("全エコシステムの一覧を取れません（{e:#}）。npm・PyPI だけの一覧を取ります");
        let mut c = cfg.clone();
        c.mal.url = fb;
        r = fetch(&c);
    }
    match r {
        Ok(Some(n)) => {
            logln!("悪性パッケージの一覧を更新（{n} 件）");
            true
        }
        Ok(None) => false,
        Err(e) => {
            logln!("悪性パッケージの一覧の取得に失敗（前回分を継続）: {e:#}");
            false
        }
    }
}

/// 手元の一覧を、署名を確かめて読む（無い・壊れている・署名が合わないときは None）
pub fn load(cfg: &Config) -> Option<MalDb> {
    let body_path = cfg.mal.file.clone().unwrap_or_else(|| data_path(cfg));
    match kanmon_core::mal::load_file(&body_path, &cfg.mal.pubkey()) {
        Ok(db) => Some(db),
        Err(e) => {
            if body_path.exists() {
                logln!("悪性パッケージの一覧を読めません（{}）: {e:#}", body_path.display());
            }
            None
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    #[test]
    fn mal2_falls_back_to_mal() {
        assert_eq!(
            fallback_url("https://github.com/zephel01/kanmon-data/releases/download/mal-data/mal2.kmal.gz").as_deref(),
            Some("https://github.com/zephel01/kanmon-data/releases/download/mal-data/mal.kmal.gz")
        );
        assert_eq!(fallback_url("https://example.com/mal.kmal.gz"), None);
    }

    /// テスト用の鍵で署名する（本番の鍵は kanmon-data の CI だけが持つ）
    pub fn sign_for_test(body: &[u8]) -> (String, String) {
        let kp = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519).unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, std::io::Cursor::new(body), Some("test"), None).unwrap();
        (kp.pk.to_base64(), sig.to_string())
    }

    const BODY: &str = "KMAL1\t100\t1\nnpm\tevil\tMAL-1\t*\n";

    #[test]
    fn verifies_signature_and_rejects_tampering() {
        let (pk, sig) = sign_for_test(BODY.as_bytes());
        let db = verify_and_decode(BODY.as_bytes(), &sig, &pk).unwrap();
        assert_eq!(db.len(), 1);
        // 中身を 1 文字変えると署名が合わない
        let bad = BODY.replace("evil", "evim");
        assert!(verify_and_decode(bad.as_bytes(), &sig, &pk).is_err());
        // 別の鍵
        let (pk2, _) = sign_for_test(b"x");
        assert!(verify_and_decode(BODY.as_bytes(), &sig, &pk2).is_err());
        // 公開鍵が空・壊れている
        assert!(verify_and_decode(BODY.as_bytes(), &sig, "").is_err());
        assert!(verify_and_decode(BODY.as_bytes(), "untrusted comment: x\nAAAA\n", &pk).is_err());
    }

    #[test]
    fn load_checks_signature_of_local_file() {
        let dir = std::env::temp_dir().join(format!("kanmon-mal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("m.kmal");
        std::fs::write(&f, BODY).unwrap();
        let (pk, sig) = sign_for_test(BODY.as_bytes());
        std::fs::write(dir.join("m.kmal.minisig"), &sig).unwrap();
        let mut cfg = Config::default();
        cfg.mal.file = Some(f.clone());
        cfg.mal.pubkey = Some(pk);
        assert_eq!(load(&cfg).unwrap().len(), 1);
        std::fs::write(&f, BODY.replace("100", "101")).unwrap();
        assert!(load(&cfg).is_none(), "書き換えたら読まない");
        std::fs::remove_dir_all(&dir).ok();
    }
}
