//! 接続イベント（設計書 §18.2、ECS 寄せ）とフィールド参照。

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `a.b.c` 形式でネストした JSON を辿る。配列の途中は辿らない。
pub fn get_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    if cur.is_null() {
        None
    } else {
        Some(cur)
    }
}

/// `a.b.c` に値を書き込む（途中のオブジェクトは作る）。
pub fn set_path(v: &mut Value, path: &str, val: Value) {
    let segs: Vec<&str> = path.split('.').collect();
    let mut cur = v;
    for (i, seg) in segs.iter().enumerate() {
        if !cur.is_object() {
            *cur = Value::Object(Default::default());
        }
        let obj = cur.as_object_mut().expect("object");
        if i == segs.len() - 1 {
            obj.insert((*seg).to_string(), val);
            return;
        }
        cur = obj.entry((*seg).to_string()).or_insert_with(|| Value::Object(Default::default()));
    }
}

/// 旧名 netmon 時代のイベント（判定欄が `netmon.*`）を `kanmon.*` に読み替える。
/// replay / alerts / tail で古いログをそのまま扱えるようにするため。
pub fn migrate_legacy(v: &mut Value) {
    if let Some(obj) = v.as_object_mut() {
        if !obj.contains_key("kanmon") {
            if let Some(x) = obj.remove("netmon") {
                obj.insert("kanmon".to_string(), x);
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Event {
    #[serde(rename = "@timestamp")]
    pub timestamp: String,
    pub event: EventMeta,
    pub host: Host,
    pub network: Network,
    pub process: Process,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<Destination>,
    /// DNS の問い合わせ・応答（ECS の `dns.*`）。DNS の改ざん検知イベントで使う
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Dns>,
    /// 対象のファイル（ECS の `file.*`）。hosts の書き換え等
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<File>,
    /// パッケージ（ECS の `package.*`）。kanmon guard の判定（`network.kind = package`）と inspect で使う
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageField>,
    pub kanmon: KanmonInfo,
}

/// ECS の `package.*`
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PackageField {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// npm / pypi
    #[serde(rename = "type")]
    pub type_: String,
}

/// モデルの検査の所見 1 件（`kanmon.model.findings[]`）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ModelFinding {
    pub severity: String,
    pub check: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
}

/// モデルを落としたとみられるプロセス（直前にモデルの配布元へつないだもの。最善の努力）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DownloadedBy {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_chain: Vec<String>,
    /// つないだ先（huggingface.co 等）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain: String,
}

/// ローカル LLM のモデルの検査（`kanmon.model.*`、v0.5.11）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ModelFacts {
    /// CRITICAL / WARN / OK / error / unscanned
    pub verdict: String,
    /// WARN 以上の所見の check の ID
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// 重い順の所見（上位 5 件）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ModelFinding>,
    /// hf_cache / ollama / ollama_template / lmstudio / llamacpp / custom
    pub source: String,
    /// Hugging Face の owner/name か、Ollama のモデル名
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auditor_version: Option<String>,
    /// 検査できなかった理由（verdict が error / unscanned のとき）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downloaded_by: Option<DownloadedBy>,
}

/// ロックファイルの照合（`kanmon.lock.*`、v0.5.12）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LockFacts {
    /// npm / pnpm / yarn / uv / poetry / requirements
    pub format: String,
    /// 読んだパッケージの数
    pub packages: usize,
    /// 版を固定していない行（requirements）
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unpinned: usize,
    /// 悪性の一覧に当たった版がある（L1）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub malicious: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<crate::lockfile::LockHit>,
    /// 取得元が通常のレジストリ以外のものがある（L2）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub odd: bool,
    /// 通常以外の取得元（上限 20 件）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub odd_sources: Vec<crate::lockfile::OddSource>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub odd_total: usize,
    /// ループバック宛の URL（guard 等の手元の代理）が残っている（L3）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_proxy: bool,
    /// 読めなかった（L4）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// changed（ロックファイルが変わった・初めて見た）/ mal_updated（悪性の一覧が更新された）
    pub reason: String,
    /// 悪性の一覧の作成時刻（UNIX 秒。一覧が無いときは 0）
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub mal_generated: i64,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

fn is_zero_i64(n: &i64) -> bool {
    *n == 0
}

/// kanmon guard の判定（`kanmon.guard.*`、v0.5.10）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GuardFacts {
    /// allow / block / pause
    pub decision: String,
    /// malicious / cooldown / no_time / malformed / unverifiable / hash_mismatch / all_removed / paused / ok
    pub reason: String,
    /// 悪性一覧の OSV の id
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// tarball / file / meta
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub what: String,
    /// 一時的な素通しの期限（UNIX 秒）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Dns {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub question: Option<DnsQuestion>,
    /// 応答の A/AAAA
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ip: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct File {
    pub path: String,
}

/// DNS の改ざん検知で分かった事実（`kanmon.dns.*`）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsFacts {
    /// hosts_changed / resolver_changed / crosscheck_mismatch / private_answer / private_answer_published /
    /// conflicting_answer / unexpected_resolver
    pub finding: String,
    /// 監視リストのドメインが関わる
    #[serde(default)]
    pub watched: bool,
    /// hosts で監視リストのドメインが、ループバック以外の IP へ向けられている
    #[serde(default)]
    pub redirected: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    /// 追加された DNS サーバーの最も外側の範囲（internet / lan / loopback）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_scope: Option<String>,
    /// インターネット上の、よく使われる公開 DNS でもないサーバーが追加された
    #[serde(default)]
    pub unknown_public: bool,
    /// その見慣れないサーバーが、どれも住宅用回線（回線事業者）の AS にある（v0.5.5）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unknown_public_isp: bool,
    /// 応答を返した DNS サーバー
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// 比較相手の答え（競合した前の応答、DoH の答え）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other: Vec<String>,
    /// 答えの IP ごとの TLS 証明書の確認結果（N3）。例 `203.0.113.5: 証明書の検証に失敗（…）`
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls: Vec<String>,
    /// 応答の TTL（秒）。リバインディングは短い TTL で答えを切り替えるので、判断の手がかりになる
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EventMeta {
    pub id: String,
    pub kind: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Host {
    pub name: String,
    pub os: String,
}

/// `kind`：connect（外向き）/ accept（内向き接続）/ listen（待受）/ raw_socket / beacon_report
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Network {
    pub kind: String,
    pub direction: String,
    pub transport: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Process {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<Hash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code_signature: Option<CodeSignature>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<Parent>,
    /// 親から上へ向かう実行ファイル名（basename）の列
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parent_chain: Vec<String>,
    /// プロセスの開始時刻（RFC 3339、ECS `process.start`）。pid の使い回しを見分ける（v0.5.7）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    /// 親から上へ向かう祖先（pid・名前・開始時刻）。ブラウザの「つながり」で親子の木を組むのに使う（v0.5.7）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<Ancestor>,
    #[serde(default)]
    pub exe_deleted: bool,
    #[serde(default)]
    pub memfd: bool,
    #[serde(default)]
    pub hidden: bool,
    /// インタプリタ（python/node/bash 等）なら true。script に argv のスクリプトパス
    #[serde(default)]
    pub interpreter: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// 安定識別キー（署名/パッケージ/ハッシュ由来）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proc_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<String>,
    /// kanmon が初めてこの proc_key を見てからの秒数
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seen_age_s: Option<i64>,
    /// 実行ファイルの mtime からの経過秒
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_age_s: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hash {
    pub sha256: String,
}

/// status: apple / app_store / developer_id / signed_other / adhoc / unsigned /
///         package / unmanaged / unknown
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CodeSignature {
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// 署名の検証に失敗したとき、署名の後に変わったファイル（バンドルからの相対パス。最大 50 件。macOS）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<ChangedFile>,
    /// changed_files の組の指紋（パス・種類・SHA-256 を並べた SHA-256）。前回と違えば知らせ直す
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changes_digest: Option<String>,
    /// 変わったファイルの組が、同じプロセス（同じ実行ファイル）で前に見た組と違う（初めての組）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub changes_new: bool,
}

/// 署名の後に変わったファイル 1 件
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangedFile {
    pub path: String,
    /// added / modified / missing
    pub change: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Parent {
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// 親の開始時刻（RFC 3339、v0.5.7）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
}

/// 祖先の 1 段（`process.ancestors`）
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Ancestor {
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Endpoint {
    pub ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Destination {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registered_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_source: Option<String>,
    /// DNS 応答で見た CNAME の並び（domain から順に。v0.5.24）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cname: Option<Vec<String>>,
    /// 宛先の AS（ECS の destination.as）。AS のデータがあるときだけ
    #[serde(rename = "as", default, skip_serializing_if = "Option::is_none")]
    pub as_: Option<AsField>,
    /// 宛先の AS の登録国（ECS の destination.geo）。記録だけで、点数には使わない
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geo: Option<GeoField>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AsField {
    pub number: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<AsOrg>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AsOrg {
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoField {
    pub country_iso_code: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KanmonInfo {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub score: i32,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub signals: Vec<crate::detect::SignalHit>,
    // ---- 検知ルールが参照する事実（facts） ----
    #[serde(default)]
    pub ti_match: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ti_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dga_score: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub beacon: Option<crate::beacon::BeaconScore>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dest_key: Option<String>,
    /// DNS・SNI の観測が動いていて、名前の記憶がたまっている（起動から 5 分）。偽なら「名前が無い」は判断に使わない
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub names_active: bool,
    /// 宛先の回線の種類：cloud / cdn / residential / unknown（AS のデータがあるときだけ）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net_type: Option<String>,
    /// このプロセスが初めて行く宛先（ベースライン差分）
    #[serde(default)]
    pub dest_first_for_process: bool,
    /// このプロセスが初めて使うリモートポート
    #[serde(default)]
    pub port_first_for_process: bool,
    /// 待受がベースラインに無い
    #[serde(default)]
    pub listen_new: bool,
    /// kanmon 自身の履歴ビューア（root が持つ所に入れた kanmonctl の、ループバックでの待受）。v0.5.8
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_viewer: bool,
    /// kanmon guard 自身（root だけが書ける決まった場所の kanmon-guard を、guard の専用ユーザーで動かしたもの）が
    /// レジストリへ https でつないだ接続か、127.0.0.1 の待ち受けなら true。S2・S3 を付けない（v0.5.10）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_guard: bool,
    /// 学習期間中か
    #[serde(default)]
    pub learning: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<BytesFacts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persist: Option<PersistFacts>,
    /// 直近（既定 24 時間）に、起動のたびに動く仕掛けが追加・変更された種類（pth_exec・claude_hook 等）。
    /// 通信のイベントに付け、「仕込み → 外へ送る」の 2 段階を結び付けて評価する
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub persist_recent: Vec<String>,
    /// プロセスごとの「いつもの形」との違い（`kanmon.profile.*`）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileFacts>,
    /// kanmon guard を使う設定（kanmond の `[guard] enabled`）。迂回（G1）・設定の改ざん（G2）の前提。v0.5.10
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guard_active: bool,
    /// uv も guard に向けている（利用者の uv.toml に guard の proxy-index がある。G1u の前提）。v0.5.15
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guard_uv: bool,
    /// bundler か gem も guard に向けている（~/.bundle/config の mirror か ~/.gemrc の :sources: が guard。G1r の前提）。v0.5.19
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guard_rubygems: bool,
    /// kanmon guard の判定（`network.kind = package` / `guard`）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<GuardFacts>,
    /// ローカル LLM のモデルの検査（`network.kind = model`、v0.5.11）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelFacts>,
    /// ロックファイルの照合（`network.kind = lockfile`、v0.5.12）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<LockFacts>,
    /// 危険（CRITICAL・WARN）と判定したモデルがある間（判定から `[model] alert_days` 日）。M4・M5 の前提
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub model_alert_active: bool,
}

/// プロセスごとの「いつもの形」との違い（`kanmon.profile.*`）。学習期間中は記録するだけで、違いは立てない
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ProfileFacts {
    /// 宛先の形が安定しているプロセスか
    #[serde(default)]
    pub stable: bool,
    /// 安定しているのに、初めての宛先（登録ドメイン）
    #[serde(default)]
    pub new_dest: bool,
    /// 知っている宛先（登録ドメイン）の数
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_dests: Option<i64>,
    /// 最後に新しい宛先が増えてからの日数
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_days: Option<f64>,
    /// 初めての時間帯（0〜23 時）に通信した（観測が長いプロセスだけ）
    #[serde(default)]
    pub new_hour: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hour: Option<u32>,
    /// 子の形が安定している親が、初めての子を起動し、その子が通信した
    #[serde(default)]
    pub new_child: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// 宛先の AS の形が安定しているのに、初めての AS
    #[serde(default)]
    pub new_asn: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    /// 送信量：今回 ÷ これまでの最大（bytes_report）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume_max: Option<u64>,
}

/// 居座りの検知（`network.kind = persistence`）の事実（`kanmon.persist.*`）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistFacts {
    /// claude_hook / vscode_folderopen / pth_exec / workflow / git_hook / autostart / rc_pipe
    pub kind: String,
    /// added / changed / removed
    pub change: String,
    /// 中身の要約（フックのコマンド等）
    pub detail: String,
    /// network / pipe_shell / inline_code / base64 / tmp_path（workflow は secrets_dump / secrets_send / oidc_token）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risky: Vec<String>,
    /// pth_exec のとき、最初に読み込むモジュールのトップレベル名
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
}

/// 送信量の報告（`network.kind = bytes_report`）の事実（`kanmon.bytes.*`）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BytesFacts {
    /// 窓の中で、この宛先へ送ったバイト数
    pub out: u64,
    /// 集計の窓（秒）
    pub window_s: u64,
    /// 開いている通常ファイルの合計容量
    #[serde(default)]
    pub open_size: u64,
    /// 送信量 ÷ 開いているファイルの合計（開いているファイルが無ければ無し）
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_per_open: Option<f64>,
    /// 開いているファイルのパス（容量の大きい順、最大 128 件）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_paths: Vec<String>,
    /// 開いているログイン情報のファイル（Cookies 等）が、どれもアプリ自身のデータフォルダの下（v0.5.5）
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_profile_only: bool,
    /// 開いているファイルの拡張子（小文字）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_exts: Vec<String>,
    /// 表示用：大きい順に 5 件「パス (容量)」
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_top: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn path_roundtrip() {
        let mut v = json!({});
        set_path(&mut v, "a.b.c", json!(3));
        assert_eq!(get_path(&v, "a.b.c"), Some(&json!(3)));
        assert_eq!(get_path(&v, "a.x"), None);
    }

    #[test]
    fn legacy_namespace() {
        let mut v = json!({"netmon": {"score": 5}});
        migrate_legacy(&mut v);
        assert_eq!(get_path(&v, "kanmon.score"), Some(&json!(5)));
        assert!(v.get("netmon").is_none());
    }

    #[test]
    fn event_serializes_ecs_names() {
        let e = Event::default();
        let v = serde_json::to_value(&e).unwrap();
        assert!(v.get("@timestamp").is_some());
        assert!(get_path(&v, "kanmon.ti_match").is_some());
    }
}
