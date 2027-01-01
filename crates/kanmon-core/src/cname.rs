//! CNAME での偽装（自分の名前の下の名前を、第三者の追跡・不正検知のサービスへ CNAME で向ける）を見る（v0.5.24）。
//!
//! 宛先の名前（`destination.domain`）と、DNS 応答で見た CNAME の並び（`destination.cname`）を比べ、
//! 次を入れる：
//! - `kanmon.cname_target`：並びの最後（実際の向き先）
//! - `kanmon.cname_offsite`：向き先の登録ドメインが、宛先の名前の登録ドメインと違う
//! - `kanmon.cname_tracker`：並びのどれかが、検知ルールの lists の `cname_trackers` に当たる（当たった行）
//!
//! CDN（CloudFront・Akamai・Fastly 等）へ向くのは普通のことなので、`cname_offsite` だけでは点を付けない。
//! きっかけ：Claude の Web・Desktop が、自社の `s-cdn.anthropic.com`（CNAME で Sift の `b-0.hexagon-cdn.com`）
//! から不正検知の仕組みを読み込み、チャットのタイトル等を Sift へ送っていた件（2027-01 に Anthropic が公表）。
//! 名前だけを見ると Anthropic 自身の通信に見える。

use crate::agent::host_matches;
use crate::detect::DetectionSet;
use crate::dga::registered_domain;
use crate::event::{get_path, set_path};
use serde_json::Value;

/// CNAME の並びを見て、`kanmon.cname_*` を入れる（scoring::apply から呼ぶ）
pub fn derive_cname_facts(ev: &mut Value, dets: &DetectionSet) {
    let Some(domain) = get_path(ev, "destination.domain").and_then(|v| v.as_str()).map(str::to_string) else {
        return;
    };
    let chain: Vec<String> = match get_path(ev, "destination.cname").and_then(|v| v.as_array()) {
        Some(a) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
        None => return,
    };
    let Some(target) = chain.last().cloned() else { return };
    set_path(ev, "kanmon.cname_target", Value::from(target.as_str()));
    let offsite = match (registered_domain(&domain), registered_domain(&target)) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };
    set_path(ev, "kanmon.cname_offsite", Value::from(offsite));
    let trackers = dets.list("cname_trackers");
    if let Some(hit) = chain.iter().find_map(|h| trackers.iter().find(|e| host_matches(h, e))) {
        set_path(ev, "kanmon.cname_tracker", Value::from(hit.as_str()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dets() -> DetectionSet {
        DetectionSet::from_yaml("lists:\n  cname_trackers: [hexagon-cdn.com, omtrdc.net]\ndetections: []\n").unwrap()
    }

    #[test]
    fn flags_cloaked_tracker() {
        let mut ev = json!({"destination": {"domain": "s-cdn.anthropic.com", "cname": ["b-0.hexagon-cdn.com"]}});
        derive_cname_facts(&mut ev, &dets());
        assert_eq!(ev["kanmon"]["cname_target"], "b-0.hexagon-cdn.com");
        assert_eq!(ev["kanmon"]["cname_offsite"], true);
        assert_eq!(ev["kanmon"]["cname_tracker"], "hexagon-cdn.com");
    }

    #[test]
    fn cdn_is_offsite_but_not_tracker() {
        let mut ev =
            json!({"destination": {"domain": "www.example.com", "cname": ["www.example.com.cdn.cloudflare.net"]}});
        derive_cname_facts(&mut ev, &dets());
        assert_eq!(ev["kanmon"]["cname_offsite"], true);
        assert!(ev["kanmon"].get("cname_tracker").is_none());
        // 同じ登録ドメインの中の CNAME
        let mut ev = json!({"destination": {"domain": "api.example.com", "cname": ["edge.example.com"]}});
        derive_cname_facts(&mut ev, &dets());
        assert_eq!(ev["kanmon"]["cname_offsite"], false);
        // 途中の名前が当たるもの
        let mut ev =
            json!({"destination": {"domain": "m.shop.example", "cname": ["x.tt.omtrdc.net", "edge.akamai.example"]}});
        derive_cname_facts(&mut ev, &dets());
        assert_eq!(ev["kanmon"]["cname_tracker"], "omtrdc.net");
        // CNAME が無ければ何もしない
        let mut ev = json!({"destination": {"domain": "api.example.com"}});
        derive_cname_facts(&mut ev, &dets());
        assert!(ev.get("kanmon").is_none());
    }
}
