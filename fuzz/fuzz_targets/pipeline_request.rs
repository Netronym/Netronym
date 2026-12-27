#![no_main]

// A raw request through the whole server pipeline, as a UDP or TCP client would send it: a
// hosted zone (with a wildcard, CNAME chain, delegation and DNSSEC-relevant types), filtering
// with rules and rewrites, the query log, and recursion turned off so nothing leaves the
// process. Nothing may panic, and every response must be within the transport's limits and
// parse.
use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use netronym_proto::{Message, Name};
use netronym_server::filterlists::{FilterService, FilteringSection};
use netronym_server::pipeline::{Pipeline, PipelineSettings, Protocol, RequestContext};
use netronym_server::recursion::RecursionMode;
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};

struct World {
    rt: tokio::runtime::Runtime,
    pipeline: Pipeline,
    _dir: std::path::PathBuf,
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let zone = "@ 300 SOA ns1 hostmaster 1 7200 3600 1209600 300
@ 300 NS ns1
ns1 300 A 192.0.2.1
www 300 CNAME host
host 300 A 192.0.2.2
host 300 AAAA 2001:db8::2
* 300 TXT \"wild\"
mx 300 MX 10 host
srv 300 SRV 1 2 3 host
sub 300 NS ns.sub
ns.sub 300 A 192.0.2.3
loop1 300 CNAME loop2
loop2 300 CNAME loop1
dname 300 DNAME example.net.
";
        let origin = Name::parse("fuzz.test.").unwrap();
        let opts = ParseOptions { origin: Some(origin.clone()), default_ttl: 300 };
        let mut zones = AuthZones::new();
        zones.load_primary(&origin, parse_str(zone, &opts).unwrap()).unwrap();
        let dir = std::env::temp_dir().join(format!("netronym-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let section: FilteringSection = toml::from_str(
            r#"rules = ["||blocked.test^", "@@||ok.blocked.test^", "||rw.test^$dnsrewrite=NOERROR;A;192.0.2.9", "/re[0-9]+x/", "||cn.test^$dnsrewrite=host.fuzz.test"]
               rewrites = [{ domain = "*.rewrite.test", answer = "192.0.2.10" }]"#,
        )
        .unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let pipeline = rt.block_on(async {
            let mut settings = PipelineSettings::default();
            settings.recursion.mode = RecursionMode::Deny;
            settings.rate_limit.ipv4.clear();
            settings.rate_limit.ipv6.clear();
            let p = Pipeline::new(zones, settings);
            let f = FilterService::new(&dir, section, Name::parse("ns.fuzz.").unwrap()).unwrap();
            p.set_filters(Arc::new(f));
            p
        });
        World { rt, pipeline, _dir: dir }
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, raw)) = data.split_first() else { return };
    let w = world();
    let protocol = if flags & 1 == 0 { Protocol::Udp } else { Protocol::Tcp };
    let ctx = RequestContext {
        remote: if flags & 2 == 0 { "192.0.2.100:5353" } else { "[2001:db8::100]:5353" }.parse().unwrap(),
        local: "192.0.2.53:53".parse().unwrap(),
        protocol,
        client_id: None,
    };
    let Some(out) = w.rt.block_on(w.pipeline.handle_all(&ctx, raw)) else { return };
    for wire in out {
        let limit = if protocol == Protocol::Udp { 4096 } else { 65_535 };
        assert!(wire.len() <= limit, "response of {} octets over {protocol:?}", wire.len());
        Message::from_wire(&wire).expect("responses parse");
    }
});
