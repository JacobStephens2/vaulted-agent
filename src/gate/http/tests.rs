use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection, StreamOwned};

use super::range::{cuts_a_key, narrow, widen, Cut, Part};
use super::ws::Frames;
use super::*;
use crate::gate::conf::parse_bind;
use crate::gate::core::Keyring;
use crate::gate::jwt::tests::{held, token, REAL};
use crate::gate::scrub::{b64, Scrubber};
use crate::gate::{net::Net, Ctx};

const KEY: &str = "sk-proj-Zq8Lw3Xn5Rt7Vb9Kd2Mf4Hg6Js1Pc0Ty";
const STAND_IN: &str = "sk-proj-0000000000111111111122222222223333333333";
const SECRET: &str = "Zq8Lw3Xn5Rt7Vb9Kd2Mf4Hg6Js1Pc0Ty";

type Tls<C> = StreamOwned<C, TcpStream>;
/// What a fake service does with one request: its head, and the connection.
type Act = fn(&str, &mut Tls<ServerConnection>);

/// A gate in front of a fake service, both in this process.
struct Rig {
    host: &'static str,
    gate: u16,
    service: u16,
    ca: String,
    heads: Receiver<String>,
    /// The agent's private key for signing web tokens at the service.
    signs: String,
}

fn context(conf: &str, binds: &[&str]) -> Ctx {
    let mut ring = Keyring::default();
    for b in binds {
        let b = parse_bind(b).unwrap();
        let (stand_in, key) = (STAND_IN.into(), KEY.into());
        ring.add("API_KEY", stand_in, key, vec![b.dest], b.slots);
    }
    Ctx {
        patterns: ring.scrubber(),
        ring,
        net: Net::new(GateConf::parse(conf).unwrap()).unwrap(),
        local_tls: Ca::new().unwrap().local_config().unwrap(),
        // SAFETY: no arguments, cannot fail.
        agent_uid: unsafe { libc::getuid() },
    }
}

fn rig(act: Act) -> Rig {
    rig_at("api.test", act, |conf, port| {
        let mut ctx = context(conf, &[&format!("https://api.test:{port} query:key")]);
        let to = Dest {
            scheme: Scheme::Https,
            host: "api.test".into(),
            port,
        };
        let signs = held(&mut ctx.ring, to);
        (ctx, signs)
    })
}

/// A service of Amazon's, with an AWS login in the gate.
fn aws_rig(host: &'static str, more: &str, act: Act) -> Rig {
    rig_at(host, act, |conf, port| {
        let bind = format!("bind = AWS_SECRET_ACCESS_KEY = aws://*.amazonaws.com:{port}");
        let ctx = aws::tests::ctx(&format!("{conf}{bind}\n{more}"));
        (ctx, String::new())
    })
}

fn rig_at(host: &'static str, act: Act, ctx: impl Fn(&str, u16) -> (Ctx, String)) -> Rig {
    let ca = Ca::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let service = listener.local_addr().unwrap().port();
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(ca.pem().as_bytes()).unwrap();
    let conf = format!(
        "ca = {} for {host}\nresolve = {host} = 127.0.0.1\nresolve = other.test = 127.0.0.1\n",
        file.path().display()
    );
    let (ctx, signs) = ctx(&conf, service);
    let cert = ca.server(host).unwrap();
    let (tell, heads) = channel();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let (tell, cert) = (tell.clone(), cert.clone());
            std::thread::spawn(move || {
                let mut s = StreamOwned::new(ServerConnection::new(cert).unwrap(), s.unwrap());
                while let Some(h) = read_head(&mut s) {
                    let _ = tell.send(h.clone());
                    act(&h, &mut s);
                    let _ = s.flush();
                }
            });
        }
    });
    let own = Ca::new().unwrap();
    let pem = own.pem();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let gate = l.local_addr().unwrap().port();
    std::thread::spawn(move || serve(Arc::new(ctx), l, own));
    Rig {
        host,
        gate,
        service,
        ca: pem,
        heads,
        signs,
    }
}

fn read_head(s: &mut impl Read) -> Option<String> {
    let mut head = Vec::new();
    let mut one = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut one).ok()? == 0 {
            return None;
        }
        head.push(one[0]);
    }
    String::from_utf8(head).ok()
}

fn ok(_: &str, s: &mut Tls<ServerConnection>) {
    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
}

/// Repeats the head it got, as a header and as the body.
fn echo(head: &str, s: &mut Tls<ServerConnection>) {
    let auth = field(head, "authorization").unwrap_or_default();
    let _ = write!(
        s,
        "HTTP/1.1 200 OK\r\nX-Seen: {auth}\r\nContent-Length: {}\r\n\r\n{head}",
        head.len()
    );
}

fn field(head: &str, name: &str) -> Option<String> {
    head.lines()
        .filter_map(|l| l.split_once(": "))
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.to_string())
}

impl Rig {
    fn tcp(&self, host: &str) -> TcpStream {
        let mut s = TcpStream::connect(("127.0.0.1", self.gate)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        write!(s, "CONNECT {host}:{} HTTP/1.1\r\n\r\n", self.service).unwrap();
        assert!(read_head(&mut s).unwrap().contains(" 200 "));
        s
    }

    fn connect(&self) -> Tls<ClientConnection> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(self.ca.as_bytes()).unwrap())
            .unwrap();
        let c = ClientConfig::builder_with_provider(net::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(self.host).unwrap();
        let c = ClientConnection::new(Arc::new(c), name).unwrap();
        StreamOwned::new(c, self.tcp(self.host))
    }

    /// Send `raw`, with `HOST` standing for the service, and read to the end.
    fn talk(&self, raw: &str) -> String {
        let mut s = self.connect();
        let host = format!("Host: api.test:{}", self.service);
        s.write_all(raw.replace("HOST", &host).as_bytes()).unwrap();
        let mut got = Vec::new();
        let _ = s.read_to_end(&mut got);
        String::from_utf8_lossy(&got).into_owned()
    }

    fn head(&self) -> String {
        self.heads.recv_timeout(Duration::from_secs(20)).unwrap()
    }
}

#[test]
fn the_service_gets_the_key_and_the_agent_never_sees_it() {
    let r = rig(echo);
    let basic = String::from_utf8(b64(format!("me:{STAND_IN}").as_bytes())).unwrap();
    for (sent, wanted) in [
        (format!("Bearer {STAND_IN}"), format!("Bearer {KEY}")),
        (
            format!("Basic {basic}"),
            format!(
                "Basic {}",
                String::from_utf8(b64(format!("me:{KEY}").as_bytes())).unwrap()
            ),
        ),
    ] {
        let got = r.talk(&format!(
            "GET /x?key={STAND_IN}&note={STAND_IN} HTTP/1.1\r\nHOST\r\nAuthorization: {sent}\r\n\
             X-Note: {STAND_IN}\r\nConnection: close\r\n\r\n"
        ));
        let seen = r.head();
        assert_eq!(field(&seen, "authorization").unwrap(), wanted);
        assert!(seen.starts_with(&format!("GET /x?key={KEY}&note={STAND_IN} ")));
        assert_eq!(field(&seen, "x-note").unwrap(), STAND_IN);
        assert_eq!(field(&seen, "accept-encoding").unwrap(), "identity");
        assert!(
            got.starts_with("HTTP/1.1 200") && got.contains("******"),
            "{got}"
        );
        assert!(!got.contains(SECRET), "{got}");
        let plain = field(&got, "x-seen").unwrap();
        let at = b64(b"me:sk-proj-").len();
        assert!(
            plain[at + 12..]
                .trim_end_matches('=')
                .chars()
                .rev()
                .skip(3)
                .all(|c| c == '*'),
            "{plain}"
        );
    }
}

#[test]
fn malformed_requests_never_reach_the_service() {
    let r = rig(ok);
    for (raw, status) in [
        ("GET / HTTP/1.1\nHOST\n\n", 400),
        ("GET / HTTP/1.1\r\nHOST\r\nA: b\r\n c\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHOST\r\nA : b\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHOST\r\nA: b\0\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHOST\r\nA: b\rB: c\r\n\r\n", 400),
        ("GET / HTTP/1.0\r\nHOST\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHOST\r\nHOST\r\n\r\n", 400),
        ("GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n", 421),
        ("GET / HTTP/1.1\r\nHost: x@api.test\r\n\r\n", 421),
        ("GET https://api.test/ HTTP/1.1\r\nHOST\r\n\r\n", 400),
        ("TRACE / HTTP/1.1\r\nHOST\r\n\r\n", 405),
        ("POST / HTTP/1.1\r\nHOST\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx", 400),
        ("POST / HTTP/1.1\r\nHOST\r\nContent-Length: +1\r\n\r\nx", 400),
        ("POST / HTTP/1.1\r\nHOST\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        ("POST / HTTP/1.1\r\nHOST\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 400),
        ("POST /api/v4/user/personal_access_tokens HTTP/1.1\r\nHOST\r\nContent-Length: 0\r\n\r\n", 403),
        ("GET /api/v4//user/%70ersonal_access_tokens HTTP/1.1\r\nHOST\r\nX-HTTP-Method-Override: POST\r\n\r\n", 403),
    ] {
        let got = r.talk(raw);
        assert!(got.starts_with(&format!("HTTP/1.1 {status} ")), "{raw}: {got}");
    }
    assert!(r.heads.try_recv().is_err());
}

#[test]
fn a_connection_header_cannot_unframe_a_request() {
    // Without its length, the body would be the start of another request, and
    // the next one, with the key in it, the rest of that.
    let r = rig(|head, s| {
        let n: usize = field(head, "content-length")
            .unwrap_or_default()
            .parse()
            .unwrap_or(0);
        s.read_exact(&mut vec![0; n]).unwrap();
        ok(head, s);
    });
    let inner = "POST /inner HTTP/1.1\r\nHost: api.test\r\nContent-Length: 999\r\n\r\n";
    let n = inner.len();
    let got = r.talk(&format!(
        "POST /1 HTTP/1.1\r\nHOST\r\nConnection: Content-Length, host\r\nContent-Length: {n}\r\n\r\n\
         {inner}GET /2 HTTP/1.1\r\nHOST\r\nConnection: close\r\n\r\n"
    ));
    let first = r.head();
    assert!(field(&first, "host").is_some(), "{first}");
    assert!(first.starts_with("POST /1 "));
    assert_eq!(field(&first, "content-length").unwrap(), n.to_string());
    // After such a body the connection is not used again, for services that do
    // not read it.
    assert_eq!(got.matches("HTTP/1.1 200").count(), 1);
    assert_eq!(field(&got, "connection").unwrap(), "close");
    assert!(r.heads.try_recv().is_err());
}

#[test]
fn a_secret_in_an_address_goes_only_to_its_place() {
    let place = "/services/T0AB12CD3/B0AB12CD4/";
    let ctx = context("", &[&format!("https://hooks.slack.com path:{place}")]);
    let ask = |host: &str, target: &str| {
        let to = Dest {
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
        };
        let raw = format!("POST {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let r = request::parse(&ctx, &to, raw.as_bytes())
            .and_then(|h| h.finish(&ctx, &ctx.ring, &to, None))
            .unwrap();
        String::from_utf8(r.head).unwrap()
    };
    let slack = "hooks.slack.com";
    for after in ["", "?a=1", "/more"] {
        let got = ask(slack, &format!("{place}{STAND_IN}{after}"));
        assert!(got.starts_with(&format!("POST {place}{KEY}{after} ")));
    }
    for (host, target) in [
        ("hooks.slack.com.evil.example", format!("{place}{STAND_IN}")),
        (slack, format!("/x{place}{STAND_IN}")),
        (
            slack,
            format!("/services/T0AB12CD3/x/../B0AB12CD4/{STAND_IN}"),
        ),
        (slack, format!("{place}x/{STAND_IN}")),
        (slack, format!("{place}x?a={STAND_IN}")),
    ] {
        assert!(!ask(host, &target).contains(SECRET), "{host}{target}");
    }
}

#[test]
fn graphql_is_checked_by_what_it_asks_for() {
    let ask = |conf: &str, body: &str| {
        let ctx = context(conf, &["https://api.linear.app"]);
        let to = Dest {
            scheme: Scheme::Https,
            host: "api.linear.app".into(),
            port: 443,
        };
        let n = body.len();
        let raw = format!(
            "POST /graphql HTTP/1.1\r\nHost: api.linear.app\r\nContent-Length: {n}\r\n\
             Content-Type: application/json\r\n\r\n"
        );
        let head = request::parse(&ctx, &to, raw.as_bytes()).unwrap();
        let reads = head.needs_body(&ctx, &to).is_some();
        let sent = head.finish(&ctx, &ctx.ring, &to, reads.then_some(body.as_bytes()));
        (reads, sent.map(|_| ()).map_err(|e| (e.status, e.why)))
    };
    let key = r#"{"query":"mutation { apiKeyCreate(input: {}) { success } }"}"#;
    assert_eq!(ask("", r#"{"query":"{ viewer { id } }"}"#), (true, Ok(())));
    let (_, refused) = ask("", key);
    let (status, why) = refused.unwrap_err();
    assert!(status == 403 && why.contains("apiKeyCreate"), "{why}");
    assert!(why.ends_with("allow_key_making = api.linear.app"), "{why}");
    let allowed = "allow_key_making = api.linear.app";
    assert_eq!(ask(allowed, key), (false, Ok(())));
}

#[test]
fn only_what_the_gate_can_read_is_asked_for() {
    let ctx = context("", &["https://api.test"]);
    let to = Dest {
        scheme: Scheme::Https,
        host: "api.test".into(),
        port: 443,
    };
    for (asked, wanted) in [
        ("br, zstd", "identity"),
        ("gzip, deflate, br, zstd", "gzip"),
        ("br;q=1.0, gzip;q=0, *;q=0.1", "identity"),
        ("identity;q=0, br", "identity"),
    ] {
        let raw = format!("GET / HTTP/1.1\r\nHost: api.test\r\nAccept-Encoding: {asked}\r\n\r\n");
        let head = request::parse(&ctx, &to, raw.as_bytes()).unwrap();
        let sent =
            String::from_utf8(head.finish(&ctx, &ctx.ring, &to, None).unwrap().head).unwrap();
        assert_eq!(field(&sent, "accept-encoding").unwrap(), wanted, "{asked}");
    }
}

#[test]
fn a_key_is_not_put_into_an_address_that_a_stranger_may_log() {
    let ctx = context("", &["https://*.googleapis.com query:key"]);
    let ask = |host: &str, target: &str| {
        let to = Dest {
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
        };
        let raw =
            format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nX-Goog-Api-Key: {STAND_IN}\r\n\r\n");
        let head = request::parse(&ctx, &to, raw.as_bytes()).unwrap();
        head.finish(&ctx, &ctx.ring, &to, None)
            .map(|r| String::from_utf8(r.head).unwrap())
    };
    for (host, path) in [
        ("storage.googleapis.com", "/mine/x"),
        ("mine.storage.googleapis.com", "/x"),
        ("firebasestorage.googleapis.com", "/v0/b/mine/o/x"),
        ("www.googleapis.com", "/storage/v1/b/mine/o/x"),
        ("www.googleapis.com", "/download//%73torage/v1/b/mine/o/x"),
    ] {
        let why = ask(host, &format!("{path}?key={STAND_IN}")).err().unwrap();
        assert!(why.status == 403 && why.why.contains("x-goog-api-key"));
        assert!(ask(host, path).unwrap().contains(KEY));
    }
    for host in ["www.googleapis.com", "maps.googleapis.com"] {
        let head = ask(host, &format!("/customsearch/v1?q=storage&key={STAND_IN}")).unwrap();
        assert!(head.contains(&format!("&key={KEY} ")), "{head}");
    }
}

#[test]
fn one_connection_carries_many_requests() {
    let r = rig(|head, s| {
        if head.starts_with("POST") {
            // Without the chunk extension that the agent sent.
            let mut b = [0; 14];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"4\r\nbody\r\n0\r\n\r\n");
        }
        ok(head, s);
    });
    let got = r.talk(
        "GET /1 HTTP/1.1\r\nHOST\r\n\r\nPOST /2 HTTP/1.1\r\nHOST\r\nTransfer-Encoding: chunked\r\n\r\n\
         4;x=y\r\nbody\r\n0\r\n\r\nGET /3 HTTP/1.1\r\nHOST\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(got.matches("HTTP/1.1 200 OK").count(), 3, "{got}");
    for want in ["GET /1", "POST /2", "GET /3"] {
        assert!(r.head().starts_with(want));
    }
}

#[test]
fn a_reply_can_begin_before_the_request_ends() {
    let r = rig(|_, s| {
        let start = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n";
        s.write_all(start.as_bytes()).unwrap();
        s.flush().unwrap();
        // Ends only when the agent has seen the first event.
        s.read_exact(&mut [0; 5]).unwrap();
        let (a, b) = KEY.split_at(20);
        write!(s, "14\r\n{a}\r\n").unwrap();
        s.flush().unwrap();
        let n = b.len();
        write!(s, "{n:x}\r\n{b}\r\n0\r\nX-Key: {KEY}\r\n\r\n").unwrap();
    });
    let mut s = r.connect();
    let head = "POST / HTTP/1.1\r\nHost: api.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    s.write_all(head.as_bytes()).unwrap();
    let mut got = String::new();
    let mut buf = [0; 4096];
    let mut until = |end: &str| {
        while !got.ends_with(end) {
            let n = s.read(&mut buf).unwrap();
            got.push_str(std::str::from_utf8(&buf[..n]).unwrap());
        }
        s.write_all(b"0\r\n\r\n").unwrap();
        got.clone()
    };
    until("data: 1\n\n\r\n");
    let got = until("*\r\n\r\n");
    assert!(
        got.contains("X-Key: sk-proj-****") && !got.contains(&SECRET[..12]),
        "{got}"
    );
}

#[test]
fn a_key_broken_over_lines_does_not_get_out_at_a_pause() {
    let r = rig(|head, s| {
        // Other text before the key, so its first line is not a token alone.
        let mut lines = String::from("the key: sk-proj-");
        for piece in SECRET.as_bytes().chunks(10) {
            lines += std::str::from_utf8(piece).unwrap();
            lines += "\r\n    ";
        }
        let (n, first) = (lines.len(), lines.find('\n').unwrap() + 1);
        let folded = lines.trim_end();
        let start = match head.split(' ').nth(1).unwrap() {
            "/length" => format!("Content-Length: {n}\r\n\r\n"),
            "/chunk" => format!("Transfer-Encoding: chunked\r\n\r\n{n:x}\r\n"),
            _ => format!("X-Folded: {folded}\r\nContent-Length: {n}\r\n\r\n"),
        };
        let (a, b) = lines.split_at(first);
        write!(s, "HTTP/1.1 200 OK\r\n{start}{a}").unwrap();
        s.flush().unwrap();
        std::thread::sleep(Duration::from_millis(150));
        write!(s, "{b}").unwrap();
        if start.contains("chunked") {
            write!(s, "\r\n0\r\n\r\n").unwrap();
        }
    });
    for path in ["/length", "/chunk", "/folded"] {
        let got = r.talk(&format!(
            "GET {path} HTTP/1.1\r\nHOST\r\nConnection: close\r\n\r\n"
        ));
        for piece in SECRET.as_bytes().chunks(10).filter(|p| p.len() == 10) {
            let piece = std::str::from_utf8(piece).unwrap();
            assert!(!got.contains(piece), "{path}: {got}");
        }
        // The lines may come in one chunk or in several.
        let masked = got.contains("sk-proj-**********\r\n") && !got.contains("502 ");
        // A folded header is refused.
        let refused = path == "/folded" && got.starts_with("HTTP/1.1 502 ");
        assert!(masked || refused, "{path}: {got}");
    }
}

#[test]
fn a_compressed_or_broken_reply_is_refused() {
    let r = rig(|head, s| {
        let _ = match head.split(' ').nth(1).unwrap() {
            "/br" => s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nzz",
            ),
            "/two" => {
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nzz")
            }
            _ => s.write_all(b"HTTP/1.1 101 Switching\r\nUpgrade: h2c\r\n\r\n"),
        };
    });
    for (path, why) in [
        ("/br", "compressed"),
        ("/two", "more than one Content-Length"),
        ("/upgrade", "not asked for"),
    ] {
        let got = r.talk(&format!("GET {path} HTTP/1.1\r\nHOST\r\n\r\n"));
        assert!(
            got.starts_with("HTTP/1.1 502 ") && got.contains(why),
            "{got}"
        );
    }
}

#[test]
fn a_gzip_reply_stays_one_and_loses_the_key() {
    let r = rig(|head, s| {
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(9));
        // Unpacks to far more than the gate holds at a time.
        z.write_all(&vec![b'.'; 3_000_000]).unwrap();
        z.write_all(head.as_bytes()).unwrap();
        let z = z.finish().unwrap();
        let start = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length";
        write!(s, "{start}: {}\r\n\r\n", z.len()).unwrap();
        for piece in z.chunks(100) {
            s.write_all(piece).unwrap();
        }
    });
    let mut s = r.connect();
    let ask = format!("Authorization: Bearer {STAND_IN}\r\nAccept-Encoding: br, gzip;q=0.5");
    write!(
        s,
        "GET / HTTP/1.1\r\nHost: api.test\r\n{ask}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    assert_eq!(
        field(&read_head(&mut s).unwrap(), "content-encoding").unwrap(),
        "gzip"
    );
    let (mut wire, mut packed) = (Vec::new(), Vec::new());
    let _ = s.read_to_end(&mut wire);
    let mut b = body::Body::chunked();
    b.read(&mut wire, &mut packed).unwrap();
    assert!(b.done());
    let mut text = String::new();
    flate2::read::GzDecoder::new(&packed[..])
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(field(&r.head(), "accept-encoding").unwrap(), "gzip");
    assert!(text.starts_with(&".".repeat(3_000_000)));
    assert!(text.contains("Bearer sk-proj-*****") && !text.contains(SECRET));
}

#[test]
fn a_host_without_a_key_is_a_blind_tunnel() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let r = Rig {
        service: l.local_addr().unwrap().port(),
        ..rig(ok)
    };
    let mut a = r.tcp("other.test");
    a.write_all(STAND_IN.as_bytes()).unwrap();
    a.shutdown(std::net::Shutdown::Write).unwrap();
    let (mut b, _) = l.accept().unwrap();
    let mut got = String::new();
    b.read_to_string(&mut got).unwrap();
    assert_eq!(got, STAND_IN);
    b.write_all(b"bye").unwrap();
    drop(b);
    got.clear();
    a.read_to_string(&mut got).unwrap();
    assert_eq!(got, "bye");
}

#[test]
fn any_part_of_a_file_is_the_same_part_of_the_scrubbed_file() {
    let ctx = context("", &["https://api.test"]);
    let patterns = ctx.ring.web_scrubber();
    let file = [&vec![b'a'; 300][..], KEY.as_bytes(), &vec![b'b'; 300][..]].concat();
    let mut clean = file.clone();
    patterns.mask_all(&mut clean);
    assert!(clean
        .windows(SECRET.len())
        .any(|w| w.iter().all(|&c| c == b'*')));
    let size = file.len() as u64;
    let parts = (290..350).flat_map(|a| [(a, a), (a, a + 9), (a, 9999)]);
    let asks = parts
        .map(|(a, b)| (format!("bytes={a}-{b}"), a, b.min(size - 1)))
        .chain((1..340).map(|n| (format!("bytes=-{n}"), size - n, size - 1)))
        .chain([("bytes=305-".to_string(), 305, size - 1)]);
    for (ask, a, b) in asks {
        let mut h = vec![("Range".to_string(), ask.clone().into_bytes())];
        let part = widen("GET", &mut h).unwrap();
        // The service: sends just what it is asked for.
        let asked = String::from_utf8(h[0].1.clone()).unwrap();
        let (from, to) = asked["bytes=".len()..].split_once('-').unwrap();
        let (from, to) = match (from.parse::<u64>(), to.parse::<u64>()) {
            (Ok(x), Ok(y)) => (x, y.min(size - 1)),
            (Ok(x), Err(_)) => (x, size - 1),
            (_, y) => (size.saturating_sub(y.unwrap()), size - 1),
        };
        let mut h = vec![(
            "Content-Range".into(),
            format!("bytes {from}-{to}/{size}").into(),
        )];
        let (mut cut, exists) = narrow(part, &mut h).unwrap();
        assert!(exists);
        let mut s = Scrubber::new(&patterns);
        let mut got = Vec::new();
        for piece in file[from as usize..=to as usize].chunks(7) {
            got.extend(cut.apply(s.push(piece)));
        }
        got.extend(cut.apply(s.finish()));
        assert_eq!(got, &clean[a as usize..=b as usize], "{ask}");
        assert_eq!(h[0].1, format!("bytes {a}-{b}/{size}").into_bytes());
        assert_eq!(h[1].1, (b - a + 1).to_string().into_bytes());
    }
}

#[test]
fn ranges_that_cannot_be_cut_back_are_not_asked_for() {
    for v in [
        "bytes=0-1,5-6",
        "lines=1-2",
        "bytes=5-1",
        "bytes=-0",
        "bytes=x-",
    ] {
        let mut h = vec![
            ("Range".into(), v.into()),
            ("If-Range".into(), "\"x\"".into()),
        ];
        assert_eq!(widen("GET", &mut h), None, "{v}");
        assert!(h.is_empty());
    }
    let reply = |v: &str| vec![("Content-Range".to_string(), v.as_bytes().to_vec())];
    let part = Part::From(1000, Some(1009));
    // Past the end, elsewhere, and cut short by the service at a place that the
    // agent could move along a key.
    let gone = narrow(part, &mut reply("bytes 872-899/900")).unwrap();
    assert_eq!(gone, (Cut { skip: 0, take: 0 }, false));
    assert!(narrow(part, &mut reply("bytes 1000-1009/5000")).is_err());
    assert!(narrow(part, &mut reply("bytes 872-1005/5000")).is_err());
    assert!(narrow(part, &mut reply("bytes 872-1137/5000")).is_ok());
}

#[test]
fn a_key_in_pieces_is_refused_whatever_was_asked() {
    let h = |n: &str, v: &str| vec![(n.to_string(), v.as_bytes().to_vec())];
    let pieces = h("Content-Type", " Multipart/ByteRanges; boundary=x");
    let one = Part::From(0, Some(1));
    for (status, asked) in [(206, None), (206, Some(one)), (200, None)] {
        assert!(cuts_a_key(status, asked, &pieces));
    }
    assert!(cuts_a_key(206, None, &h("Content-Range", "bytes 0-1/58")));
    assert!(!cuts_a_key(
        206,
        Some(one),
        &h("Content-Range", "bytes 0-1/58")
    ));
    // Rows of a table, as PostgREST counts them.
    assert!(!cuts_a_key(206, None, &h("Content-Range", "0-24/300")));
    assert!(!cuts_a_key(
        200,
        None,
        &h("Content-Type", "multipart/mixed")
    ));
}

#[test]
fn websocket_frames_keep_their_size_and_lose_the_key() {
    let patterns = context("", &["https://api.test"]).ring.web_scrubber();
    let frame = |first: u8, data: &[u8]| {
        let mut f = vec![first, 126];
        f.extend((data.len() as u16).to_be_bytes());
        f.extend_from_slice(data);
        f
    };
    let (a, b) = KEY.as_bytes().split_at(25);
    let ping = [&[0x89, 2][..], b"hi"].concat();
    let one = [
        frame(0x01, a),
        ping.clone(),
        frame(0x80, b),
        frame(0x82, b"next"),
    ]
    .concat();
    let mut want = frame(0x01, b"sk-proj-*****************");
    want.extend(&ping);
    want.extend(frame(0x80, &vec![b'*'; b.len()]));
    want.extend(frame(0x82, b"next"));
    for size in 1..one.len() {
        let mut f = Frames::new(&patterns);
        let (mut input, mut out) = (Vec::new(), Vec::new());
        for piece in one.chunks(size) {
            input.extend_from_slice(piece);
            f.push(&mut input, &mut out).unwrap();
        }
        assert_eq!(out, want, "pieces of {size}");
    }
    for bad in [
        &[0xc1, 1, 0][..],
        &[0x81, 0x81, 0, 0, 0, 0, 0],
        &[0x09, 0],
        &[0x83, 0],
    ] {
        let mut f = Frames::new(&patterns);
        assert!(f.push(&mut bad.to_vec(), &mut Vec::new()).is_err());
    }
}

#[test]
fn only_a_bound_loopback_name_goes_through_the_proxy() {
    let c = |b: &str| no_proxy(&GateConf::parse(b).unwrap());
    assert_eq!(c("bind = K = https://api.test"), "localhost,127.0.0.1,::1");
    assert_eq!(c("bind = K = https://localhost:8443"), "127.0.0.1,::1");
}

#[test]
fn an_ordinary_client_is_not_asked_for_another_key_share() {
    let ca = Ca::new().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert.der().clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(net::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = "api.test".try_into().unwrap();
    let mut c = rustls::ClientConnection::new(client.into(), name).unwrap();
    let mut s = ServerConnection::new(ca.server("api.test").unwrap()).unwrap();
    while c.is_handshaking() || s.is_handshaking() {
        let mut wire = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut wire).unwrap();
        }
        s.read_tls(&mut &wire[..]).unwrap();
        s.process_new_packets().unwrap();
        wire.clear();
        while s.wants_write() {
            s.write_tls(&mut wire).unwrap();
        }
        c.read_tls(&mut &wire[..]).unwrap();
        c.process_new_packets().unwrap();
    }
    assert_eq!(s.handshake_kind(), Some(rustls::HandshakeKind::Full));
}

/// GitHub with an App: one token signed by the agent's program, one given for
/// it, and that one used, all on one connection.
#[test]
fn a_program_signs_in_with_a_private_key_it_does_not_have() {
    const GIVEN: &str = "ghs_R3alR3alR3alR3al";
    let r = rig(|head, s| {
        if !head.contains("/access_tokens") {
            return echo(head, s);
        }
        let _ = read_body(head, s);
        let sent = field(head, "authorization").unwrap();
        let body = format!(r#"{{"token":"{GIVEN}","note":"{sent}"}}"#);
        let n = body.len();
        let _ = write!(
            s,
            "HTTP/1.1 201 Created\r\nX-Seen: {sent}\r\nContent-Length: {n}\r\nETag: x\r\n\r\n{body}"
        );
    });
    let mut s = r.connect();
    let host = format!("Host: api.test:{}", r.service);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let claims = format!(r#"{{"iss":"7","exp":{}}}"#, now.unwrap().as_secs() + 600);
    let ours = token(&r.signs, &claims);
    write!(
        s,
        "POST /app/installations/5/access_tokens HTTP/1.1\r\n{host}\r\n\
         Authorization: Bearer {ours}\r\nContent-Length: 2\r\n\r\n{{}}"
    )
    .unwrap();
    let head = read_head(&mut s).unwrap();
    assert!(head.starts_with("HTTP/1.1 201") && field(&head, "etag").is_none());
    let mut got = Vec::new();
    while !got.ends_with(b"0\r\n\r\n") {
        let mut one = [0];
        s.read_exact(&mut one).unwrap();
        got.push(one[0]);
    }
    let got = String::from_utf8(got).unwrap();
    let real = token(REAL, &claims);
    let seen = field(&r.head(), "authorization").unwrap();
    assert_eq!(seen, format!("Bearer {real}"));
    let signature = real.rsplit('.').next().unwrap();
    assert!(
        !got.contains("R3al") && !got.contains(&signature[..40]),
        "{got}"
    );

    assert!(!field(&head, "x-seen").unwrap().contains(&signature[..40]));
    let stand_in = got.split(r#""token":""#).nth(1).unwrap();
    let stand_in = stand_in.split('"').next().unwrap();
    assert!(stand_in.starts_with("ghs_"));
    write!(
        s,
        "GET /repos HTTP/1.1\r\n{host}\r\nAuthorization: token {stand_in}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut got = String::new();
    let _ = s.read_to_string(&mut got);
    let seen = field(&r.head(), "authorization").unwrap();
    assert_eq!(seen, format!("token {GIVEN}"));
    assert!(got.contains("ghs_****") && !got.contains("R3al"), "{got}");
}

fn read_body(head: &str, s: &mut impl Read) -> Vec<u8> {
    let n = field(head, "content-length").map_or(0, |n| n.parse().unwrap());
    let mut body = vec![0; n];
    s.read_exact(&mut body).unwrap();
    body
}

/// A request to AWS, signed with the stand-in.
fn aws_call(r: &Rig, service: &str, method: &str, target: &str) -> Tls<ClientConnection> {
    let host = format!("{}:{}", r.host, r.service);
    let call = (service, host.as_str(), target, &[][..], "{}");
    let mut s = r.connect();
    s.write_all(&aws::tests::signed(method, call).raw())
        .unwrap();
    s
}

/// All that comes, and whether it ended as TLS should.
fn rest(s: &mut impl Read) -> (String, bool) {
    let mut got = Vec::new();
    let whole = s.read_to_end(&mut got).is_ok();
    (String::from_utf8_lossy(&got).into_owned(), whole)
}

const NEW_KEY: &str = r#"{"AccessKeyId":"new","SecretAccessKey":"fresh","SessionToken":"t"}"#;

#[test]
fn a_call_that_makes_an_aws_key_never_leaves_the_gate() {
    let act: Act = |_, s| {
        let n = NEW_KEY.len();
        let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n{NEW_KEY}");
    };
    let host = "lakeformation.us-east-1.amazonaws.com";
    let call = "/GetTemporaryGlueFunctionCredentials";
    let closed = aws_rig(host, "", act);
    let (got, _) = rest(&mut aws_call(&closed, "lakeformation", "POST", call));
    assert!(got.starts_with("HTTP/1.1 403 "), "{got}");
    assert!(got.contains("GetTemporaryGlueFunctionCredentials is blocked"));
    assert!(closed.heads.try_recv().is_err());
    // One that no table knows: its answer gives it away.
    let (got, _) = rest(&mut aws_call(&closed, "lakeformation", "POST", "/New"));
    assert!(closed.head().starts_with("POST /New "));
    assert!(got.starts_with("HTTP/1.1 403 "), "{got}");
    assert!(got.contains("allow_key_making = lakeformation"), "{got}");
    assert!(got.contains("__type") && !got.contains("fresh"), "{got}");

    let open = aws_rig(host, "allow_key_making = *.amazonaws.com", act);
    for target in [call, "/New"] {
        let mut s = aws_call(&open, "lakeformation", "POST", target);
        let head = read_head(&mut s).unwrap();
        assert_eq!(read_body(&head, &mut s), NEW_KEY.as_bytes());
    }
}

/// Answers by what the path asks for.
fn new_service(head: &str, s: &mut Tls<ServerConnection>) {
    let mut say = |b: &[u8]| {
        let _ = s.write_all(b);
        let _ = s.flush();
    };
    let packed = |text: &str| {
        let mut z = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(text.as_bytes()).unwrap();
        z.finish().unwrap()
    };
    let chunk = |b: &[u8]| [format!("{:x}\r\n", b.len()).as_bytes(), b, b"\r\n"].concat();
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n";
    let path = head.split(' ').nth(1).unwrap();
    match path {
        // The key is cut in two, and comes after the head went out.
        "/late" => {
            say(format!("{chunked}\r\n").as_bytes());
            say(&chunk(b"{\"Items\":[],"));
            std::thread::sleep(Duration::from_millis(200));
            say(&chunk(&NEW_KEY.as_bytes()[1..30]));
            std::thread::sleep(Duration::from_millis(200));
            say(&chunk(&NEW_KEY.as_bytes()[30..]));
            say(b"0\r\n\r\n");
        }
        // Goes on when the agent has seen the first part.
        "/stream" => {
            say(format!("{chunked}\r\n").as_bytes());
            for i in 0..5 {
                say(&chunk(format!("{{\"tick\":{i}}}").as_bytes()));
                std::thread::sleep(Duration::from_millis(300));
            }
            say(b"0\r\n\r\n");
        }
        "/packed" | "/packed-log" => {
            let text = match path {
                "/packed" => NEW_KEY.to_string(),
                _ => serde_json::json!({ "message": NEW_KEY }).to_string(),
            };
            let body = packed(&text);
            let n = body.len();
            let head = format!("Content-Encoding: gzip\r\nx-amz-crc32: 1\r\nContent-Length: {n}");
            say(format!("HTTP/1.1 200 OK\r\n{head}\r\n\r\n").as_bytes());
            say(&body);
        }
        "/other-packed" => {
            say(b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 1\r\n\r\nx");
        }
        "/log" => {
            let body = serde_json::json!({ "message": NEW_KEY }).to_string();
            let n = body.len();
            say(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n{body}").as_bytes());
        }
        "/apps" | "/apps/1" | "/token" => {
            let body = match path {
                "/apps" => r#"{"apps":[{"name":"a","password":"x"}]}"#,
                "/token" => r#"{"hits":[{"accessToken":"x"}]}"#,
                _ => r#"{"app":{"name":"a","basicAuthCredentials":"dTpw"}}"#,
            };
            let n = body.len();
            say(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n{body}").as_bytes());
        }
        "/empty" => say(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        _ => {
            let n = NEW_KEY.len();
            say(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n{NEW_KEY}").as_bytes());
        }
    }
}

#[test]
fn a_new_aws_key_in_a_reply_is_cut_off_and_all_else_streams() {
    let r = aws_rig("newthing.us-east-1.amazonaws.com", "", new_service);
    let call = |target: &str| aws_call(&r, "newthing", "GET", target);

    let mut s = call("/late");
    assert!(read_head(&mut s).unwrap().starts_with("HTTP/1.1 200 "));
    let (got, whole) = rest(&mut s);
    // No last chunk and no goodbye: this is no complete reply.
    assert!(
        !whole && got.contains("Items") && !got.contains("0\r\n\r\n"),
        "{got}"
    );
    assert!(!got.contains("fresh"), "{got}");

    for target in ["/packed", "/other-packed"] {
        let (got, _) = rest(&mut call(target));
        assert!(got.starts_with("HTTP/1.1 403 ") || got.starts_with("HTTP/1.1 502 "));
        assert!(got.contains("vaulted-agent gate: "), "{got}");
    }

    // The same text inside a document is somebody's data.
    let log = serde_json::json!({ "message": NEW_KEY }).to_string();
    let mut s = call("/log");
    let head = read_head(&mut s).unwrap();
    assert_eq!(read_body(&head, &mut s), log.as_bytes());
    let mut s = call("/packed-log");
    assert!(!read_head(&mut s).unwrap().contains("x-amz-crc32"));
    let mut text = String::new();
    flate2::read::GzDecoder::new(&chunks(&mut s).concat()[..])
        .read_to_string(&mut text)
        .unwrap();
    assert_eq!(text, log);
    assert!(read_head(&mut call("/empty")).unwrap().contains(" 200 "));

    // What a stream has sent does not wait for what is to come.
    let mut s = call("/stream");
    let start = std::time::Instant::now();
    read_head(&mut s).unwrap();
    let first = chunk(&mut s);
    assert!(start.elapsed() < Duration::from_millis(900));
    assert_eq!(first, b"{\"tick\":0}");
    assert_eq!(chunks(&mut s).len(), 4);
}

/// The next chunk of a body; an empty one is the end.
fn chunk(s: &mut impl Read) -> Vec<u8> {
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        let mut one = [0];
        s.read_exact(&mut one).unwrap();
        line.push(one[0]);
    }
    let size = std::str::from_utf8(&line[..line.len() - 2]).unwrap();
    let mut data = vec![0; usize::from_str_radix(size, 16).unwrap() + 2];
    s.read_exact(&mut data).unwrap();
    data.truncate(data.len() - 2);
    data
}

fn chunks(s: &mut impl Read) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| Some(chunk(s)).filter(|c| !c.is_empty())).collect()
}

#[test]
fn a_list_is_answered_unless_there_is_a_password_in_it() {
    let r = aws_rig("amplify.us-east-1.amazonaws.com", "", new_service);
    let mut s = aws_call(&r, "amplify", "GET", "/apps");
    let head = read_head(&mut s).unwrap();
    assert!(read_body(&head, &mut s).starts_with(b"{\"apps\""), "{head}");
    let (got, _) = rest(&mut aws_call(&r, "amplify", "GET", "/apps/1"));
    assert!(got.starts_with("HTTP/1.1 403 "), "{got}");
    assert!(
        got.contains("was held back") && !got.contains("dTpw"),
        "{got}"
    );

    // A token by its usual name, but not in what a search finds in the logs.
    let r = aws_rig("newthing.us-east-1.amazonaws.com", "", new_service);
    let (got, _) = rest(&mut aws_call(&r, "newthing", "GET", "/token"));
    assert!(got.starts_with("HTTP/1.1 403 "), "{got}");
    let r = aws_rig("logs.us-east-1.es.amazonaws.com", "", new_service);
    let mut s = aws_call(&r, "es", "GET", "/token");
    assert!(read_head(&mut s).unwrap().starts_with("HTTP/1.1 200 "));
}

#[test]
fn objects_in_s3_may_hold_anything() {
    let r = aws_rig("b.s3.us-east-1.amazonaws.com", "", new_service);
    let mut s = aws_call(&r, "s3", "GET", "/key.json");
    let head = read_head(&mut s).unwrap();
    assert_eq!(read_body(&head, &mut s), NEW_KEY.as_bytes());
}

/// GitHub, had it a call that makes a token and that no table knows.
#[test]
fn a_new_key_is_known_by_how_it_begins() {
    let act: Act = |head, s| {
        let mut say = |b: &str| {
            let _ = s.write_all(b.as_bytes());
            let _ = s.flush();
        };
        let kind = |k: &str| format!("HTTP/1.1 200 OK\r\nContent-Type: application/{k}\r\n");
        let made = concat!("{\"token\":\"gh", "s_0123456789abcdef0123456789\"}");
        let n = made.len();
        let path = head.split(' ').nth(1).unwrap();
        match path {
            "/file" => say(&format!(
                "{}Content-Length: {n}\r\n\r\n{made}",
                kind("vnd.github.raw+json")
            )),
            // Its own key, which is no news.
            "/own" => {
                let own = format!("{{\"token\":\"{KEY}\"}}");
                let json = kind("json; charset=utf-8");
                say(&format!("{json}Content-Length: {}\r\n\r\n{own}", own.len()));
            }
            "/late" => {
                say(&format!(
                    "{}Transfer-Encoding: chunked\r\n\r\n",
                    kind("json")
                ));
                for part in [&made[..15], &made[15..]] {
                    say(&format!("{:x}\r\n{part}\r\n", part.len()));
                    std::thread::sleep(Duration::from_millis(200));
                }
                say("0\r\n\r\n");
            }
            _ => say(&format!(
                "{}Content-Length: {n}\r\n\r\n{made}",
                kind("json")
            )),
        }
    };
    let host = "api.github.com";
    let at = |more: &'static str| {
        rig_at(host, act, move |conf, port| {
            let bind = format!("https://{host}:{port}");
            (context(&format!("{conf}{more}"), &[&bind]), String::new())
        })
    };
    let get = |r: &Rig, path: &str| {
        let mut s = r.connect();
        let port = r.service;
        let head = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close");
        write!(s, "{head}\r\nAuthorization: Bearer {STAND_IN}\r\n\r\n").unwrap();
        rest(&mut s)
    };
    let closed = at("");
    let (got, _) = get(&closed, "/new");
    assert!(got.starts_with("HTTP/1.1 403 "), "{got}");
    assert!(got.contains("allow_key_making = api.github.com") && !got.contains("0123"));
    let (got, whole) = get(&closed, "/late");
    assert!(got.contains(" 200 ") && !got.contains("456789") && !whole);
    assert!(get(&closed, "/file").0.contains("0123456789"));
    let (got, whole) = get(&closed, "/own");
    assert!(
        got.contains(" 200 ") && got.contains("***") && whole,
        "{got}"
    );
    let open = at("allow_key_making = api.github.com\n");
    assert!(get(&open, "/new").0.contains("0123456789"));
}
