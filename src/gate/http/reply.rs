//! From what the service answered to what the agent is told. The head built
//! here is not scrubbed yet.

use super::body::{content_length, is_chunked, Body};
use super::head;
use super::range::{self, Cut};
use super::request::Expected;

pub struct Reply {
    pub head: Vec<u8>,
    pub then: Then,
    /// The connection ends with this reply.
    pub close: bool,
}

pub enum Then {
    /// Nothing for the agent; the reply proper is still to come.
    Skip,
    /// `100 Continue`: pass it on, and wait for the reply proper.
    Continue,
    Websocket,
    Body {
        body: Body,
        /// How it goes out; it may have come in otherwise.
        chunked: bool,
        /// It is compressed, and has to be read, scrubbed and packed again.
        gzip: bool,
        /// Its type is plain JSON, which that of a file from a repository is not.
        json: bool,
        cut: Option<Cut>,
    },
}

/// Read a complete reply head. `close` says the connection cannot be used again
/// whatever the service thinks.
pub fn read(raw: &[u8], asked: &Expected, close: bool) -> Result<Reply, &'static str> {
    let (line, mut h) = head::parse(raw)?;
    let (modern, mut status, reason) = head::status_line(line)?;
    let mut reason = reason.to_vec();
    let write = |status: u16, reason: &[u8], h: &head::Headers| {
        head::write(
            &[format!("HTTP/1.1 {status} ").as_bytes(), reason].concat(),
            h,
        )
    };

    let connection = head::words(&h, "connection");
    let upgrade = head::words(&h, "upgrade");
    if status == 101 {
        if !asked.websocket || upgrade != ["websocket"] {
            return Err("it switched to a protocol that was not asked for");
        }
        if head::all(&h, "sec-websocket-extensions").next().is_some() {
            return Err("it uses a websocket extension that was not asked for");
        }
        head::strip_hop(&mut h);
        head::set(&mut h, "Connection", "Upgrade");
        head::set(&mut h, "Upgrade", "websocket");
        return Ok(Reply {
            head: write(status, &reason, &h),
            then: Then::Websocket,
            close: true,
        });
    }
    if status < 200 {
        let go = status == 100 && asked.waits;
        return Ok(Reply {
            head: b"HTTP/1.1 100 Continue\r\n\r\n".to_vec(),
            then: if go { Then::Continue } else { Then::Skip },
            close: false,
        });
    }

    let mut chunked = is_chunked(&h)?;
    let length = if chunked {
        None
    } else {
        content_length(&h, true)?
    };
    let mut body = if asked.head_only || matches!(status, 204 | 304) {
        chunked = false;
        Body::length(0)
    } else if chunked {
        Body::chunked()
    } else if let Some(n) = length {
        Body::length(n)
    } else {
        // Sent on in chunks, so that its end can be told from a broken line.
        chunked = true;
        Body::until_close()
    };
    let has_body = !body.done();
    let mut gzip = false;
    if has_body {
        let coded: Vec<String> = head::words(&h, "content-encoding")
            .into_iter()
            .filter(|e| !["identity", "aws-chunked", "utf-8", "none"].contains(&e.as_str()))
            .collect();
        match &coded[..] {
            _ if asked.exact && asked.catch.is_none() => {}
            [] => {}
            // A part of something compressed cannot be read by itself.
            [one]
                if asked.token.is_none()
                    && ["gzip", "x-gzip"].contains(&one.as_str())
                    && status != 206 =>
            {
                gzip = true;
                chunked = true;
                let sums = ["content-length", "content-md5", "digest", "x-amz-crc32"];
                head::remove(&mut h, &sums);
            }
            _ => {
                return Err("it is compressed in a way that was not asked for, \
                     so it cannot be checked for keys")
            }
        }
        if asked.token.is_some() {
            // It is written anew.
            chunked = true;
            head::remove(&mut h, &["content-md5", "digest", "etag"]);
        }
        if chunked {
            head::remove(&mut h, &["content-length"]);
        }
    }

    let json = head::words(&h, "content-type")
        .first()
        .is_some_and(|t| t.split(';').next() == Some("application/json"));
    let close = close
        || body.is_until_close()
        || if modern {
            connection.iter().any(|w| w == "close")
        } else {
            !connection.iter().any(|w| w == "keep-alive")
        };
    head::strip_hop(&mut h);
    // Would send the agent past the gate, over HTTP/3.
    head::remove(&mut h, &["alt-svc"]);

    if !asked.exact && range::cuts_a_key(status, asked.part, &h) {
        return Err("it sent pieces of a file that were not asked for, \
             and a key in pieces cannot be recognised");
    }
    let mut cut = None;
    if let (206, Some(part)) = (status, asked.part) {
        let (c, exists) = range::narrow(part, &mut h)?;
        if !exists {
            status = 416;
            reason = b"Range Not Satisfiable".to_vec();
        }
        if has_body {
            cut = Some(c);
            chunked = false;
        }
    }
    if !has_body {
        body = Body::length(0);
    } else if chunked {
        head::set(&mut h, "Transfer-Encoding", "chunked");
    }
    if close {
        head::set(&mut h, "Connection", "close");
    }
    Ok(Reply {
        head: write(status, &reason, &h),
        then: Then::Body {
            body,
            chunked,
            gzip,
            json,
            cut,
        },
        close,
    })
}
