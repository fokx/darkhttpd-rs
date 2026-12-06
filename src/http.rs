use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

use crate::config::{Config, PKGNAME, password_equal};
use crate::sys::{
    self, AcceptResult, IoResult, clf_date, dir_mtime_str, is_running, now_secs,
    open_readonly_nonblock, recv_bytes, rfc1123_date, send_bytes, send_from_file, syslog_info,
    xclose,
};

pub const MAX_REQUEST_LENGTH: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnState {
    RecvRequest,
    SendHeader,
    SendReply,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyType {
    Generated,
    FromFile,
}

pub struct Connection {
    pub socket: RawFd,
    pub client_ip: String,
    pub last_active: Instant,
    pub state: ConnState,

    pub request: Vec<u8>,
    pub method: Option<Vec<u8>>,
    pub url: Option<Vec<u8>>,
    pub referer: Option<Vec<u8>>,
    pub user_agent: Option<Vec<u8>>,
    pub authorization: Option<Vec<u8>>,
    pub forwarded_for: Option<Vec<u8>>,
    pub range_begin: i64,
    pub range_end: i64,
    pub range_begin_given: bool,
    pub range_end_given: bool,

    pub header: Vec<u8>,
    pub header_sent: usize,
    pub header_only: bool,
    pub http_code: u16,
    pub conn_close: bool,

    pub reply_type: ReplyType,
    pub reply: Vec<u8>,
    pub reply_fd: RawFd,
    pub reply_start: u64,
    pub reply_length: u64,
    pub reply_sent: u64,
    pub total_sent: u64,
}

impl Connection {
    pub fn new(socket: RawFd, client_ip: String) -> Self {
        Self {
            socket,
            client_ip,
            last_active: Instant::now(),
            state: ConnState::RecvRequest,
            request: Vec::new(),
            method: None,
            url: None,
            referer: None,
            user_agent: None,
            authorization: None,
            forwarded_for: None,
            range_begin: 0,
            range_end: 0,
            range_begin_given: false,
            range_end_given: false,
            header: Vec::new(),
            header_sent: 0,
            header_only: false,
            http_code: 0,
            conn_close: true,
            reply_type: ReplyType::Generated,
            reply: Vec::new(),
            reply_fd: -1,
            reply_start: 0,
            reply_length: 0,
            reply_sent: 0,
            total_sent: 0,
        }
    }

    fn reset_for_keepalive(&mut self) {
        self.request.clear();
        self.method = None;
        self.url = None;
        self.referer = None;
        self.user_agent = None;
        self.authorization = None;
        self.forwarded_for = None;
        self.range_begin = 0;
        self.range_end = 0;
        self.range_begin_given = false;
        self.range_end_given = false;
        self.header.clear();
        self.header_sent = 0;
        self.header_only = false;
        self.http_code = 0;
        self.conn_close = true;
        self.reply_type = ReplyType::Generated;
        self.reply.clear();
        if self.reply_fd != -1 {
            xclose(self.reply_fd);
            self.reply_fd = -1;
        }
        self.reply_start = 0;
        self.reply_length = 0;
        self.reply_sent = 0;
        self.total_sent = 0;
        self.state = ConnState::RecvRequest;
    }

    fn close_fds(&mut self) {
        if self.reply_fd != -1 {
            xclose(self.reply_fd);
            self.reply_fd = -1;
        }
        if self.socket != -1 {
            xclose(self.socket);
            self.socket = -1;
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close_fds();
    }
}

pub fn urldecode(url: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(url.len());
    let mut i = 0;
    while i < url.len() {
        if url[i] == b'%'
            && i + 2 < url.len()
            && url[i + 1].is_ascii_hexdigit()
            && url[i + 2].is_ascii_hexdigit()
        {
            let hi = hex_to_digit(url[i + 1]);
            let lo = hex_to_digit(url[i + 2]);
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(url[i]);
            i += 1;
        }
    }
    out
}

fn hex_to_digit(b: u8) -> u8 {
    match b {
        b'A'..=b'F' => b - b'A' + 10,
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'0',
    }
}

pub fn normalize_path(url: &mut Vec<u8>) {
    let mut pos = if url.starts_with(b"http://") {
        7
    } else if url.starts_with(b"https://") {
        8
    } else {
        return;
    };
    while pos < url.len() && url[pos] != b'/' {
        pos += 1;
    }
    url.drain(..pos);
}

pub fn make_safe_url(url: &[u8]) -> Option<Vec<u8>> {
    if url.first() != Some(&b'/') || url.contains(&0) {
        return None;
    }

    let mut out = Vec::with_capacity(url.len());
    let mut i = 0;
    let len = url.len();

    while i < len {
        if url[i] != b'/' {
            out.push(url[i]);
            i += 1;
        } else {
            i += 1;
            if i < len && url[i] == b'/' {
                // Collapse repeated slashes on subsequent iterations.
            } else if i >= len || url[i] != b'.' {
                out.push(b'/');
            } else if i + 1 >= len || url[i + 1] == b'/' {
                // Single-dot component.
                i += 1;
            } else if url[i + 1] == b'.' && (i + 2 >= len || url[i + 2] == b'/') {
                // Double-dot component.
                i += 2;
                if out.is_empty() {
                    return None;
                }
                while let Some(c) = out.pop() {
                    if c == b'/' {
                        break;
                    }
                }
            } else {
                out.push(b'/');
            }
        }
    }

    if out.is_empty() {
        out.push(b'/');
    }
    Some(out)
}

pub fn parse_field(request: &[u8], field: &[u8]) -> Option<Vec<u8>> {
    debug_assert!(field.starts_with(b"\n"));
    let req = match request.iter().position(|&b| b == 0) {
        Some(nul) => &request[..nul],
        None => request,
    };
    let pos = req
        .windows(field.len())
        .position(|w| w.eq_ignore_ascii_case(field))?;
    let start = pos + field.len();
    let end = req[start..]
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .map_or(req.len(), |offset| start + offset);
    Some(req[start..end].to_vec())
}

pub fn urlencode(src: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(src.len());
    for &b in src {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[((b >> 4) & 0xF) as usize] as char);
            out.push(HEX[(b & 0xF) as usize] as char);
        }
    }
    out
}

pub fn logencode(src: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(src.len());
    for &b in src {
        if b <= 0x1F || b >= 0x7F || b == b'"' {
            out.push('%');
            out.push(HEX[((b >> 4) & 0xF) as usize] as char);
            out.push(HEX[(b & 0xF) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

pub fn append_html_escaped(dst: &mut Vec<u8>, src: &[u8]) {
    for &b in src {
        match b {
            b'<' => dst.extend_from_slice(b"&lt;"),
            b'>' => dst.extend_from_slice(b"&gt;"),
            b'&' => dst.extend_from_slice(b"&amp;"),
            b'\'' => dst.extend_from_slice(b"&apos;"),
            b'"' => dst.extend_from_slice(b"&quot;"),
            _ => dst.push(b),
        }
    }
}

pub fn humanize_size(size: u64) -> String {
    const SUFFIX: &[u8] = b" KMGTPE";
    let mut val = size as f64;
    let mut i = 0;
    while val >= 1024.0 && i < SUFFIX.len() - 2 {
        val /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{size:10}")
    } else {
        format!("{val:9.1}{}", SUFFIX[i] as char)
    }
}

fn generated_on(cfg: &Config, date: &str) -> String {
    if cfg.want_server_id {
        format!("Generated by {PKGNAME} on {date}\n")
    } else {
        String::new()
    }
}

fn keep_alive_header(cfg: &Config, conn_close: bool) -> &str {
    if conn_close {
        "Connection: close\r\n"
    } else {
        &cfg.keep_alive_field
    }
}

fn default_reply(
    conn: &mut Connection,
    errcode: u16,
    errname: &str,
    reason: &str,
    cfg: &Config,
    now: i64,
) {
    let date = rfc1123_date(now);
    let gen_str = generated_on(cfg, &date);
    let body = format!(
        "<!DOCTYPE html><html><head><title>{errcode} {errname}</title></head><body>\n\
         <h1>{errname}</h1>\n\
         {reason}\n\
         <hr>\n\
         {gen_str}\
         </body></html>\n"
    );
    conn.reply = body.into_bytes();
    conn.reply_length = conn.reply.len() as u64;
    conn.reply_type = ReplyType::Generated;
    conn.http_code = errcode;
    conn.reply_start = 0;

    let auth_header = if cfg.auth_key.is_some() {
        "WWW-Authenticate: Basic realm=\"User Visible Realm\"\r\n"
    } else {
        ""
    };

    let hdr = format!(
        "HTTP/1.1 {errcode} {errname}\r\n\
         Date: {date}\r\n\
         {}\
         Accept-Ranges: bytes\r\n\
         {}\
         {}\
         Content-Length: {}\r\n\
         Content-Type: text/html; charset=UTF-8\r\n\
         {auth_header}\
         \r\n",
        cfg.server_hdr,
        keep_alive_header(cfg, conn.conn_close),
        cfg.custom_hdrs,
        conn.reply_length,
    );
    conn.header = hdr.into_bytes();
}

fn redirect(conn: &mut Connection, location: &[u8], cfg: &Config, now: i64) {
    let date = rfc1123_date(now);
    let gen_str = generated_on(cfg, &date);
    let loc_str = String::from_utf8_lossy(location);
    let body = format!(
        "<!DOCTYPE html><html><head><title>301 Moved Permanently</title></head><body>\n\
         <h1>Moved Permanently</h1>\n\
         Moved to: <a href=\"{loc_str}\">{loc_str}</a>\n\
         <hr>\n\
         {gen_str}\
         </body></html>\n"
    );
    conn.reply = body.into_bytes();
    conn.reply_length = conn.reply.len() as u64;
    conn.reply_type = ReplyType::Generated;
    conn.http_code = 301;

    let mut hdr = Vec::with_capacity(256);
    hdr.extend_from_slice(b"HTTP/1.1 301 Moved Permanently\r\nDate: ");
    hdr.extend_from_slice(date.as_bytes());
    hdr.extend_from_slice(b"\r\n");
    hdr.extend_from_slice(cfg.server_hdr.as_bytes());
    hdr.extend_from_slice(b"Location: ");
    hdr.extend_from_slice(location);
    hdr.extend_from_slice(b"\r\n");
    hdr.extend_from_slice(keep_alive_header(cfg, conn.conn_close).as_bytes());
    hdr.extend_from_slice(cfg.custom_hdrs.as_bytes());
    hdr.extend_from_slice(format!("Content-Length: {}\r\n", conn.reply_length).as_bytes());
    hdr.extend_from_slice(b"Content-Type: text/html; charset=UTF-8\r\n\r\n");
    conn.header = hdr;
}

fn parse_range_field(conn: &mut Connection) {
    let Some(range) = parse_field(&conn.request, b"\nRange: bytes=") else {
        return;
    };

    let len = range.len();
    let mut b2 = 0;
    while b2 < len && range[b2].is_ascii_digit() {
        b2 += 1;
    }
    if b2 == len || range[b2] != b'-' {
        return;
    }
    if b2 > 0 {
        if let Ok(val) = std::str::from_utf8(&range[..b2])
            .unwrap_or("")
            .parse::<i64>()
        {
            conn.range_begin_given = true;
            conn.range_begin = val;
        } else {
            return;
        }
    }

    b2 += 1;
    let b1 = b2;
    while b2 < len && range[b2].is_ascii_digit() {
        b2 += 1;
    }
    if b2 != len && range[b2] != b',' {
        return;
    }
    if b1 != b2 {
        if let Ok(val) = std::str::from_utf8(&range[b1..b2])
            .unwrap_or("")
            .parse::<i64>()
        {
            conn.range_end_given = true;
            conn.range_end = val;
        }
    }
}

pub fn parse_request(conn: &mut Connection, cfg: &Config) -> bool {
    let req = &conn.request;
    let len = req.len();

    let mut b1 = 0;
    while b1 < len && req[b1] != b' ' {
        b1 += 1;
    }
    let mut method = req[..b1].to_vec();
    if method.contains(&0) {
        return false;
    }
    method.make_ascii_uppercase();
    conn.method = Some(method);

    while b1 < len && req[b1] == b' ' {
        b1 += 1;
    }
    if b1 == len {
        return false;
    }

    let mut b2 = b1 + 1;
    while b2 < len && req[b2] != b' ' && req[b2] != b'\r' && req[b2] != b'\n' {
        if req[b2] == 0 {
            return false;
        }
        b2 += 1;
    }
    conn.url = Some(req[b1..b2].to_vec());

    if b2 < len && req[b2] == b' ' {
        b1 = b2;
        while b1 < len && req[b1] == b' ' {
            b1 += 1;
        }
        b2 = b1 + 1;
        while b2 < len && req[b2] != b' ' && req[b2] != b'\r' && req[b2] != b'\n' {
            b2 += 1;
        }
        if b2 >= len || (req[b2] != b'\r' && req[b2] != b'\n') {
            return false;
        }
        let proto = &req[b1..b2];
        if proto.eq_ignore_ascii_case(b"HTTP/1.1") {
            conn.conn_close = false;
        } else if !proto.eq_ignore_ascii_case(b"HTTP/1.0") {
            return false;
        }
    }

    if let Some(conn_hdr) = parse_field(req, b"\nConnection: ") {
        if conn_hdr.eq_ignore_ascii_case(b"close") {
            conn.conn_close = true;
        } else if conn_hdr.eq_ignore_ascii_case(b"keep-alive") {
            conn.conn_close = false;
        }
    }

    if !cfg.want_keepalive {
        conn.conn_close = true;
    }

    conn.referer = parse_field(req, b"\nReferer: ");
    conn.user_agent = parse_field(req, b"\nUser-Agent: ");
    conn.authorization = parse_field(req, b"\nAuthorization: ");
    if cfg.trusted_ip.is_some() {
        conn.forwarded_for = parse_field(req, b"\nX-Forwarded-For: ");
    }
    parse_range_field(conn);
    true
}

fn needs_https_redirect(conn: &Connection, cfg: &Config) -> bool {
    if !cfg.forward_to_https {
        return false;
    }
    match parse_field(&conn.request, b"\nX-Forwarded-Proto: ") {
        Some(proto) => !proto.eq_ignore_ascii_case(b"https"),
        None => false,
    }
}

fn redirect_https(conn: &mut Connection, cfg: &Config, now: i64) {
    let raw_url = conn.url.as_deref().unwrap_or(b"");
    let mut url = urldecode(raw_url);
    normalize_path(&mut url);
    let Some(safe_url) = make_safe_url(&url) else {
        default_reply(
            conn,
            400,
            "Bad Request",
            "You requested an invalid URL.",
            cfg,
            now,
        );
        return;
    };
    let Some(host) = parse_field(&conn.request, b"\nHost: ") else {
        default_reply(conn, 400, "Bad Request", "Missing 'Host' header.", cfg, now);
        return;
    };
    let mut loc = Vec::with_capacity(8 + host.len() + safe_url.len());
    loc.extend_from_slice(b"https://");
    loc.extend_from_slice(&host);
    loc.extend_from_slice(&safe_url);
    redirect(conn, &loc, cfg, now);
}

struct DirEntryInfo {
    name: Vec<u8>,
    is_dir: bool,
    size: u64,
    mtime: i64,
}

fn generate_dir_listing(
    conn: &mut Connection,
    path: &str,
    decoded_url: &[u8],
    cfg: &Config,
    now: i64,
) {
    let read_dir = match std::fs::read_dir(path) {
        Ok(rd) => rd,
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(0);
            if code == libc::EACCES {
                default_reply(
                    conn,
                    403,
                    "Forbidden",
                    "You don't have permission to access this URL.",
                    cfg,
                    now,
                );
            } else if code == libc::ENOENT {
                default_reply(
                    conn,
                    404,
                    "Not Found",
                    "The URL you requested was not found.",
                    cfg,
                    now,
                );
            } else {
                default_reply(
                    conn,
                    500,
                    "Internal Server Error",
                    &format!("Couldn't list directory: {e}"),
                    cfg,
                    now,
                );
            }
            return;
        }
    };

    let mut list = Vec::new();
    for entry in read_dir.flatten() {
        let name_os = entry.file_name();
        let name = name_os.as_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if cfg.want_hide_dotfiles && name.first() == Some(&b'.') {
            continue;
        }
        let Ok(meta) = std::fs::metadata(entry.path()) else {
            continue;
        };
        list.push(DirEntryInfo {
            name: name.to_vec(),
            is_dir: meta.is_dir(),
            size: meta.size(),
            mtime: meta.mtime(),
        });
    }
    list.sort_by(|a, b| a.name.cmp(&b.name));

    let maxlen = list
        .iter()
        .map(|e| e.name.len() + usize::from(e.is_dir))
        .max()
        .unwrap_or(0);

    let mut listing = Vec::with_capacity(4096);
    listing.extend_from_slice(b"<!DOCTYPE html>\n<html>\n<head>\n<title>");
    append_html_escaped(&mut listing, decoded_url);
    listing.extend_from_slice(
        b"</title>\n\
          <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
          </head>\n<body>\n<h1>",
    );
    append_html_escaped(&mut listing, decoded_url);
    listing.extend_from_slice(b"</h1>\n<pre>\n");

    if decoded_url != b"/" {
        listing.extend_from_slice(b"<a href=\"../\">..</a>/\n");
    }

    let spaces = vec![b' '; maxlen];
    for item in &list {
        let safe_href = urlencode(&item.name);
        listing.extend_from_slice(b"<a href=\"");
        listing.extend_from_slice(safe_href.as_bytes());
        if item.is_dir {
            listing.push(b'/');
        }
        listing.extend_from_slice(b"\">");
        append_html_escaped(&mut listing, &item.name);
        listing.extend_from_slice(b"</a>");

        let mtime_str = dir_mtime_str(item.mtime);
        let pad = maxlen - item.name.len();
        if item.is_dir {
            listing.push(b'/');
            listing.extend_from_slice(&spaces[..pad]);
            listing.extend_from_slice(mtime_str.as_bytes());
            listing.push(b'\n');
        } else {
            listing.extend_from_slice(&spaces[..pad]);
            listing.push(b' ');
            listing.extend_from_slice(mtime_str.as_bytes());
            if cfg.humanize_sizes {
                listing.extend_from_slice(format!(" {}\n", humanize_size(item.size)).as_bytes());
            } else {
                listing.extend_from_slice(format!(" {:10}\n", item.size).as_bytes());
            }
        }
    }

    let date = rfc1123_date(now);
    listing.extend_from_slice(b"</pre>\n<hr>\n");
    listing.extend_from_slice(generated_on(cfg, &date).as_bytes());
    listing.extend_from_slice(b"</body>\n</html>\n");

    conn.reply = listing;
    conn.reply_length = conn.reply.len() as u64;
    conn.reply_type = ReplyType::Generated;
    conn.http_code = 200;

    let hdr = format!(
        "HTTP/1.1 200 OK\r\n\
         Date: {date}\r\n\
         {}\
         Accept-Ranges: bytes\r\n\
         {}\
         {}\
         Content-Length: {}\r\n\
         Content-Type: text/html; charset=UTF-8\r\n\
         \r\n",
        cfg.server_hdr,
        keep_alive_header(cfg, conn.conn_close),
        cfg.custom_hdrs,
        conn.reply_length,
    );
    conn.header = hdr.into_bytes();
}

fn process_get(conn: &mut Connection, cfg: &Config, now: i64) {
    let raw_url = conn.url.as_deref().unwrap_or(b"");
    let before_query = match raw_url.iter().position(|&b| b == b'?') {
        Some(q) => &raw_url[..q],
        None => raw_url,
    };
    let mut url = urldecode(before_query);
    normalize_path(&mut url);

    let Some(decoded_url) = make_safe_url(&url) else {
        default_reply(
            conn,
            400,
            "Bad Request",
            "You requested an invalid URL.",
            cfg,
            now,
        );
        return;
    };

    let mut forward_to: Option<&str> = None;
    if !cfg.forward_map.is_empty() {
        if let Some(host_bytes) = parse_field(&conn.request, b"\nHost: ") {
            let host_str = String::from_utf8_lossy(&host_bytes);
            for mapping in &cfg.forward_map {
                if mapping.host.eq_ignore_ascii_case(&host_str) {
                    forward_to = Some(&mapping.target_url);
                    break;
                }
            }
        }
    }
    if forward_to.is_none() {
        forward_to = cfg.forward_all_url.as_deref();
    }
    if let Some(target_prefix) = forward_to {
        let mut loc = Vec::with_capacity(target_prefix.len() + decoded_url.len());
        loc.extend_from_slice(target_prefix.as_bytes());
        loc.extend_from_slice(&decoded_url);
        redirect(conn, &loc, cfg, now);
        return;
    }

    if cfg.want_hide_dotfiles && decoded_url.windows(2).any(|w| w == b"/.") {
        default_reply(
            conn,
            404,
            "Not Found",
            "The URL you requested was not found.",
            cfg,
            now,
        );
        return;
    }

    let decoded_str = String::from_utf8_lossy(&decoded_url);
    let (target, mimetype): (String, String) = if cfg.want_single_file {
        (
            cfg.wwwroot.clone(),
            cfg.mime_map.content_type(&cfg.wwwroot).to_string(),
        )
    } else if decoded_url.ends_with(b"/") {
        let candidate = format!("{}{decoded_str}{}", cfg.wwwroot, cfg.index_name);
        if !std::path::Path::new(&candidate).exists() {
            if cfg.no_listing {
                default_reply(
                    conn,
                    404,
                    "Not Found",
                    "The URL you requested was not found.",
                    cfg,
                    now,
                );
                return;
            }
            let dir_path = format!("{}{decoded_str}", cfg.wwwroot);
            generate_dir_listing(conn, &dir_path, &decoded_url, cfg, now);
            return;
        }
        (
            candidate,
            cfg.mime_map.content_type(&cfg.index_name).to_string(),
        )
    } else {
        (
            format!("{}{decoded_str}", cfg.wwwroot),
            cfg.mime_map.content_type(&decoded_str).to_string(),
        )
    };

    let fd = match open_readonly_nonblock(&target) {
        Ok(fd) => fd,
        Err(e) => {
            let code = e.raw_os_error().unwrap_or(0);
            if code == libc::EACCES {
                default_reply(
                    conn,
                    403,
                    "Forbidden",
                    "You don't have permission to access this URL.",
                    cfg,
                    now,
                );
            } else if code == libc::ENOENT {
                default_reply(
                    conn,
                    404,
                    "Not Found",
                    "The URL you requested was not found.",
                    cfg,
                    now,
                );
            } else {
                default_reply(
                    conn,
                    500,
                    "Internal Server Error",
                    &format!("The URL you requested cannot be returned: {e}."),
                    cfg,
                    now,
                );
            }
            return;
        }
    };
    conn.reply_fd = fd;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } == -1 {
        let e = std::io::Error::last_os_error();
        default_reply(
            conn,
            500,
            "Internal Server Error",
            &format!("fstat() failed: {e}."),
            cfg,
            now,
        );
        return;
    }

    let mode = st.st_mode & libc::S_IFMT;
    if mode == libc::S_IFDIR && !cfg.want_single_file {
        let mut loc = before_query.to_vec();
        loc.push(b'/');
        redirect(conn, &loc, cfg, now);
        return;
    } else if mode != libc::S_IFREG {
        default_reply(conn, 403, "Forbidden", "Not a regular file.", cfg, now);
        return;
    }

    let file_size = st.st_size as i64;
    let lastmod = rfc1123_date(st.st_mtime as i64);

    if let Some(if_mod_since) = parse_field(&conn.request, b"\nIf-Modified-Since: ") {
        if if_mod_since == lastmod.as_bytes() {
            let date = rfc1123_date(now);
            conn.http_code = 304;
            conn.header = format!(
                "HTTP/1.1 304 Not Modified\r\n\
                 Date: {date}\r\n\
                 {}\
                 Accept-Ranges: bytes\r\n\
                 {}\
                 {}\
                 \r\n",
                cfg.server_hdr,
                keep_alive_header(cfg, conn.conn_close),
                cfg.custom_hdrs,
            )
            .into_bytes();
            conn.reply_length = 0;
            conn.reply_type = ReplyType::Generated;
            conn.header_only = true;
            return;
        }
    }

    conn.reply_type = ReplyType::FromFile;
    let date = rfc1123_date(now);

    if conn.range_begin_given || conn.range_end_given {
        let (mut from, mut to) = if conn.range_begin_given && conn.range_end_given {
            (
                conn.range_begin,
                conn.range_end.min(file_size - 1),
            )
        } else if conn.range_begin_given {
            (conn.range_begin, file_size - 1)
        } else {
            let to = file_size - 1;
            let from = (to - conn.range_end + 1).max(0);
            (from, to)
        };

        if from >= file_size {
            default_reply(
                conn,
                416,
                "Requested Range Not Satisfiable",
                "You requested a range outside of the file.",
                cfg,
                now,
            );
            return;
        }
        if to < from {
            default_reply(
                conn,
                416,
                "Requested Range Not Satisfiable",
                "You requested a backward range.",
                cfg,
                now,
            );
            return;
        }

        // Guard against negative sizes if file_size == 0.
        if from < 0 {
            from = 0;
        }
        if to < 0 {
            to = 0;
        }

        conn.reply_start = from as u64;
        conn.reply_length = (to - from + 1) as u64;
        conn.http_code = 206;
        conn.header = format!(
            "HTTP/1.1 206 Partial Content\r\n\
             Date: {date}\r\n\
             {}\
             Accept-Ranges: bytes\r\n\
             {}\
             {}\
             Content-Length: {}\r\n\
             Content-Range: bytes {from}-{to}/{file_size}\r\n\
             Content-Type: {mimetype}\r\n\
             Last-Modified: {lastmod}\r\n\
             \r\n",
            cfg.server_hdr,
            keep_alive_header(cfg, conn.conn_close),
            cfg.custom_hdrs,
            conn.reply_length,
        )
        .into_bytes();
    } else {
        conn.reply_length = file_size.max(0) as u64;
        conn.http_code = 200;
        conn.header = format!(
            "HTTP/1.1 200 OK\r\n\
             Date: {date}\r\n\
             {}\
             Accept-Ranges: bytes\r\n\
             {}\
             {}\
             Content-Length: {}\r\n\
             Content-Type: {mimetype}\r\n\
             Last-Modified: {lastmod}\r\n\
             \r\n",
            cfg.server_hdr,
            keep_alive_header(cfg, conn.conn_close),
            cfg.custom_hdrs,
            conn.reply_length,
        )
        .into_bytes();
    }
}

fn process_request(conn: &mut Connection, cfg: &Config, now: i64, num_requests: &mut u64) {
    *num_requests += 1;

    if !parse_request(conn, cfg) {
        conn.conn_close = true;
        default_reply(
            conn,
            400,
            "Bad Request",
            "You sent a request that the server couldn't understand.",
            cfg,
            now,
        );
    } else if needs_https_redirect(conn, cfg) {
        redirect_https(conn, cfg, now);
    } else if let Some(ref auth_key) = cfg.auth_key {
        let valid = conn
            .authorization
            .as_deref()
            .is_some_and(|a| password_equal(a, auth_key.as_bytes()));
        if !valid {
            default_reply(
                conn,
                401,
                "Unauthorized",
                "Access denied due to invalid credentials.",
                cfg,
                now,
            );
        } else {
            dispatch_method(conn, cfg, now);
        }
    } else {
        dispatch_method(conn, cfg, now);
    }

    conn.state = ConnState::SendHeader;
    conn.request.clear();
}

fn dispatch_method(conn: &mut Connection, cfg: &Config, now: i64) {
    match conn.method.as_deref() {
        Some(b"GET") => process_get(conn, cfg, now),
        Some(b"HEAD") => {
            process_get(conn, cfg, now);
            conn.header_only = true;
        }
        _ => default_reply(
            conn,
            501,
            "Not Implemented",
            "The method you specified is not implemented.",
            cfg,
            now,
        ),
    }
}

fn log_connection(
    conn: &Connection,
    cfg: &Config,
    logfile: &mut Option<File>,
    now: i64,
) {
    if conn.http_code == 0 {
        return;
    }
    let Some(ref method) = conn.method else {
        return;
    };

    let log_ip_owned: String;
    let log_ip: &str = if let (Some(xff), Some(trusted)) =
        (conn.forwarded_for.as_deref(), cfg.trusted_ip.as_deref())
    {
        if conn.client_ip.eq_ignore_ascii_case(trusted) {
            let first = match xff.iter().position(|&b| b == b',') {
                Some(idx) => &xff[..idx],
                None => xff,
            };
            log_ip_owned = logencode(first);
            &log_ip_owned
        } else {
            &conn.client_ip
        }
    } else {
        &conn.client_ip
    };

    let safe_method = logencode(method);
    let safe_url = conn.url.as_deref().map(logencode).unwrap_or_default();
    let safe_ref = conn.referer.as_deref().map(logencode).unwrap_or_default();
    let safe_ua = conn
        .user_agent
        .as_deref()
        .map(logencode)
        .unwrap_or_default();
    let date = clf_date(now);
    let line = format!(
        "{log_ip} - - {date} \"{safe_method} {safe_url} HTTP/1.1\" {} {} \"{safe_ref}\" \"{safe_ua}\"\n",
        conn.http_code, conn.total_sent
    );

    if cfg.syslog_enabled {
        syslog_info(&line);
    } else if let Some(file) = logfile {
        let _ = file.write_all(line.as_bytes());
        let _ = file.flush();
    } else {
        let mut stdout = std::io::stdout().lock();
        let _ = stdout.write_all(line.as_bytes());
        let _ = stdout.flush();
    }
}

pub struct ServerStats {
    pub num_requests: u64,
    pub total_in: u64,
    pub total_out: u64,
}

fn poll_recv_request(
    conn: &mut Connection,
    cfg: &Config,
    now: i64,
    stats: &mut ServerStats,
) {
    let mut buf = [0u8; 1 << 15];
    match recv_bytes(conn.socket, &mut buf) {
        IoResult::Ok(n) => {
            conn.last_active = Instant::now();
            conn.request.extend_from_slice(&buf[..n]);
            stats.total_in += n as u64;

            let rlen = conn.request.len();
            if (rlen > 2 && conn.request.ends_with(b"\n\n"))
                || (rlen > 4 && conn.request.ends_with(b"\r\n\r\n"))
            {
                process_request(conn, cfg, now, &mut stats.num_requests);
            } else if rlen > MAX_REQUEST_LENGTH {
                default_reply(
                    conn,
                    413,
                    "Request Entity Too Large",
                    "Your request was dropped because it was too long.",
                    cfg,
                    now,
                );
                conn.state = ConnState::SendHeader;
            }

            if conn.state == ConnState::SendHeader {
                poll_send_header(conn, stats);
            }
        }
        IoResult::WouldBlock => {}
        IoResult::ClosedOrError => {
            conn.conn_close = true;
            conn.state = ConnState::Done;
        }
    }
}

fn poll_send_header(conn: &mut Connection, stats: &mut ServerStats) {
    let rem = &conn.header[conn.header_sent..];
    match send_bytes(conn.socket, rem) {
        IoResult::Ok(n) => {
            conn.last_active = Instant::now();
            conn.header_sent += n;
            conn.total_sent += n as u64;
            stats.total_out += n as u64;

            if conn.header_sent == conn.header.len() {
                if conn.header_only {
                    conn.state = ConnState::Done;
                } else {
                    conn.state = ConnState::SendReply;
                    poll_send_reply(conn, stats);
                }
            }
        }
        IoResult::WouldBlock => {}
        IoResult::ClosedOrError => {
            conn.conn_close = true;
            conn.state = ConnState::Done;
        }
    }
}

fn poll_send_reply(conn: &mut Connection, stats: &mut ServerStats) {
    let remaining = conn.reply_length - conn.reply_sent;
    let send_len = remaining.min(usize::MAX as u64) as usize;
    let res = match conn.reply_type {
        ReplyType::Generated => {
            let start = (conn.reply_start + conn.reply_sent) as usize;
            send_bytes(conn.socket, &conn.reply[start..start + send_len])
        }
        ReplyType::FromFile => send_from_file(
            conn.socket,
            conn.reply_fd,
            (conn.reply_start + conn.reply_sent) as i64,
            send_len,
        ),
    };

    match res {
        IoResult::Ok(n) => {
            conn.last_active = Instant::now();
            conn.reply_sent += n as u64;
            conn.total_sent += n as u64;
            stats.total_out += n as u64;
            if conn.reply_sent == conn.reply_length {
                conn.state = ConnState::Done;
            }
        }
        IoResult::WouldBlock => {}
        IoResult::ClosedOrError => {
            conn.conn_close = true;
            conn.state = ConnState::Done;
        }
    }
}

pub fn run_event_loop(sockin: RawFd, cfg: &Config) -> ServerStats {
    let mut logfile: Option<File> = cfg.logfile_name.as_ref().map(|path| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap_or_else(|e| sys::die(&format!("opening logfile: fopen(\"{path}\"): {e}")))
    });

    let mut conns: Vec<Connection> = Vec::new();
    let mut pollfds: Vec<libc::pollfd> = Vec::new();
    let mut accepting = true;
    let mut stats = ServerStats {
        num_requests: 0,
        total_in: 0,
        total_out: 0,
    };

    let timeout_dur = if cfg.timeout_secs > 0 {
        Some(Duration::from_secs(cfg.timeout_secs as u64))
    } else {
        None
    };

    while is_running() {
        pollfds.clear();
        if accepting {
            pollfds.push(libc::pollfd {
                fd: sockin,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let conn_offset = pollfds.len();

        let now_inst = Instant::now();
        let mut min_remaining_ms: Option<i32> = None;

        for conn in &conns {
            let events = match conn.state {
                ConnState::RecvRequest => libc::POLLIN,
                ConnState::SendHeader | ConnState::SendReply => libc::POLLOUT,
                ConnState::Done => 0,
            };
            pollfds.push(libc::pollfd {
                fd: conn.socket,
                events,
                revents: 0,
            });
            if let Some(limit) = timeout_dur {
                let elapsed = now_inst.saturating_duration_since(conn.last_active);
                let rem_ms = limit
                    .saturating_sub(elapsed)
                    .as_millis()
                    .min(i32::MAX as u128) as i32;
                min_remaining_ms = Some(match min_remaining_ms {
                    Some(cur) => cur.min(rem_ms),
                    None => rem_ms,
                });
            }
        }

        let poll_timeout = min_remaining_ms.unwrap_or(-1);
        let ret = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                poll_timeout,
            )
        };
        if ret == -1 {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if code == libc::EINTR {
                continue;
            }
            sys::die_errno("poll() failed");
        }

        let now_unix = now_secs();
        let now_inst = Instant::now();

        let sockin_ready = accepting && (pollfds[0].revents & libc::POLLIN) != 0;

        for (idx, conn) in conns.iter_mut().enumerate() {
            if let Some(limit) = timeout_dur {
                if now_inst.saturating_duration_since(conn.last_active) >= limit {
                    conn.conn_close = true;
                    conn.state = ConnState::Done;
                    continue;
                }
            }
            let revents = pollfds[conn_offset + idx].revents;
            if revents == 0 {
                continue;
            }
            match conn.state {
                ConnState::RecvRequest => {
                    if (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                        poll_recv_request(conn, cfg, now_unix, &mut stats);
                    }
                }
                ConnState::SendHeader => {
                    if (revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR)) != 0 {
                        poll_send_header(conn, &mut stats);
                    }
                }
                ConnState::SendReply => {
                    if (revents & (libc::POLLOUT | libc::POLLHUP | libc::POLLERR)) != 0 {
                        poll_send_reply(conn, &mut stats);
                    }
                }
                ConnState::Done => {}
            }
        }

        // Clean up finished connections or recycle for Keep-Alive.
        let mut i = 0;
        while i < conns.len() {
            if conns[i].state == ConnState::Done {
                log_connection(&conns[i], cfg, &mut logfile, now_unix);
                if conns[i].conn_close {
                    conns.swap_remove(i);
                    accepting = true;
                    continue;
                } else {
                    conns[i].reset_for_keepalive();
                }
            }
            i += 1;
        }

        if sockin_ready {
            match sys::accept_client(sockin, cfg.inet6) {
                AcceptResult::Accepted { fd, client_ip } => {
                    let mut conn = Connection::new(fd, client_ip);
                    poll_recv_request(&mut conn, cfg, now_unix, &mut stats);
                    if conn.state == ConnState::Done {
                        log_connection(&conn, cfg, &mut logfile, now_unix);
                        if !conn.conn_close {
                            conn.reset_for_keepalive();
                            conns.push(conn);
                        }
                    } else {
                        conns.push(conn);
                    }
                }
                AcceptResult::TooManyFiles => {
                    accepting = false;
                }
                AcceptResult::WouldBlock | AcceptResult::OtherError => {}
            }
        }
    }

    for conn in &conns {
        log_connection(conn, cfg, &mut logfile, now_secs());
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_make_safe_url_cases() {
        let cases: &[(&[u8], Option<&[u8]>)] = &[
            (b"", None),
            (b"/", Some(b"/")),
            (b"/.", Some(b"/")),
            (b"/./", Some(b"/")),
            (b"/.d", Some(b"/.d")),
            (b"//.d", Some(b"/.d")),
            (b"/../", None),
            (b"/..", None),
            (b"../darkhttpd.c", None),
            (b"/abc", Some(b"/abc")),
            (b"/abc/", Some(b"/abc/")),
            (b"/abc/.", Some(b"/abc")),
            (b"/abc/./", Some(b"/abc/")),
            (b"/abc/..", Some(b"/")),
            (b"/abc/../", Some(b"/")),
            (b"/abc/../def", Some(b"/def")),
            (b"/abc/../def/", Some(b"/def/")),
            (b"/abc/../def/..", Some(b"/")),
            (b"/abc/../def/../", Some(b"/")),
            (b"/abc/../def/../../", None),
            (b"/abc/../def/.././", Some(b"/")),
            (b"/abc/../def/.././../", None),
            (b"/a/b/c/../../d/", Some(b"/a/d/")),
            (b"/a/b/../../../c", None),
            (b"//a///b////c/////", Some(b"/a/b/c/")),
            (b"//", Some(b"/")),
            (b"/.//./", Some(b"/")),
            (b"/./abc/./defghi/../xyzz/a/b//c//d/", Some(b"/abc/xyzz/a/b/c/d/")),
            (b"/foo\x00bar", None),
        ];

        for &(input, expected) in cases {
            let actual = make_safe_url(input);
            assert_eq!(
                actual.as_deref(),
                expected,
                "make_safe_url({:?})",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn test_normalize_path_cases() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"", b""),
            (b"/", b"/"),
            (b"/.", b"/."),
            (b"/./", b"/./"),
            (b"/.d", b"/.d"),
            (b"/abc/..", b"/abc/.."),
            (b"http://", b""),
            (b"http://a", b""),
            (b"http://a/", b"/"),
            (b"http://a/index.htm", b"/index.htm"),
            (b"https://", b""),
            (b"https://a", b""),
            (b"https://a/", b"/"),
            (b"https://a/index.htm", b"/index.htm"),
            (b"https://example.com:12345/index.htm", b"/index.htm"),
        ];
        for &(input, expected) in cases {
            let mut buf = input.to_vec();
            normalize_path(&mut buf);
            assert_eq!(buf.as_slice(), expected);
        }
    }

    #[test]
    fn test_parse_field_cases() {
        let r1 = b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
        assert_eq!(parse_field(r1, b"\nHost: ").as_deref(), Some(b"example.com".as_slice()));

        let r2 = b"GET / HTTP/1.0\r\nReferer: http://referer.com/ Host: wrong.com\r\n\r\n";
        assert_eq!(parse_field(r2, b"\nHost: "), None);

        let r3 = b"GET / HTTP/1.0\nReferer: http://referer.com/ Host: wrong.com\n\n";
        assert_eq!(parse_field(r3, b"\nHost: "), None);

        let r4 = b"GET / HTTP/1.0\r\nReferer: http://referer.com/ Host: wrong.com\r\nHost: right.com\r\n\r\n";
        assert_eq!(parse_field(r4, b"\nHost: ").as_deref(), Some(b"right.com".as_slice()));
    }

    #[test]
    fn test_encoding_and_humanize() {
        assert_eq!(urldecode(b"/what%3f.jpg"), b"/what?.jpg");
        assert_eq!(urlencode(b"escape(this)name"), "escape%28this%29name");
        assert_eq!(logencode(b"Ref \"hacker\"\x01"), "Ref %22hacker%22%01");
        assert_eq!(humanize_size(512), "       512");
        assert_eq!(humanize_size(4 * 1024 * 1024 + 200 * 1024), "      4.2M");
    }
}
