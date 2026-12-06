use std::collections::HashMap;
use std::net::IpAddr;

use crate::sys::{die, die_errno, get_uid, resolve_gid, resolve_uid};

pub const PKGNAME: &str = concat!("darkhttpd/", env!("CARGO_PKG_VERSION"));
pub const COPYRIGHT: &str = "copyright (c) 2026 fokx";
pub const OCTET_STREAM: &str = "application/octet-stream";

const DEFAULT_EXTENSION_MAP: &[&str] = &[
    "application/java-archive jar",
    "application/json json",
    "application/ld+json jsonld",
    "application/manifest+json webmanifest",
    "application/pdf pdf",
    "application/rss+xml rss",
    "application/wasm wasm",
    "application/xhtml+xml xhtml xhtm xht",
    "application/xml-dtd dtd",
    "application/xml xsl xml",
    "application/xslt+xml xslt",
    "application/zip zip",
    "audio/aac aac",
    "audio/flac flac",
    "audio/mp4 m4a",
    "audio/mpeg mp2 mp3 mpga",
    "audio/ogg ogg opus oga spx",
    "audio/wav wav",
    "audio/webm weba",
    "audio/x-matroska mka",
    "audio/x-mpegurl m3u m3u8",
    "font/otf otf",
    "font/ttf ttf",
    "font/woff woff",
    "font/woff2 woff2",
    "image/apng apng",
    "image/avif avif",
    "image/bmp bmp",
    "image/gif gif",
    "image/jpeg jpeg jpe jpg jfif",
    "image/jxl jxl",
    "image/png png",
    "image/svg+xml svg svgz",
    "image/vnd.microsoft.icon ico",
    "image/webp webp",
    "text/css css",
    "text/csv csv",
    "text/html html htm",
    "text/javascript js mjs",
    "text/plain txt asc conf log",
    "text/vtt vtt",
    "video/mp4 mp4 m4v",
    "video/mpeg mpeg mpe mpg",
    "video/ogg ogv",
    "video/quicktime qt mov",
    "video/webm webm",
    "video/x-matroska mkv",
    "video/x-msvideo avi",
];

#[derive(Debug, Clone)]
pub struct ForwardMapping {
    pub host: String,
    pub target_url: String,
}

#[derive(Debug, Clone)]
pub struct MimeMap {
    map: HashMap<String, String>,
    default_mimetype: String,
}

impl MimeMap {
    pub fn new() -> Self {
        let mut mm = Self {
            map: HashMap::with_capacity(64),
            default_mimetype: OCTET_STREAM.to_string(),
        };
        for line in DEFAULT_EXTENSION_MAP {
            mm.parse_line(line);
        }
        mm
    }

    pub fn set_default(&mut self, mimetype: String) {
        self.default_mimetype = mimetype;
    }

    pub fn add_mapping(&mut self, extension: &str, mimetype: &str) {
        if extension.is_empty() || mimetype.is_empty() {
            return;
        }
        self.map
            .insert(extension.to_ascii_lowercase(), mimetype.to_string());
    }

    pub fn parse_line(&mut self, line: &str) {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }
        let mut parts = trimmed
            .split([' ', '\t'])
            .filter(|s| !s.is_empty());
        let Some(mimetype) = parts.next() else {
            return;
        };
        for ext in parts {
            self.add_mapping(ext, mimetype);
        }
    }

    pub fn parse_file(&mut self, filename: &str) {
        let data = std::fs::read(filename)
            .unwrap_or_else(|_| die_errno(&format!("fopen(\"{filename}\")")));
        // Handle CR, LF, and CRLF line endings cleanly.
        let text = String::from_utf8_lossy(&data);
        for line in text.split('\n') {
            for subline in line.split('\r') {
                self.parse_line(subline);
            }
        }
    }

    pub fn content_type(&self, url: &str) -> &str {
        if let Some(pos) = url.rfind('.') {
            let ext = &url[pos + 1..];
            if !ext.is_empty() {
                if let Some(mime) = self.map.get(&ext.to_ascii_lowercase()) {
                    return mime;
                }
            }
        }
        &self.default_mimetype
    }
}

impl Default for MimeMap {
    fn default() -> Self {
        Self::new()
    }
}

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(4 * input.len().div_ceil(3));
    for chunk in input.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (a << 16) | (b << 8) | c;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Constant-time comparison relative to `user_input` length to avoid leaking
/// the secret's length or contents via timing side channels.
pub fn password_equal(user_input: &[u8], secret: &[u8]) -> bool {
    let mut i = 0usize;
    let mut j = 0usize;
    let mut out: u8 = 0;

    loop {
        let u = if i < user_input.len() { user_input[i] } else { 0 };
        let s = if j < secret.len() { secret[j] } else { 0 };
        out |= u ^ s;

        if i >= user_input.len() {
            break;
        }
        i += 1;
        if j < secret.len() {
            j += 1;
        }
    }

    out |= u8::from(i != j);
    out |= u8::from(j < secret.len());
    out == 0
}

#[derive(Debug, Clone)]
pub struct Config {
    pub wwwroot: String,
    pub bindaddr: Option<String>,
    pub bindport: u16,
    pub inet6: bool,
    pub max_connections: i32,
    pub logfile_name: Option<String>,
    pub syslog_enabled: bool,
    pub pidfile_name: Option<String>,
    pub index_name: String,
    pub no_listing: bool,
    pub humanize_sizes: bool,
    pub mime_map: MimeMap,
    pub drop_uid: Option<libc::uid_t>,
    pub drop_gid: Option<libc::gid_t>,
    pub want_chroot: bool,
    pub want_daemon: bool,
    pub want_accf: bool,
    pub want_keepalive: bool,
    pub want_single_file: bool,
    pub want_hide_dotfiles: bool,
    pub forward_map: Vec<ForwardMapping>,
    pub forward_all_url: Option<String>,
    pub forward_to_https: bool,
    pub want_server_id: bool,
    pub timeout_secs: i32,
    pub auth_key: Option<String>,
    pub trusted_ip: Option<String>,
    pub custom_hdrs: String,
    pub keep_alive_field: String,
    pub server_hdr: String,
}

impl Config {
    pub fn from_args(args: &[String]) -> Option<Self> {
        println!("{PKGNAME}, {COPYRIGHT}.");

        if args.len() < 2
            || (args.len() == 2 && (args[1] == "--help" || args[1] == "-h"))
        {
            print_usage(&args[0], if get_uid() == 0 { 80 } else { 8080 });
            return None;
        }

        let mut wwwroot = args[1].clone();
        if wwwroot.is_empty() {
            die("/path/to/wwwroot cannot be empty");
        }
        if wwwroot.len() > 1 && wwwroot.ends_with('/') {
            wwwroot.pop();
        }

        let mut cfg = Self {
            wwwroot,
            bindaddr: None,
            bindport: if get_uid() == 0 { 80 } else { 8080 },
            inet6: false,
            max_connections: -1,
            logfile_name: None,
            syslog_enabled: false,
            pidfile_name: None,
            index_name: "index.html".to_string(),
            no_listing: false,
            humanize_sizes: false,
            mime_map: MimeMap::new(),
            drop_uid: None,
            drop_gid: None,
            want_chroot: false,
            want_daemon: false,
            want_accf: false,
            want_keepalive: true,
            want_single_file: false,
            want_hide_dotfiles: false,
            forward_map: Vec::new(),
            forward_all_url: None,
            forward_to_https: false,
            want_server_id: true,
            timeout_secs: 30,
            auth_key: None,
            trusted_ip: None,
            custom_hdrs: String::new(),
            keep_alive_field: String::new(),
            server_hdr: String::new(),
        };

        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--port" => {
                    i += 1;
                    let val = args.get(i).unwrap_or_else(|| die("missing number after --port"));
                    cfg.bindport = parse_num(val) as u16;
                }
                "--addr" => {
                    i += 1;
                    let val = args.get(i).unwrap_or_else(|| die("missing ip after --addr"));
                    cfg.bindaddr = Some(val.clone());
                }
                "--ipv6" => {
                    cfg.inet6 = true;
                }
                "--maxconn" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing number after --maxconn"));
                    cfg.max_connections = parse_num(val) as i32;
                }
                "--log" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing filename after --log"));
                    cfg.logfile_name = Some(val.clone());
                }
                "--syslog" => {
                    cfg.syslog_enabled = true;
                }
                "--chroot" => {
                    cfg.want_chroot = true;
                }
                "--daemon" => {
                    cfg.want_daemon = true;
                }
                "--index" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing filename after --index"));
                    cfg.index_name = val.clone();
                }
                "--no-listing" => {
                    cfg.no_listing = true;
                }
                "--human-readable" => {
                    cfg.humanize_sizes = true;
                }
                "--mimetypes" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing filename after --mimetypes"));
                    cfg.mime_map.parse_file(val);
                }
                "--default-mimetype" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing string after --default-mimetype"));
                    cfg.mime_map.set_default(val.clone());
                }
                "--uid" => {
                    i += 1;
                    let val = args.get(i).unwrap_or_else(|| die("missing uid after --uid"));
                    cfg.drop_uid = Some(resolve_uid(val));
                }
                "--gid" => {
                    i += 1;
                    let val = args.get(i).unwrap_or_else(|| die("missing gid after --gid"));
                    cfg.drop_gid = Some(resolve_gid(val));
                }
                "--pidfile" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing filename after --pidfile"));
                    cfg.pidfile_name = Some(val.clone());
                }
                "--no-keepalive" => {
                    cfg.want_keepalive = false;
                }
                "--accf" => {
                    cfg.want_accf = true;
                }
                "--single-file" => {
                    cfg.want_single_file = true;
                }
                "--hide-dotfiles" => {
                    cfg.want_hide_dotfiles = true;
                }
                "--forward" => {
                    i += 1;
                    let host = args
                        .get(i)
                        .unwrap_or_else(|| die("missing host after --forward"))
                        .clone();
                    i += 1;
                    let url = args
                        .get(i)
                        .unwrap_or_else(|| die("missing url after --forward"))
                        .clone();
                    cfg.forward_map.push(ForwardMapping {
                        host,
                        target_url: url,
                    });
                }
                "--forward-all" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing url after --forward-all"));
                    cfg.forward_all_url = Some(val.clone());
                }
                "--forward-https" => {
                    cfg.forward_to_https = true;
                }
                "--no-server-id" => {
                    cfg.want_server_id = false;
                }
                "--timeout" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing number after --timeout"));
                    cfg.timeout_secs = parse_num(val) as i32;
                }
                "--auth" => {
                    i += 1;
                    let val = args.get(i).filter(|s| s.contains(':')).unwrap_or_else(|| {
                        die("missing 'user:pass' after --auth");
                    });
                    cfg.auth_key = Some(format!("Basic {}", base64_encode(val.as_bytes())));
                }
                "--trusted-ip" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing ip after --trusted-ip"));
                    if val.parse::<IpAddr>().is_err() {
                        die(&format!("invalid ip address specified for --trusted-ip: `{val}'"));
                    }
                    cfg.trusted_ip = Some(val.clone());
                }
                "--header" => {
                    i += 1;
                    let val = args
                        .get(i)
                        .unwrap_or_else(|| die("missing argument after --header"));
                    if val.contains('\n') || val.contains('\r') || !val.contains(": ") {
                        die("malformed argument after --header");
                    }
                    cfg.custom_hdrs.push_str(val);
                    cfg.custom_hdrs.push_str("\r\n");
                }
                other => die(&format!("unknown argument `{other}'")),
            }
            i += 1;
        }

        cfg.keep_alive_field = format!("Keep-Alive: timeout={}\r\n", cfg.timeout_secs);
        if cfg.want_server_id {
            cfg.server_hdr = format!("Server: {PKGNAME}\r\n");
        }
        Some(cfg)
    }
}

fn parse_num(s: &str) -> i64 {
    s.parse::<i64>()
        .unwrap_or_else(|_| die(&format!("number \"{s}\" is invalid")))
}

fn print_usage(argv0: &str, default_port: u16) {
    println!("usage:\t{argv0} /path/to/wwwroot [flags]\n");
    println!(
        "flags:\t--port number (default: {default_port}, or 80 if running as root)\n\
         \t\tSpecifies which port to listen on for connections.\n\
         \t\tPass 0 to let the system choose any free port for you.\n"
    );
    println!(
        "\t--addr ip (default: all)\n\
         \t\tIf multiple interfaces are present, specifies\n\
         \t\twhich one to bind the listening port to.\n"
    );
    println!("\t--ipv6\n\t\tListen on IPv6 address.\n");
    println!(
        "\t--daemon (default: don't daemonize)\n\
         \t\tDetach from the controlling terminal and run in the background.\n"
    );
    println!(
        "\t--pidfile filename (default: no pidfile)\n\
         \t\tWrite PID to the specified file. Note that if you are\n\
         \t\tusing --chroot, then the pidfile must be relative to,\n\
         \t\tand inside the wwwroot.\n"
    );
    println!(
        "\t--maxconn number (default: system maximum)\n\
         \t\tSpecifies how many concurrent connections to accept.\n"
    );
    println!(
        "\t--log filename (default: stdout)\n\
         \t\tSpecifies which file to append the request log to.\n"
    );
    println!("\t--syslog\n\t\tUse syslog for request log.\n");
    println!(
        "\t--index filename (default: index.html)\n\
         \t\tDefault file to serve when a directory is requested.\n"
    );
    println!("\t--no-listing\n\t\tDo not serve listing if directory is requested.\n");
    println!(
        "\t--human-readable\n\
         \t\tShow file sizes in directory listings as human-readable\n\
         \t\t(e.g. 4.2M) instead of exact byte counts.\n"
    );
    println!(
        "\t--mimetypes filename (optional)\n\
         \t\tParses specified file for extension-MIME associations.\n"
    );
    println!(
        "\t--default-mimetype string (optional, default: {OCTET_STREAM})\n\
         \t\tFiles with unknown extensions are served as this mimetype.\n"
    );
    println!(
        "\t--uid uid/uname, --gid gid/gname (default: don't privdrop)\n\
         \t\tDrops privileges to given uid:gid after initialization.\n"
    );
    println!(
        "\t--chroot (default: don't chroot)\n\
         \t\tLocks server into wwwroot directory for added security.\n"
    );
    #[cfg(target_os = "freebsd")]
    println!(
        "\t--accf (default: don't use acceptfilter)\n\
         \t\tUse acceptfilter. Needs the accf_http kernel module loaded.\n"
    );
    println!("\t--no-keepalive\n\t\tDisables HTTP Keep-Alive functionality.\n");
    println!(
        "\t--single-file\n\
         \t\tOnly serve a single file provided as /path/to/file instead\n\
         \t\tof a whole directory.\n"
    );
    println!("\t--hide-dotfiles\n\t\tDon't serve dotfiles.\n");
    println!(
        "\t--forward host url (default: don't forward)\n\
         \t\tWeb forward (301 redirect).\n\
         \t\tRequests to the host are redirected to the corresponding url.\n\
         \t\tThe option may be specified multiple times, in which case\n\
         \t\tthe host is matched in order of appearance.\n"
    );
    println!(
        "\t--forward-all url (default: don't forward)\n\
         \t\tWeb forward (301 redirect).\n\
         \t\tAll requests are redirected to the corresponding url.\n"
    );
    println!(
        "\t--forward-https (default: don't)\n\
         \t\tIf X-Forwarded-Proto isn't https, redirect to HTTPS.\n\
         \t\tThis is useful if darkhttpd is behind a reverse proxy\n\
         \t\tthat supports SSL.\n"
    );
    println!(
        "\t--no-server-id\n\
         \t\tDon't identify the server type in headers\n\
         \t\tor directory listings.\n"
    );
    println!(
        "\t--timeout secs (default: 30)\n\
         \t\tIf a connection is idle for more than this many seconds,\n\
         \t\tit will be closed. Set to zero to disable timeouts.\n"
    );
    println!(
        "\t--auth username:password\n\
         \t\tEnable basic authentication. This is *INSECURE*: passwords\n\
         \t\tare sent unencrypted over HTTP, plus the password is visible\n\
         \t\tin ps(1) to other users on the system.\n"
    );
    println!(
        "\t--trusted-ip ip\n\
         \t\tIf the request comes from this IP, the X-Forwarded-For header\n\
         \t\tcontent is used in the log instead of the connection peer IP.\n"
    );
    println!(
        "\t--header 'Header: Value'\n\
         \t\tAdd a custom header to all responses.\n\
         \t\tThis option can be specified multiple times, in which case\n\
         \t\tthe headers are added in order of appearance.\n"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_equal_cases() {
        assert!(password_equal(b"", b""));
        assert!(password_equal(b"a", b"a"));
        assert!(password_equal(b"abc", b"abc"));

        assert!(!password_equal(b"a", b""));
        assert!(!password_equal(b"ab", b""));
        assert!(!password_equal(b"", b"a"));
        assert!(!password_equal(b"", b"ab"));
        assert!(!password_equal(b"abcd", b"abc"));
        assert!(!password_equal(b"abc", b"abcd"));
    }

    #[test]
    fn test_base64_encode_cases() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"myuser:mypass"), "bXl1c2VyOm15cGFzcw==");
    }

    #[test]
    fn test_mime_map_parsing_and_lookup() {
        let mut mm = MimeMap::new();
        assert_eq!(mm.content_type("/file.html"), "text/html");
        assert_eq!(mm.content_type("/file.JPEG"), "image/jpeg");
        assert_eq!(mm.content_type("/file.unknown"), OCTET_STREAM);

        mm.set_default("test/default".to_string());
        mm.parse_line("test/type1 a1");
        mm.parse_line("test/this-gets-replaced  ap2");
        mm.parse_line("# this is a comment");
        mm.parse_line("test/type3\tapp3");
        mm.parse_line("test/type2  AP2");

        assert_eq!(mm.content_type("test-file.a1"), "test/type1");
        assert_eq!(mm.content_type("test-file.ap2"), "test/type2");
        assert_eq!(mm.content_type("test-file.APP3"), "test/type3");
        assert_eq!(mm.content_type("test-file.appp4"), "test/default");
    }
}
