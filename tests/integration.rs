use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_darkhttpd")
}

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "darkhttpd_rs_test_{name}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ServerGuard {
    child: Child,
    port: u16,
}

impl ServerGuard {
    fn spawn(wwwroot: &Path, extra_args: &[&str]) -> Self {
        let mut cmd = Command::new(bin_path());
        cmd.arg(wwwroot)
            .arg("--port")
            .arg("0")
            .arg("--addr")
            .arg("127.0.0.1")
            .args(extra_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("failed to spawn darkhttpd");
        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut port = 0u16;
        for _ in 0..5 {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            if let Some(rest) = line.strip_prefix("listening on: http://127.0.0.1:") {
                if let Some(p) = rest.trim_end().strip_suffix('/') {
                    port = p.parse().expect("valid port");
                    break;
                }
            }
        }
        assert_ne!(port, 0, "server did not print listening port; last line={line:?}");
        // Keep stdout drained in background so child never blocks on write
        std::thread::spawn(move || {
            let mut sink = std::io::sink();
            let _ = std::io::copy(&mut reader, &mut sink);
        });
        Self { child, port }
    }

    fn send_raw(&self, req: &[u8]) -> Vec<u8> {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        stream.write_all(req).unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).unwrap();
        resp
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_http(resp: &[u8]) -> (String, Vec<(String, String)>, Vec<u8>) {
    let pos = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing \\r\\n\\r\\n in response");
    let head = std::str::from_utf8(&resp[..pos]).unwrap();
    let body = resp[pos + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().to_string();
    let hdrs = lines
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    (status, hdrs, body)
}

fn hdr_val<'a>(hdrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    hdrs.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

#[test]
fn cli_usage_and_error_cases() {
    let out = Command::new(bin_path()).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("usage:"));
    assert!(stdout.contains("--port"));

    let td = TestDir::new("cli_err");
    let out = Command::new(bin_path())
        .args([td.path.to_str().unwrap(), "--port", "12346", "--addr", "8.8.8.8"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("t assign requested address"), "stderr: {stderr}");

    let out = Command::new(bin_path())
        .args([
            td.path.to_str().unwrap(),
            "--port",
            "12346",
            "--ipv6",
            "--addr",
            "127.0.0.1",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("malformed --addr argument"));

    let out = Command::new(bin_path())
        .args([td.path.to_str().unwrap(), "--header", "X-Bad: a\r\n\r\nb"])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let out = Command::new(bin_path())
        .args([td.path.to_str().unwrap(), "--auth", "nocolon"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn basic_files_dirs_ranges_keepalive_and_large_files() {
    let td = TestDir::new("basic");
    fs::create_dir(td.path.join("(")).unwrap();
    let subdir = td.path.join("subdir");
    fs::create_dir(&subdir).unwrap();
    fs::create_dir(subdir.join("(")).unwrap();

    let data: Vec<u8> = (0..2345).map(|i| (i * 37 % 256) as u8).collect();
    fs::write(td.path.join("data.jpeg"), &data).unwrap();
    fs::write(td.path.join("what?.jpg"), &data).unwrap();
    fs::write(td.path.join("escape(this)name"), "x".repeat(12345)).unwrap();

    // 4 GiB sparse file
    let big_path = td.path.join("big.jpeg");
    let mut f = File::create(&big_path).unwrap();
    let boundary: u64 = 1 << 32;
    let chunk: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let filepos = boundary - 2048;
    f.seek(SeekFrom::Start(filepos)).unwrap();
    f.write_all(&chunk).unwrap();
    let filesize = filepos + chunk.len() as u64;

    let unreadable = td.path.join("unreadable");
    fs::create_dir(&unreadable).unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o100)).unwrap();

    let srv = ServerGuard::spawn(&td.path, &[]);

    // Directory listing & dotdot first
    let (status, _, body) = parse_http(&srv.send_raw(b"GET / HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("200 OK"));
    let body_s = String::from_utf8_lossy(&body);
    assert!(body_s.contains("escape%28this%29name"));
    assert!(body_s.contains("12345"));
    assert!(body_s.contains("Generated by darkhttpd/"));

    let (_, _, sub_body) = parse_http(&srv.send_raw(b"GET /subdir/ HTTP/1.0\r\nConnection: close\r\n\r\n"));
    let sub_s = String::from_utf8_lossy(&sub_body);
    assert!(sub_s.find("<a href=\"../\">..</a>/").unwrap() < sub_s.find("<a href=\"%28/\">(</a>/").unwrap());

    // Directory redirect without trailing slash
    let (status, hdrs, _) = parse_http(&srv.send_raw(b"GET /subdir HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("301 Moved Permanently"));
    assert_eq!(hdr_val(&hdrs, "Location"), Some("/subdir/"));

    // HTTP/0.9 request (darkhttpd responds with HTTP/1.1 headers + body)
    let raw09 = srv.send_raw(b"GET /data.jpeg\n\n");
    let (status09, _, body09) = parse_http(&raw09);
    assert!(status09.contains("200 OK"));
    assert_eq!(body09, data);

    // URL decoding + query params + escaped ?
    let (status, hdrs, body) = parse_http(&srv.send_raw(b"GET /what%3f.jpg?hello=world HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("200 OK"));
    assert_eq!(hdr_val(&hdrs, "Content-Type"), Some("image/jpeg"));
    assert_eq!(body, data);

    // If-Modified-Since -> 304
    let lastmod = hdr_val(&hdrs, "Last-Modified").unwrap();
    let req304 = format!("GET /data.jpeg HTTP/1.0\r\nIf-Modified-Since: {lastmod}\r\nConnection: close\r\n\r\n");
    let (status, hdrs304, body304) = parse_http(&srv.send_raw(req304.as_bytes()));
    assert!(status.contains("304 Not Modified"));
    assert!(hdr_val(&hdrs304, "Content-Length").is_none());
    assert!(body304.is_empty());

    // Range requests including >4GiB
    let (status, hdrs, body) = parse_http(&srv.send_raw(b"GET /data.jpeg HTTP/1.0\r\nRange: bytes=10-20\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("206 Partial Content"));
    assert_eq!(hdr_val(&hdrs, "Content-Range"), Some("bytes 10-20/2345"));
    assert_eq!(body, &data[10..=20]);

    let (status, _, _) = parse_http(&srv.send_raw(b"GET /data.jpeg HTTP/1.0\r\nRange: bytes=20-10\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("416 Requested Range Not Satisfiable"));

    let range_req = format!(
        "GET /big.jpeg HTTP/1.0\r\nRange: bytes={}-{}\r\nConnection: close\r\n\r\n",
        boundary,
        boundary + 1023
    );
    let (status, hdrs, body) = parse_http(&srv.send_raw(range_req.as_bytes()));
    assert!(status.contains("206 Partial Content"));
    assert_eq!(
        hdr_val(&hdrs, "Content-Range"),
        Some(format!("bytes {}-{}/{}", boundary, boundary + 1023, filesize).as_str())
    );
    assert_eq!(body, &chunk[2048..3072]);

    // Bad requests & traversal
    let (status, _, _) = parse_http(&srv.send_raw(b"GET /../ HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("400 Bad Request"));
    let (status, _, _) = parse_http(&srv.send_raw(b"GET /foo bar HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("400 Bad Request"));
    let (status, _, _) = parse_http(&srv.send_raw(b"GET /unreadable/ HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("403 Forbidden"));

    // Keep-Alive reuse
    let mut stream = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    stream.write_all(b"HEAD /data.jpeg HTTP/1.1\r\n\r\n").unwrap();
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).unwrap();
    let (status, _, _) = parse_http(&buf[..n]);
    assert!(status.contains("200 OK"));
    stream
        .write_all(b"GET /data.jpeg HTTP/1.1\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).unwrap();
    let (status, _, body) = parse_http(&rest);
    assert!(status.contains("200 OK"));
    assert_eq!(body, data);

    let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o755));
}

#[test]
fn auth_headers_forwarding_logging_and_timeout() {
    let td = TestDir::new("features");
    fs::write(td.path.join("hello.txt"), b"hello").unwrap();
    fs::write(td.path.join(".secret"), b"hidden").unwrap();
    let log_path = td.path.join("access.log");

    let srv = ServerGuard::spawn(
        &td.path,
        &[
            "--auth",
            "myuser:mypass",
            "--header",
            "X-Test: val",
            "--log",
            log_path.to_str().unwrap(),
            "--trusted-ip",
            "127.0.0.1",
            "--timeout",
            "1",
        ],
    );

    let (status, hdrs, _) = parse_http(&srv.send_raw(b"GET /hello.txt HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("401 Unauthorized"));
    assert_eq!(hdr_val(&hdrs, "WWW-Authenticate"), Some("Basic realm=\"User Visible Realm\""));
    assert_eq!(hdr_val(&hdrs, "X-Test"), Some("val"));

    let req = b"GET /hello.txt HTTP/1.0\r\nAuthorization: Basic bXl1c2VyOm15cGFzcw==\r\nReferer: \"bad\"\r\nX-Forwarded-For: 1.2.3.4, 5.6.7.8\r\nConnection: close\r\n\r\n";
    let (status, _, body) = parse_http(&srv.send_raw(req));
    assert!(status.contains("200 OK"));
    assert_eq!(body, b"hello");

    // Timeout closes idle connection
    let mut idle = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut tmp = [0u8; 16];
    assert_eq!(idle.read(&mut tmp).unwrap(), 0);

    let log = fs::read_to_string(&log_path).unwrap();
    assert!(log.contains("1.2.3.4 - - "), "log: {log}");
    assert!(log.contains("%22bad%22"), "log: {log}");

    // Forward, forward-https, no-server-id, no-listing, hide-dotfiles
    let srv2 = ServerGuard::spawn(
        &td.path,
        &[
            "--no-server-id",
            "--no-listing",
            "--hide-dotfiles",
            "--forward",
            "example.com",
            "http://www.example.com",
            "--forward-https",
        ],
    );

    let (status, hdrs, body) = parse_http(&srv2.send_raw(b"GET / HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("404 Not Found"));
    assert!(hdr_val(&hdrs, "Server").is_none());
    assert!(!String::from_utf8_lossy(&body).contains("Generated by darkhttpd/"));

    let (status, _, _) = parse_http(&srv2.send_raw(b"GET /.secret HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("404 Not Found"));

    let (status, hdrs, _) = parse_http(&srv2.send_raw(b"GET /foo HTTP/1.0\r\nHost: example.com\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("301 Moved Permanently"));
    assert_eq!(hdr_val(&hdrs, "Location"), Some("http://www.example.com/foo"));

    let (status, hdrs, _) = parse_http(&srv2.send_raw(b"GET /foo HTTP/1.0\r\nHost: example.com\r\nX-Forwarded-Proto: http\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("301 Moved Permanently"));
    assert_eq!(hdr_val(&hdrs, "Location"), Some("https://example.com/foo"));

    // Year 10000 mtime should not panic or fail
    let y10k = td.path.join("y10k.txt");
    let mut f = OpenOptions::new().create(true).write(true).open(&y10k).unwrap();
    f.write_all(b"hi").unwrap();
    drop(f);
    let _ = Command::new("touch").args(["-d", "9999-12-31", y10k.to_str().unwrap()]).status();
    let (status, _, _) = parse_http(&srv2.send_raw(b"GET /y10k.txt HTTP/1.0\r\nConnection: close\r\n\r\n"));
    assert!(status.contains("200 OK"));
}
