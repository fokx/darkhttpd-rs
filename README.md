# darkhttpd

A simple, single-threaded, static content HTTP/1.1 webserver rewritten in Rust from [darkhttpd](https://unix4lyfe.org/darkhttpd/).

Available on crates.io as both `darkhttpd` and `darkhttpd-rs`.

## Features

- Single standalone binary, no config files, no async runtime overhead.
- Single-threaded non-blocking `poll()` event loop with zero-copy `sendfile()` on Linux and FreeBSD.
- HTTP `GET` and `HEAD`, HTTP/1.1 Keep-Alive, `Range` / partial content (`206` / `416`), `If-Modified-Since` (`304`).
- Automatic directory listings with `--no-listing`, `--human-readable`, `--index`, and `--hide-dotfiles` options.
- IPv4 and IPv6 (`--ipv6`), custom `--addr`, `--port`, `--maxconn`, `--timeout`, `--single-file`.
- Custom MIME types (`--mimetypes`, `--default-mimetype`) and custom response headers (`--header`).
- Host/catch-all/HTTPS `301` redirects (`--forward`, `--forward-all`, `--forward-https`).
- HTTP Basic Auth (`--auth`), access logging (`--log`, `--syslog`, `--trusted-ip`), `--chroot`, `--uid`/`--gid`, `--daemon`, `--pidfile`.
- Apache-2.0 licensed.

## Installation

```sh
cargo install darkhttpd
# or
cargo install darkhttpd-rs
```

## Building from source

```sh
cargo build --release
```

## Usage

Serve `/var/www/htdocs` on the default port (`80` if root, else `8080`):

```sh
darkhttpd /var/www/htdocs
```

Serve `~/public_html` on port `8081` bound to `127.0.0.1`:

```sh
darkhttpd ~/public_html --port 8081 --addr 127.0.0.1
```

Run `darkhttpd` without arguments (or with `--help`) to see all options.

## Testing

```sh
cargo test --workspace
```

## Publishing to crates.io

Both `darkhttpd` and `darkhttpd-rs` are configured in this workspace:

```sh
cargo publish --workspace
```
