# darkhttpd-rs

A simple, single-threaded, static content HTTP/1.1 webserver rewritten in Rust from [darkhttpd](https://unix4lyfe.org/darkhttpd/).

This crate provides the `darkhttpd-rs` binary, backed by the [`darkhttpd`](https://crates.io/crates/darkhttpd) crate.

## Installation

```sh
cargo install darkhttpd-rs
```

## Usage

```sh
darkhttpd-rs /var/www/htdocs --port 8080
```

Run `darkhttpd-rs` without arguments (or with `--help`) for all flags.
