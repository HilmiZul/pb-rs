# PocketBase-Rust

[![CI](https://github.com/HilmiZul/pb-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/HilmiZul/pb-rs/actions/workflows/ci.yml)
[![Release](https://github.com/HilmiZul/pb-rs/actions/workflows/release.yml/badge.svg)](https://github.com/HilmiZul/pb-rs/actions/workflows/release.yml)

A Rust rewrite and port of PocketBase, built as my _**first experiment**_ with Agentic AI and I'm doing for a short research.

I really appreciate Gani Georgiev for creating this amazing project. Thank you.

## Upstream

Check out the original [https://ganigeorgiev.com/pocketbase/pocketbase/releases](https://ganigeorgiev.com/pocketbase/pocketbase/releases)

## Build

```sh
cargo build --release
# binary: target/release/pocketbase
```

## Update

The binary can update itself from this repository's GitHub releases:

```sh
./pocketbase update              # creates a pb_data backup by default
./pocketbase update --backup=false
```

`pocketbase --version` reports the PocketBase compatibility version (`0.43.1`);
`update` compares the port's own release version instead.

## License

PocketBase (c) Gani Georgiev; see `LICENSE.md`.
