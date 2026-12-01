# Contributing

Bug reports and pull requests are welcome.

## Building

```bash
cargo build --release
```

## Before you open a pull request

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks on every pull request.

Keep pull requests focused on one change. If you want to change how keys are generated or how files are written, open an issue first so we can discuss it.

Found a security problem? Don't open an issue, see [SECURITY.md](SECURITY.md).
