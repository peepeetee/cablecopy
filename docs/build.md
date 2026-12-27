# Build

Needs Rust (stable, via [rustup](https://rustup.rs)).

```sh
cargo test --release && cargo clippy --all-targets -- -D warnings
cargo build --release                      # -> target/release/cablecopy

# Windows exe from a Mac (no MinGW needed): Zig + cargo-zigbuild
rustup target add x86_64-pc-windows-gnu
cargo install --locked cargo-zigbuild      # and put zig on PATH
cargo zigbuild --release --target x86_64-pc-windows-gnu
```

On a Windows PC, `cargo build --release` builds it natively.

Linux, static (musl) binaries from a Mac, the same way:

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo zigbuild --release --target x86_64-unknown-linux-musl
cargo zigbuild --release --target aarch64-unknown-linux-musl
```

CI (GitHub Actions, `.github/workflows/ci.yml`) runs `cargo fmt --check`,
clippy with `-D warnings` and the tests on Ubuntu, Windows and macOS on
every push, then builds release binaries for Linux (x86_64 musl), Windows
and macOS (arm64) as downloadable artifacts.

## Releases

Raise the version in `Cargo.toml`, then push that commit to the `release`
branch (`git push origin main:release`). `.github/workflows/release.yml`
builds the five binaries on GitHub's machines and publishes them as a GitHub
release tagged `v<version>`, with a `SHA256SUMS` file. Pushing a tag such as
`v0.2.0` does the same.
