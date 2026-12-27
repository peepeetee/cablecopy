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

Releases are built on a Mac, not on GitHub. Once, install the tools:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust
brew install zig gh
cargo install --locked cargo-zigbuild
gh auth login
```

Then raise the version in `Cargo.toml`, add its section to `CHANGELOG.md`,
commit and push, and run:

```sh
scripts/release.sh             # builds the five binaries and SHA256SUMS into dist/
scripts/release.sh --publish   # the same, then creates the GitHub release v<version>
```

The script maps this computer's folder names out of the binaries
(`--remap-path-prefix`) and stops if one still contains the user name, the
home folder or the host name. The Windows build is the `x86_64-pc-windows-gnu`
target, which needs no Visual C++ runtime.
