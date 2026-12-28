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

`sudo scripts/test-cables.sh target/debug/cablecopy` tests `web --dhcp`,
and one computer with two cables, between simulated computers on Linux.

## Texts and languages

English is written in place, as `L('...')` in the scripts of the pages.
`src/web/zh.json` has the Chinese: `ui` for texts of the pages,
`msg` for messages made in Rust (`{0}` stands for any text). A text without an
entry stays English on the page. A test fails when a page's text has no entry,
or an entry's text is gone. A new Rust message is not caught: add it to `msg`.

## Releases

Releases are built on your own computers, not on GitHub: the macOS and Linux
files on a Mac, the Windows file on a PC. Once, install the tools.

Mac:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust
brew install zig gh
cargo install --locked cargo-zigbuild
gh auth login
```

PC: Rust from [rustup](https://rustup.rs) and the Visual Studio Build Tools
with "Desktop development with C++" (rustup offers to install them).

Then raise the version in `Cargo.toml`, add its section to `CHANGELOG.md`,
commit and push, and with both computers on that commit:

```
scripts\release.ps1            # PC: builds dist\cablecopy-windows-amd64.exe
# copy that file to dist-windows/ in the Mac's copy of the repo
scripts/release.sh             # Mac: builds the other four and SHA256SUMS into dist/
scripts/release.sh --publish   # Mac: the same, then creates the GitHub release v<version>
```

Both scripts map the computer's folder names out of the binaries
(`--remap-path-prefix`) and stop if one still contains the user name, the
home folder or the computer's name.
