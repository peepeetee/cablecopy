# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the Windows release binary on this PC into dist\. Copy it to
# dist-windows/ on the Mac, where scripts/release.sh publishes the release.
#
# Needs: rustup with the MSVC toolchain (Visual Studio Build Tools, "Desktop
# development with C++"). See docs/build.md.
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

if (git status --porcelain --untracked-files=no) {
  throw 'uncommitted changes: commit first, so the binary names a real commit'
}
$target = 'x86_64-pc-windows-msvc'
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
$rustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
# No Visual C++ runtime needed on the other PC, and none of this computer's
# folder names in the binary.
$env:RUSTFLAGS = "-C target-feature=+crt-static --remap-path-prefix=$PWD=/cablecopy --remap-path-prefix=$cargoHome=/cargo --remap-path-prefix=$rustupHome=/rustup --remap-path-prefix=$($env:USERPROFILE)=/home"
$env:CARGO_INCREMENTAL = '0'

rustup target add $target | Out-Null
cargo build --release --locked --target $target
if ($LASTEXITCODE -ne 0) { throw 'build failed' }

Remove-Item -Recurse -Force dist -ErrorAction SilentlyContinue
New-Item -ItemType Directory dist | Out-Null
$out = 'dist\cablecopy-windows-amd64.exe'
Copy-Item "target\$target\release\cablecopy.exe" $out

# Refuse to hand over a binary that still names this user, folder or PC.
$text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes((Resolve-Path $out)))
# The project's public address may hold the same name as the user's.
$text = $text -replace 'github\.com/[A-Za-z0-9_-]+/cablecopy', ''
foreach ($word in @($env:USERPROFILE, $env:USERNAME, $env:COMPUTERNAME, "$PWD")) {
  if ($word.Length -ge 3 -and $text.IndexOf($word, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
    throw "$out contains `"$word`": do not publish it"
  }
}
& $out version
(Get-FileHash $out -Algorithm SHA256).Hash.ToLower() + "  cablecopy-windows-amd64.exe"
