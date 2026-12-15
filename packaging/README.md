# Packaging

Build and distribution recipes for Vantablack. Each subdirectory holds the inputs for one
channel; this file is the instruction set for all of them.

| Path | Channel | Inputs |
| :-- | :-- | :-- |
| `aur/` | Arch Linux (AUR, `vantablack-bin`) | `PKGBUILD`, `vantablack.service`, `vantablack.desktop` |
| `debian/` | Debian / Ubuntu (`.deb`) | `cargo-deb` manifest in `Cargo.toml`, unit and desktop file |
| `rpm/` | Fedora / RHEL | `vantablack.spec` |
| `homebrew/` | macOS and Linux via Homebrew | `Formula/vantablack.rb` for the `homebrew-vantablack` tap |
| `macos/` | macOS app bundle, DMG and Network Extension | `build_dmg.sh`, `NetworkExtension/` |
| `winget/` | Windows package manager | `publish_winget.ps1` |
| `code_signing/` | Windows Authenticode | Signing instructions (below) |
| `verify_signed_release.sh` | Release gate | Checks a signed release |

> Version strings in the examples below are the ones the files were written against.
> Substitute the version you are packaging.

---

## Arch Linux — AUR (`vantablack-bin`)

1. Register an account on [https://aur.archlinux.org/](https://aur.archlinux.org/) and add your public SSH key in Account Settings.
2. Clone the AUR repository:
   ```bash
   git clone ssh://aur@aur.archlinux.org/vantablack-bin.git
   cd vantablack-bin
   ```
3. Copy `PKGBUILD`, `vantablack.service`, and `vantablack.desktop` from `packaging/aur/` into the cloned repo.
4. Generate the `.SRCINFO` metadata file:
   ```bash
   makepkg --printsrcinfo > .SRCINFO
   ```
5. Commit and push:
   ```bash
   git add PKGBUILD .SRCINFO vantablack.service vantablack.desktop
   git commit -m "release: update to <version>"
   git push origin master
   ```
6. Anyone on Arch Linux, Manjaro, or EndeavourOS can now run:
   ```bash
   yay -S vantablack-bin
   # or
   paru -S vantablack-bin
   ```

---

## Debian / Ubuntu (`.deb`)

Build an installable `.deb` directly with `cargo-deb`:

```bash
# 1. Install cargo-deb
cargo install cargo-deb

# 2. Build the package
cargo deb --bin ggn
```

The package is written to `target/debian/`, and its name carries the current crate version
(`[package.metadata.deb]` in `Cargo.toml` supplies the metadata, unit and desktop files).

Install it with:

```bash
sudo dpkg -i target/debian/vantablack_<version>_amd64.deb
# If dependencies are missing:
sudo apt-get install -f
```

---

## Fedora / RHEL (RPM)

`rpm/vantablack.spec` is the spec for Fedora and RHEL builds. Read the spec itself for the
`BuildRequires` it assumes and the `%files` list it expects; it has no separate instructions.

---

## Homebrew (`homebrew-vantablack`)

The tap lets macOS and Linux users install Vantablack via Homebrew.

### User installation

```bash
# Add this tap
brew tap KELLERBABG/vantablack

# Install Vantablack
brew install vantablack

# Or run as a background service
brew services start vantablack
```

### Setting up the tap repository

1. Create a new public GitHub repository named `homebrew-vantablack` under the `KELLERBABG` account:
   [https://github.com/new?name=homebrew-vantablack](https://github.com/new?name=homebrew-vantablack)
2. Push the `Formula/` directory into that repository:
   ```bash
   git clone https://github.com/KELLERBABG/homebrew-vantablack.git
   cd homebrew-vantablack
   # Copy Formula/vantablack.rb from packaging/homebrew/Formula/
   mkdir -p Formula
   cp /path/to/vantablack/packaging/homebrew/Formula/vantablack.rb Formula/
   git add Formula/vantablack.rb
   git commit -m "feat: initial Vantablack formula (<version>)"
   git push origin main
   ```
3. Users can install with `brew install KELLERBABG/vantablack/vantablack`.

---

## macOS

The Rust daemon builds for `aarch64-apple-darwin` and `x86_64-apple-darwin`. The default
desktop feature uses the native tao/wry shell; the headless binary is suitable for launchd
or a local SOCKS5 service.

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin --no-default-features --bin ggn
```

A repository-side Network Extension target boundary is provided in
`packaging/macos/NetworkExtension/`: `GhostPacketTunnelProvider.swift`, its `Info.plist`,
and the required entitlements. The provider owns only Apple's lifecycle and packet-flow
settings; the Rust core remains entitlement-free and must be linked through the signed host
application's `VpnIngress`/`TunDevice` bridge. Do not ship the checked-in skeleton as a
production VPN until an Xcode host target supplies that FFI bridge and Apple signs the
provisioning profile.

The release gate is therefore split:

* archive and headless SOCKS builds are reproducible in CI;
* the Network Extension is signed and exercised on a macOS host with the
  `com.apple.developer.networking.networkextension` entitlement.

`packaging/macos/build_dmg.sh` produces the DMG; treat its output as unsigned until the
signing step above has run.

---

## Windows code signing (Authenticode)

Windows SmartScreen warns users when running newly released unsigned executables until the
binary accumulates download reputation. Signing the installer (`ggn-<version>-windows-setup.exe`)
and binary (`ggn.exe`) removes that warning immediately.

### Option 1: free signing for open source via SignPath.io (recommended)

[SignPath Foundation](https://about.signpath.io/open-source/) provides free code-signing
certificates for open-source projects hosted on GitHub.

1. Apply for a free open-source project account at [https://about.signpath.io/open-source/](https://about.signpath.io/open-source/).
2. Connect your GitHub repository `KELLERBABG/Vantablack`.
3. Add the SignPath GitHub Actions step into `.github/workflows/release.yml`:
   ```yaml
   - name: Sign Windows Artifacts with SignPath
     uses: signpath/github-action-submit-signing-request@v1
     with:
       api-token: ${{ secrets.SIGNPATH_API_TOKEN }}
       organization-id: ${{ secrets.SIGNPATH_ORG_ID }}
       project-slug: 'vantablack'
       signing-policy-slug: 'release-signing'
       artifact-path: 'dist/ggn-${{ github.ref_name }}-windows-setup.exe'
   ```

### Option 2: commercial Authenticode certificate (Certum / DigiCert / Sectigo)

If you acquire a Standard Code Signing Certificate (e.g. Certum Open Source, about 70 EUR/year):

1. Export the certificate as a password-protected `.pfx` file.
2. Encode the `.pfx` as base64:
   ```powershell
   [Convert]::ToBase64String([IO.File]::ReadAllBytes("certificate.pfx")) | Set-Clipboard
   ```
3. Store it in GitHub repository secrets as `WINDOWS_CERT_BASE64` and `WINDOWS_CERT_PASSWORD`.
4. Sign the binary and installer before creating the release in `.github/workflows/release.yml`:
   ```powershell
   # Decode cert in runner
   [IO.File]::WriteAllBytes("cert.pfx", [Convert]::FromBase64String($env:WINDOWS_CERT_BASE64))

   # Sign setup installer
   & "C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe" sign /fd SHA256 /f cert.pfx /p $env:WINDOWS_CERT_PASSWORD /tr http://timestamp.digicert.com /td SHA256 dist\ggn-*-windows-setup.exe
   ```

### Option 3: Inno Setup integrated signing

In `installer/ggn.iss`, Inno Setup supports native signing hooks:

```pascal
[Setup]
SignTool=signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $f
```

This signs both the uninstaller (`unins000.exe`) and the installer package during compilation.

---

## Windows package manager (winget)

`winget/publish_winget.ps1` submits the manifest update to the winget repository. It has no
separate instructions; read the script for the publisher, package identifier and installer
URL it writes.

---

## Release gate

`packaging/verify_signed_release.sh` is the gate for a signed release: it checks the
artifacts it is pointed at. A release that has not been through signing and this script is
unsigned, and must not be described as signed — `DEV/RELEASE_GATE.md` records which gate
items were measured and which were withheld.
