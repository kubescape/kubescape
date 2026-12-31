# Installation Guide

This guide covers all the ways to install Kubescape on your system.

## Table of Contents

- [Quick Install](#quick-install)
- [Package Managers](#package-managers)
- [Manual Installation](#manual-installation)
- [Verification](#verification)
- [Updating](#updating)
- [Uninstalling](#uninstalling)

---

## Quick Install

### Linux / macOS (Recommended)

```bash
script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script"
```

The command runs the script only after it has arrived. A shell that reads it from a pipe still reports success when the download is empty or fails. In a CI job, add `|| exit 1` at the end so that a failed installation stops the job. The command is written for bash, zsh and other POSIX shells; in fish, start `bash` first.

The bootstrap trusts the script served directly by `raw.githubusercontent.com` over HTTPS. Keep `-L` with `--max-redirs 0` so curl rejects a redirect before Bash can run either the redirect body or a script from another location. If the URL moves, verify the new location before updating the command. [curl supports `--max-redirs` since 7.5](https://curl.se/docs/optionsall.html).

This script:
- Detects your OS and architecture (x86_64, ARM64/M1/M2)
- Downloads the latest release
- Installs to `~/.kubescape/`
- Adds to your PATH

### Windows (PowerShell)

Requires PowerShell v5.0 or higher:

```powershell
iwr -useb https://raw.githubusercontent.com/kubescape/kubescape/master/install.ps1 | iex
```

If you get an execution policy error:
```powershell
Set-ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Install a Specific Version

```bash
script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script" install.sh -v v3.0.0
```

---

## Package Managers

### Homebrew (macOS/Linux)

```bash
brew install kubescape
```

> **Note**: The [official Homebrew formula](https://formulae.brew.sh/formula/kubescape#default) has git scanning disabled. For full functionality, use the [install script](#quick-install) or a [GitHub release](#manual-installation).

### Krew (kubectl plugin)

```bash
kubectl krew update
kubectl krew install kubescape

# Use as kubectl plugin
kubectl kubescape scan
```

### Arch Linux

```bash
# Build from source
yay -S kubescape

# Or install pre-built binary (faster)
yay -S kubescape-bin
```

> **Note**: AUR packages are community-supported.

### openSUSE

```bash
sudo zypper refresh
sudo zypper install kubescape
```

> **Note**: Community-supported.

### NixOS / Nix

```bash
# Try in ephemeral shell
nix-shell -p kubescape

# Or add to configuration.nix
environment.systemPackages = with pkgs; [ kubescape ];

# Or with home-manager
home.packages = with pkgs; [ kubescape ];
```

> **Note**: Community-supported. See [NixOS support](https://wiki.nixos.org/wiki/Support) for issues.

### Chocolatey (Windows)

```powershell
choco install kubescape
```

> **Note**: [Community-supported](https://community.chocolatey.org/packages/kubescape).

### Scoop (Windows)

```powershell
scoop install kubescape
```

> **Note**: [Community-supported](https://scoop.sh/#/apps?q=kubescape).

---

## Manual Installation

### Download from GitHub Releases

1. Go to the [Releases page](https://github.com/kubescape/kubescape/releases)
2. Download the appropriate binary for your OS/architecture
3. Make it executable and move to your PATH:

```bash
# Linux/macOS example
chmod +x kubescape
sudo mv kubescape /usr/local/bin/
```

### Build from Source

Requirements:

- [Go](https://go.dev/doc/install) at the version in the `go` line of [`go.mod`](../go.mod). Go 1.21 and later download that toolchain automatically when `GOTOOLCHAIN` is `auto`, the default in the standard Go distribution. With `local`, `path` or a `+path` suffix, Go does not download it, so install that version yourself.
- Git
- Make (optional: `make build` runs `go build -v .`)

The Makefile builds with `CGO_ENABLED=0`, so no C compiler is needed. Go downloads the module dependencies listed in `go.mod` on the first build and checks them against `go.sum`.

```bash
git clone https://github.com/kubescape/kubescape.git
cd kubescape
make build
make test     # optional: runs the unit tests
```

---

## Verification

After installation, verify Kubescape is working:

```bash
# Check version
kubescape version

# Run a simple scan (requires cluster access)
kubescape scan

# Or scan a sample file
kubescape scan https://raw.githubusercontent.com/kubernetes/examples/master/guestbook/all-in-one/guestbook-all-in-one.yaml
```

### Expected Output

```
Kubescape version: vX.X.X
```

---

## Updating

### Script Installation

Re-run the install script to get the latest version:

```bash
script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script"
```

### Package Managers

Use your package manager's update command:

```bash
# Homebrew
brew upgrade kubescape

# Krew
kubectl krew upgrade kubescape
```

---

## Uninstalling

### Script Installation

```bash
rm -rf ~/.kubescape
# Remove from PATH in your shell config (.bashrc, .zshrc, etc.)
```

### Package Managers

Use your package manager's uninstall command:

```bash
# Homebrew
brew uninstall kubescape

# Krew
kubectl krew uninstall kubescape
```

---

## Next Steps

- [Getting Started Guide](getting-started.md) - Run your first scan
- [CLI Reference](cli-reference.md) - Full command reference
- [Troubleshooting](troubleshooting.md) - Common issues and solutions
