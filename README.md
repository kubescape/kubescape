[![Version](https://img.shields.io/github/v/release/kubescape/kubescape)](https://github.com/kubescape/kubescape/releases)
[![build](https://github.com/kubescape/kubescape/actions/workflows/02-release.yaml/badge.svg)](https://github.com/kubescape/kubescape/actions/workflows/02-release.yaml)
[![Go Report Card](https://goreportcard.com/badge/github.com/kubescape/kubescape)](https://goreportcard.com/report/github.com/kubescape/kubescape)
[![Gitpod Ready-to-Code](https://img.shields.io/badge/Gitpod-Ready--to--Code-blue?logo=gitpod)](https://gitpod.io/#https://github.com/kubescape/kubescape)
[![GitHub](https://img.shields.io/github/license/kubescape/kubescape)](https://github.com/kubescape/kubescape/blob/master/LICENSE)
[![CNCF](https://shields.io/badge/CNCF-Incubating%20project-blue?logo=linux-foundation&style=flat)](https://landscape.cncf.io/?item=provisioning--security-compliance--kubescape)
[![Artifact HUB](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubescape)](https://artifacthub.io/packages/search?repo=kubescape)
[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fkubescape%2Fkubescape.svg?type=shield&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fkubescape%2Fkubescape?ref=badge_shield&issueType=license)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/6944/badge)](https://www.bestpractices.dev/projects/6944)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/kubescape/kubescape/badge)](https://securityscorecards.dev/viewer/?uri=github.com/kubescape/kubescape)
[![Docs](https://img.shields.io/badge/docs-latest-brightgreen?logo=gitbook)](https://kubescape.io/docs/)
[![Stars](https://img.shields.io/github/stars/kubescape/kubescape?style=social)](https://github.com/kubescape/kubescape/stargazers)
[![Twitter Follow](https://img.shields.io/twitter/follow/kubescape?style=social)](https://twitter.com/kubescape)
[![Slack](https://img.shields.io/badge/slack-kubescape-blueviolet?logo=slack)](https://cloud-native.slack.com/archives/C04EY3ZF9GE)

# Kubescape

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/cncf/artwork/master/projects/kubescape/stacked/white/kubescape-stacked-white.svg" width="150">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/cncf/artwork/master/projects/kubescape/stacked/color/kubescape-stacked-color.svg" width="150">
  <img alt="Kubescape logo" align="right" src="https://raw.githubusercontent.com/cncf/artwork/master/projects/kubescape/stacked/color/kubescape-stacked-color.svg" width="150">
</picture>

_Comprehensive Kubernetes Security from Development to Runtime_

Kubescape is an open-source Kubernetes security platform that provides comprehensive security coverage, from left to right across the entire development and deployment lifecycle. It offers hardening, posture management, and runtime security capabilities to ensure robust protection for Kubernetes environments.

Kubescape was created by [ARMO](https://www.armosec.io/?utm_source=github&utm_medium=repository) and is a [Cloud Native Computing Foundation (CNCF) incubating project](https://www.cncf.io/projects/).

_Please [star ⭐](https://github.com/kubescape/kubescape/stargazers) the repo if you want us to continue developing and improving Kubescape!_

---

## 📑 Table of Contents

- [Features](#-features)
- [Demo](#-demo)
- [Quick Start](#-quick-start)
- [Installation](#-installation)
- [CLI Commands](#%EF%B8%8F-cli-commands)
- [Usage Examples](#-usage-examples)
- [Architecture](#%EF%B8%8F-architecture)
- [In-Cluster Operator](#%EF%B8%8F-in-cluster-operator)
- [Integrations](#-integrations)
- [Community](#-community)
- [Changelog](#changelog)
- [License](#license)

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔍 **Misconfiguration Scanning** | Scan clusters, YAML files, and Helm charts against NSA-CISA, MITRE ATT&CK®, and CIS Benchmarks |
| 🐳 **Image Vulnerability Scanning** | Detect CVEs in container images using [Grype](https://github.com/anchore/grype) |
| 🩹 **Image Patching** | Automatically patch vulnerable images using [Copacetic](https://github.com/project-copacetic/copacetic) |
| 🔧 **Auto-Remediation** | Automatically fix misconfigurations in Kubernetes manifests |
| 🛡️ **Admission Control** | Enforce security policies with Validating Admission Policies (VAP) |
| 📊 **Runtime Security** | eBPF-based runtime monitoring via [Inspektor Gadget](https://github.com/inspektor-gadget) |
| 🤖 **AI Integration** | MCP server for AI assistant integration |

---

## 🎬 Demo

<img src="docs/img/demo-v3.gif" alt="Kubescape CLI demo">

---

## 🚀 Quick Start

### 1. Install Kubescape

```sh
script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script"
```

> 💡 See [Installation](#-installation) for more options (Homebrew, Krew, Windows, etc.)

### 2. Run Your First Scan

```sh
# Scan your current cluster
kubescape scan

# Scan a specific YAML file or directory
kubescape scan /path/to/manifests/

# Scan a container image for vulnerabilities
kubescape scan image nginx:latest
```

### 3. Explore the Results

Kubescape provides a detailed security posture overview including:
- Control plane security status
- Access control risks
- Workload misconfigurations
- Network policy gaps
- Compliance scores (MITRE, NSA)

---

## 📦 Installation

### One-Line Install (Linux/macOS)

```bash
script=$(curl -fsSL --max-redirs 0 https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh) && test -n "$script" && bash -c "$script"
```

### Package Managers

| Platform | Command |
|----------|---------|
| **Homebrew** | `brew install kubescape` |
| **Krew** | `kubectl krew install kubescape` |
| **Arch Linux** | `yay -S kubescape` |
| **NixOS** | `nix-shell -p kubescape` |
| **Chocolatey** | `choco install kubescape` |
| **Scoop** | `scoop install kubescape` |

### Windows (PowerShell)

```powershell
iwr -useb https://raw.githubusercontent.com/kubescape/kubescape/master/install.ps1 | iex
```

📖 **[Full Installation Guide →](docs/installation.md)**

---

## 🛠️ CLI Commands

Kubescape provides a comprehensive CLI with the following commands:

| Command | Description |
|---------|-------------|
| [`kubescape scan`](#scanning) | Scan cluster, files, or images for security issues |
| [`kubescape scan image`](#image-scanning) | Scan container images for vulnerabilities |
| [`kubescape fix`](#auto-fix) | Auto-fix misconfigurations in manifest files, or print fixes for a cluster scan |
| [`kubescape patch`](#image-patching) | Patch container images to fix vulnerabilities |
| [`kubescape list`](#list-frameworks-and-controls) | List available frameworks and controls |
| [`kubescape download`](#offline-support) | Download artifacts for offline/air-gapped use |
| [`kubescape config`](#configuration) | Manage cached configurations |
| [`kubescape operator`](#operator-commands) | Interact with in-cluster Kubescape operator |
| [`kubescape vap`](#validating-admission-policies) | Manage Validating Admission Policies |
| [`kubescape mcpserver`](#mcp-server) | Start MCP server for AI assistant integration |
| `kubescape completion` | Generate shell completion scripts |
| `kubescape version` | Display version information |

---

## 📖 Usage Examples

### Scanning

#### Scan a Running Cluster

```bash
# Default scan (all frameworks)
kubescape scan

# Scan with a specific framework
kubescape scan framework nsa
kubescape scan framework mitre
kubescape scan framework cis-v1.23-t1.0.1

# Scan a specific control
kubescape scan control C-0005 -v
```

#### Scan Files and Repositories

```bash
# Scan local YAML files
kubescape scan /path/to/manifests/

# Scan a Helm chart
kubescape scan /path/to/helm/chart/

# Scan a Git repository
kubescape scan https://github.com/kubescape/kubescape

# Scan with Kustomize
kubescape scan /path/to/kustomize/directory/
```

A Kustomize scan renders only local inputs by default. A Kustomization that sets
a Helm `configHome` is refused (it can make Helm run a plugin from the scanned
repository), and remote resources, bases, components and Helm chart repositories
are not fetched. Pass `--enable-kustomize-remote-resources` to allow the remote
fetches on source you trust; `configHome` stays refused.

Helm scans use only dependencies already vendored in `charts/` and do not
fetch dependencies or modify the chart directory. Missing dependencies produce
a warning; rendering is attempted, but a missing dependency can prevent the entire
chart from rendering. To include them,
review their sources and explicitly prepare dependencies with Helm before
scanning. See [scanning Helm charts](docs/getting-started.md#scan-helm-charts).

#### Scan Options

```bash
# Include/exclude namespaces
kubescape scan --include-namespaces production,staging
kubescape scan --exclude-namespaces kube-system,kube-public

# Use alternative kubeconfig
kubescape scan --kubeconfig /path/to/kubeconfig

# Set compliance threshold (exit code 1 if below threshold).
# Score thresholds apply to the framework/control subcommands and to
# --view resource|control.
kubescape scan framework nsa --compliance-threshold 80
kubescape scan --view resource --compliance-threshold 80

# Set severity threshold
kubescape scan --severity-threshold high
```

#### Report Metadata Protection

```bash
# Hide sensitive metadata using deterministic pseudonymization
kubescape scan --hide

# Set exactly one master key before encrypting and decrypting (at least 16 bytes).
# Keep it: decrypting needs exactly the same key.
export KUBESCAPE_MASTER_KEY="your-secure-passphrase"

# Encrypt sensitive metadata into a JSON report
kubescape scan --encrypt --format json --output encrypted-report.json

# Decrypt the encrypted report
kubescape decrypt encrypted-report.json > decrypted-report.json
```

#### Output Formats

```bash
# JSON output
kubescape scan --format json --output results.json

# JUnit XML (for CI/CD)
kubescape scan --format junit --output results.xml

# SARIF (for GitHub Code Scanning)
kubescape scan --format sarif --output results.sarif

# HTML report
kubescape scan --format html --output report.html

# PDF report
kubescape scan --format pdf --output report.pdf

# CSV report
kubescape scan --format csv --output results.csv
```

### Image Scanning

```bash
# Scan a public image
kubescape scan image nginx:1.21

# Scan with verbose output
kubescape scan image nginx:1.21 -v

# Scan a private registry image
kubescape scan image myregistry/myimage:tag --username user --password pass

# Scan a specific variant from a multi-architecture image index
kubescape scan image nginx:1.27 --platform linux/amd64
```

For workload scans, Kubescape can infer image platforms from scheduled Nodes, node selectors, and required node affinity. Use `--image-platform` with `--scan-images` to override inference. See [multi-architecture image scanning](docs/multi-architecture-image-scanning.md) for details.

#### Using an Offline Grype Database
```bash
# Start the offline Grype-DB server (using docker)
docker run --rm -p8080:8080 quay.io/kubescape/grype-offline-db:v6-latest

# Scan an image using the offline database:
kubescape scan image --grype-db-url http://localhost:8080/databases/ nginx:latest
```

### Auto-Fix

Automatically fix misconfigurations in your manifest files:

```bash
# First, scan and save results to JSON
kubescape scan /path/to/manifests --format json --output results.json

# Then apply fixes
kubescape fix results.json

# Dry run (preview changes without applying)
kubescape fix results.json --dry-run

# Apply fixes without confirmation prompts
kubescape fix results.json --no-confirm

# Review each resource's changes and approve them one by one
kubescape fix results.json --interactive

# Keep the originals untouched: write the fixed copies to a directory instead
kubescape fix results.json --output-dir ./fixed

# Fix a cluster scan: the patched manifests are printed, never applied for you
kubescape scan --format json --output cluster.json
kubescape fix cluster.json | kubectl apply -f -
```

### Image Patching

Patch container images to fix OS-level vulnerabilities:

```bash
# Start buildkitd (required)
sudo buildkitd &

# Patch an image
sudo kubescape patch --image docker.io/library/nginx:1.22

# Specify custom output tag
sudo kubescape patch --image nginx:1.22 --tag nginx:1.22-patched

# See detailed vulnerability report
sudo kubescape patch --image nginx:1.22 -v
```

📖 **[Full Patch Command Documentation →](cmd/patch/README.md)**

### List Frameworks and Controls

```bash
# List available frameworks
kubescape list frameworks

# List all controls
kubescape list controls

# Output as JSON
kubescape list controls --format json
```

### Offline Support

Download an artifact bundle on a connected machine:

```bash
kubescape download artifacts --output ./artifacts
```

Copy the directory to the offline machine, then inspect it and use it for scanning:

```bash
kubescape list frameworks --use-artifacts-from ./artifacts
kubescape list controls --use-artifacts-from ./artifacts --framework NSA --search container
kubescape scan --use-artifacts-from ./artifacts
```

See [offline policy listing](docs/cli-reference.md#offline-policy-listing) for flag combinations and error behavior.
To download a single framework, use `kubescape download framework nsa --output /path/to/nsa.json`.

### Configuration

```bash
# View current configuration
kubescape config view

# Set account ID
kubescape config set accountID <your-account-id>

# Delete cached configuration
kubescape config delete
```

### Operator Commands

Interact with the in-cluster Kubescape operator:

```bash
# Trigger a configuration scan
kubescape operator scan configurations

# Trigger a vulnerability scan
kubescape operator scan vulnerabilities
```

### Validating Admission Policies

Manage Kubernetes Validating Admission Policies:

```bash
# Deploy the Kubescape CEL admission policy library
kubescape vap deploy-library | kubectl apply -f -

# Create a policy binding
kubescape vap create-policy-binding \
  --name my-policy-binding \
  --control C-0016 \
  --namespace my-namespace | kubectl apply -f -
```

### MCP Server

Start an MCP (Model Context Protocol) server for AI assistant integration:

```bash
kubescape mcpserver
```

The MCP server exposes Kubescape's vulnerability and configuration scan data to AI assistants, enabling natural language queries about your cluster's security posture.

**Available MCP Tools:**
- `list_vulnerability_manifests` - Discover vulnerability manifests
- `list_vulnerabilities_in_manifest` - List CVEs in a manifest
- `list_vulnerability_matches_for_cve` - Get details for a specific CVE
- `list_configuration_security_scan_manifests` - List configuration scan results
- `get_configuration_security_scan_manifest` - Get configuration scan details

---

## 🏗️ Architecture

Kubescape can run in two modes:

### CLI Mode

The CLI is a standalone tool that scans clusters, files, and images on-demand.

<div align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/img/ks-cli-arch-dark.svg">
      <img src="docs/img/ks-cli-arch-light.svg" width="800" alt="Kubescape CLI architecture: inputs (cluster, manifests, Git, images) flow into the OPA, Grype/Syft and Copacetic engines, which produce console, JSON/SARIF, HTML/PDF and JUnit output">
    </picture>
</div>

**Key Components:**
- **[Open Policy Agent (OPA)](https://github.com/open-policy-agent/opa)** - Policy evaluation engine
- **[Regolibrary](https://github.com/kubescape/regolibrary)** - Library of security controls
- **[Grype](https://github.com/anchore/grype)** - Image vulnerability scanning
- **[Copacetic](https://github.com/project-copacetic/copacetic)** - Image patching

### Operator Mode (In-Cluster)

For continuous monitoring, deploy the Kubescape operator via Helm.

<div align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/img/ks-operator-arch-dark.svg">
      <img src="docs/img/ks-operator-arch-light.svg" width="800" alt="Kubescape operator architecture: the Operator triggers Node Agent, Kubevuln and Kubescape, which write results to Storage, read by Prometheus and Kubernetes API clients">
    </picture>
</div>

**Additional Capabilities:**
- Continuous configuration scanning
- Image vulnerability scanning
- Runtime analysis with eBPF
- Network policy generation

📖 **[Full Architecture Documentation →](docs/architecture.md)**

---

## ☸️ In-Cluster Operator

The Kubescape operator provides continuous security monitoring in your cluster:

```bash
# Add the Kubescape Helm repository
helm repo add kubescape https://kubescape.github.io/helm-charts/

# Install the operator
helm upgrade --install kubescape kubescape/kubescape-operator \
  --namespace kubescape \
  --create-namespace
```

**Operator Features:**
- 🔄 Continuous misconfiguration scanning
- 🐳 Image vulnerability scanning for all workloads
- 🔍 Runtime threat detection (eBPF-based)
- 🌐 Network policy generation
- 📈 Prometheus metrics integration

📖 **[Operator Installation Guide →](https://kubescape.io/docs/operator/)**

---

## 🔌 Integrations

### CI/CD

| Platform | Integration |
|----------|-------------|
| **GitHub Actions** | [kubescape/github-action](https://github.com/marketplace/actions/kubescape) |
| **GitLab CI** | [Documentation](docs/gitlab-ci.md) |
| **Jenkins** | [Documentation](docs/jenkins.md) |
| **Azure Pipelines** | [Documentation](docs/azure-pipelines.md) |
| **CircleCI** | [Documentation](docs/circleci.md) |
| **GitHub Code Scanning** | [Documentation](docs/github-code-scanning.md) |
| **Harbor** | [Documentation](docs/harbor.md) — *(Community / Experimental, not officially supported)* |
| **MegaLinter** | [Documentation](https://megalinter.io/latest/descriptors/kubernetes_kubescape/) — open-source linters aggregator that embeds Kubescape and runs it when Kubernetes files are detected |

### IDE Extensions

| IDE | Extension |
|-----|-----------|
| **VS Code** | [Kubescape Extension](https://marketplace.visualstudio.com/items?itemName=kubescape.kubescape) |
| **Lens** | [Kubescape Lens Extension](https://github.com/kubescape/lens-extension) |

### AI Agents

An agent-agnostic plugin marketplace lives at
[`.agents/plugins/marketplace.json`](.agents/plugins/marketplace.json). It
registers the [`plugins/kubescape`](plugins/kubescape) plugin, which ships
[agent skills](https://agentskills.io/) for scanning, fixing findings and using
the [MCP server](docs/mcp-server.md), plus a `kubescape mcpserver` config.
Codex and Claude Code manifests are included in the plugin directory.

### Where You Can Use Kubescape

<div align="center">
    <img src="docs/img/ksfromcodetodeploy.png" alt="Kubescape integration points: IDE, CI, CD, Runtime">
</div>

---

## 👥 Community

Kubescape is a CNCF incubating project with an active community.

### Get Involved

- 💬 **[Slack - Users Channel](https://cloud-native.slack.com/archives/C04EY3ZF9GE)** - Ask questions, get help
- 💬 **[Slack - Developers Channel](https://cloud-native.slack.com/archives/C04GY6H082K)** - Contribute to development
- 🐛 **[GitHub Issues](https://github.com/kubescape/kubescape/issues)** - Report bugs and request features
- 📋 **[Project Board](https://github.com/orgs/kubescape/projects/4)** - See what we're working on
- 🗺️ **[Roadmap](https://github.com/kubescape/project-governance/blob/main/ROADMAP.md)** - Future plans

### Contributing

We welcome contributions! Please see our:
- **[Contributing Guide](https://github.com/kubescape/project-governance/blob/main/CONTRIBUTING.md)**
- **[Code of Conduct](https://github.com/cncf/foundation/blob/master/code-of-conduct.md)**

### Community Resources

- **[Community Info](https://github.com/kubescape/project-governance/blob/main/COMMUNITY.md)**
- **[Governance](https://github.com/kubescape/project-governance/blob/main/GOVERNANCE.md)**
- **[Security Policy](https://github.com/kubescape/project-governance/blob/main/SECURITY.md)**
- **[Maintainers](https://github.com/kubescape/project-governance/blob/main/MAINTAINERS.md)**

### Contributors

<a href="https://github.com/kubescape/kubescape/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=kubescape/kubescape"/>
</a>

---

## Changelog

Kubescape changes are tracked on the [releases page](https://github.com/kubescape/kubescape/releases).

---

## License

Copyright 2021-2025, the Kubescape Authors. All rights reserved.

Kubescape is released under the [Apache 2.0 license](LICENSE).

Kubescape is a [Cloud Native Computing Foundation (CNCF) incubating project](https://www.cncf.io/projects/kubescape/) and was contributed by [ARMO](https://www.armosec.io/?utm_source=github&utm_medium=repository).

<div align="center">
    <img src="https://raw.githubusercontent.com/cncf/artwork/refs/heads/main/other/cncf-member/incubating/color/cncf-incubating-color.svg" width="300" alt="CNCF Incubating Project">
</div>
