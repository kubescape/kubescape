# Kubescape Documentation

Welcome to the Kubescape documentation. This directory contains detailed guides and references for using Kubescape.

[![Docs](https://img.shields.io/badge/docs-latest-brightgreen?logo=gitbook)](https://kubescape.io/docs/)
[![GitHub](https://img.shields.io/github/license/kubescape/kubescape)](https://github.com/kubescape/kubescape/blob/master/LICENSE)
[![Contributions Welcome](https://img.shields.io/badge/contributions-welcome-brightgreen.svg)](https://github.com/kubescape/project-governance/blob/main/CONTRIBUTING.md)

## 📚 Documentation Index

### Getting Started

| Document | Description |
|----------|-------------|
| [Installation Guide](installation.md) | How to install Kubescape on various platforms |
| [Getting Started](getting-started.md) | First steps with Kubescape, basic usage examples |

### Reference

| Document | Description |
|----------|-------------|
| [CLI Reference](cli-reference.md) | Complete command-line reference for all Kubescape commands |
| [Architecture](architecture.md) | Technical architecture of Kubescape CLI and Operator |
| [CEL Rule Engine](cel-engine.md) | Evaluating ValidatingAdmissionPolicy rules offline, and how scan and admission stay equivalent |
| [CEL Conversion Guide](cel-conversion.md) | Migrating a regolibrary control from Rego to CEL: procedure, parity criteria and migration log |
| [Evidence of Finding](evidence-contract.md) | What a rule must emit for `--show-evidence` to show a path, a value and a line, and the ways evidence goes missing |

### Features

| Document | Description |
|----------|-------------|
| [Language Server (LSP)](lsp.md) | Editor integration (Neovim, Zed, VS Code) with diagnostics, hover docs, and quick fixes |
| [MCP Server](mcp-server.md) | AI assistant integration via Model Context Protocol |
| [Providers](providers.md) | Backend services compatible with Kubescape |
| [Image Scanning](image-scanning.md) | Scan container images for vulnerabilities 

### CI/CD Integrations

| Document | Description |
|----------|-------------|
| [Azure Pipelines](azure-pipelines.md) | Integrate Kubescape with Azure Pipelines |
| [CircleCI](circleci.md) | Integrate Kubescape with CircleCI pipelines |
| [GitHub Code Scanning](github-code-scanning.md) | Upload SARIF results to GitHub Code Scanning |
| [GitLab CI](gitlab-ci.md) | Integrate Kubescape with GitLab CI/CD |
| [Harbor](harbor.md) | Integrate Kubescape as a Harbor registry scanner *(Community / Experimental, not officially supported)* |
| [Jenkins](jenkins.md) | Integrate Kubescape with Jenkins pipelines |

### Output Formats & Analysis

| Document | Description |
|----------|-------------|
| [Config Output](config-output.md) | Render configuration output in multiple formats |
| [Image VEX Output](image-vex-output.md) | Understand VEX status in image scan output |
| [List CSV Output](list-csv-output.md) | Generate CSV output for the list command |
| [Namespace Selector Analysis](namespace-selector-analysis.md) | Understand namespace selectors in reachability and exposure analysis |
| [Path Containment](path-containment.md) | Path containment checks for renderer-owned manifests |
| [RBAC Impersonation Analysis](rbac-impersonation-analysis.md) | Analyze impersonation targets and effective permissions |
| [Gateway Mirror Exposure](gateway-mirror-exposure.md) | Analyze RequestMirror exposure |

### Support

| Document | Description |
|----------|-------------|
| [Troubleshooting](troubleshooting.md) | Common issues and solutions |

### Additional Resources

| Document | Description |
|----------|-------------|
| [Security Self-Assessment](security/self-assessment.md) | Evidence-backed security assessment; currently incomplete pending maintainer review |
| [Environment Dependencies Policy](environment-dependencies-policy.md) | Policy on external dependencies |
| [Resource Streaming Implementation](STREAMING_IMPLEMENTATION.md) | How resource streaming bounds collection memory; documents KUBESCAPE_SPILL_DIR and KUBESCAPE_PARTITION_STORE |
| [GoReleaser E2E Hook](goreleaser-e2e.md) | How the GoReleaser post-build hook runs smoke tests against release artifacts |

## 📁 Subdirectories

| Directory | Description |
|-----------|-------------|
| [img/](img/) | Images and diagrams used in documentation |
| [proposals/](proposals/) | Design proposals and RFCs |
| [providers/](providers/) | Provider-specific documentation |
| [security/](security/) | Security assessment and related documentation |

## 🔗 External Documentation

- **[Kubescape Website](https://kubescape.io)** - Official website with additional guides
- **[Kubescape Docs Hub](https://kubescape.io/docs/)** - Comprehensive online documentation
- **[Controls Reference](https://kubescape.io/docs/controls/)** - List of all security controls
- **[Helm Charts](https://github.com/kubescape/helm-charts)** - Operator installation
- **[Regolibrary](https://github.com/kubescape/regolibrary)** - Security controls library

## 🤝 Contributing to Documentation

We welcome contributions to improve our documentation! Please see the [Contributing Guide](https://github.com/kubescape/project-governance/blob/main/CONTRIBUTING.md) for details.

### Documentation Style

- Use clear, concise language
- Include code examples where applicable
- Keep command examples copy-pasteable
- Update the table of contents when adding sections
- Test all commands before documenting them

## 📝 Document Status

| Document | Status | Description |
|----------|--------|-------------|
| [installation.md](installation.md) | ✅ Current | Installation methods for all platforms |
| [getting-started.md](getting-started.md) | ✅ Current | Quick start and usage examples |
| [cli-reference.md](cli-reference.md) | ✅ Current | Complete CLI command reference |
| [architecture.md](architecture.md) | ✅ Current | Technical architecture documentation |
| [lsp.md](lsp.md) | ✅ Current | Editor integration via Language Server Protocol (Neovim, Zed, VS Code) |
| [mcp-server.md](mcp-server.md) | ✅ Current | AI assistant integration (MCP) |
| [troubleshooting.md](troubleshooting.md) | ✅ Current | Common issues and solutions |
| [providers.md](providers.md) | ✅ Current | Backend service providers |
| [environment-dependencies-policy.md](environment-dependencies-policy.md) | ✅ Current | Dependency policies |
| [ics-ot-workloads.md](ics-ot-workloads.md) | ✅ Current | Scanning ICS/OT workloads on Kubernetes |
| [cel-engine.md](cel-engine.md) | ✅ Current | CEL rule engine: offline VAP evaluation and scan/admission equivalence |
| [cel-conversion.md](cel-conversion.md) | ✅ Current | Rego-to-CEL migration guide: procedure, divergence handling and log |
| [image-scanning.md](image-scanning.md) | ✅ Current | Scanning container images for vulnerabilities |
| [evidence-contract.md](evidence-contract.md) | ✅ Current | Evidence of Finding: path kinds, syntax, resolution and redaction for rule authors |
| [security/self-assessment.md](security/self-assessment.md) | 🟡 Incomplete | Security self-assessment pending maintainer review |
| [STREAMING_IMPLEMENTATION.md](STREAMING_IMPLEMENTATION.md) | ✅ Current | Streaming implementation details |
| [goreleaser-e2e.md](goreleaser-e2e.md) | ✅ Current | GoReleaser post-build E2E hook |
| [azure-pipelines.md](azure-pipelines.md) | ✅ Current | Azure Pipelines integration |
| [circleci.md](circleci.md) | ✅ Current | CircleCI integration |
| [github-code-scanning.md](github-code-scanning.md) | ✅ Current | GitHub Code Scanning integration |
| [gitlab-ci.md](gitlab-ci.md) | ✅ Current | GitLab CI integration |
| [harbor.md](harbor.md) | ✅ Current | Experimental Harbor integration |
| [jenkins.md](jenkins.md) | ✅ Current | Jenkins integration |
| [config-output.md](config-output.md) | ✅ Current | Configuration output rendering |
| [image-vex-output.md](image-vex-output.md) | ✅ Current | Image VEX output |
| [list-csv-output.md](list-csv-output.md) | ✅ Current | CSV output for list commands |
| [namespace-selector-analysis.md](namespace-selector-analysis.md) | ✅ Current | Namespace selector analysis |
| [path-containment.md](path-containment.md) | ✅ Current | Path containment checks |
| [rbac-impersonation-analysis.md](rbac-impersonation-analysis.md) | ✅ Current | RBAC impersonation analysis |
| [gateway-mirror-exposure.md](gateway-mirror-exposure.md) | ✅ Current | Gateway RequestMirror exposure analysis |

---

## 📖 Quick Links

| I want to... | Go to... |
|--------------|----------|
| Install Kubescape | [Installation Guide](installation.md) |
| Run my first scan | [Getting Started](getting-started.md#run-your-first-scan) |
| See all CLI options | [CLI Reference](cli-reference.md) |
| Use Kubescape in Neovim, Zed, or VS Code | [Language Server (LSP)](lsp.md) |
| Use Kubescape with AI assistants | [MCP Server](mcp-server.md) |
| Fix a problem | [Troubleshooting](troubleshooting.md) |
| Understand the architecture | [Architecture](architecture.md) |
