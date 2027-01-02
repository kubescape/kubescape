# Kubescape Language Server (LSP)

`kubescape lsp` runs a Language Server Protocol (LSP) server over standard input and output (`stdio`). Any editor with LSP support — including **Neovim**, **Zed**, and **VS Code** — can connect to it to get inline Kubescape security diagnostics, hover documentation, and one-click Quick Fixes directly while editing Kubernetes manifests.

All scanning runs locally against your workspace files (or unsaved editor buffers with `--scan-on-change`); **no cluster is contacted**.

---

## Features

- **Inline diagnostics**: Failed Kubescape controls appear directly on the offending YAML lines with severity mapped from Kubescape control scores (Critical/High → Error, Medium → Warning, Low → Info).
- **Hover documentation**: Hovering over a finding displays a Markdown card with the control ID and documentation link, severity, workload, failed/fix paths, and remediation guidance. For an RBAC subject, the paths are relative to its binding, and paths in the role start with the role's kind and name (for example `ClusterRole/admin: rules[0].verbs[0]`).
- **Quick Fixes & Fix All**: Supports `quickfix` (and `quickfix.kubescape`) for individual controls as well as `source.fixAll` (and `source.fixAll.kubescape`) to apply all auto-fixable remediations in memory without silently mutating files on disk.
- **Scoped Security Exceptions (`--exceptions`)**: Loads a standard Kubescape `PostureExceptionPolicy` JSON file (staying in sync with `kubescape scan --exceptions`), automatically rescans open manifests when the file changes on disk, and offers a per-workload **`Kubescape: Exclude <controlID> for <Kind>/<name>`** quick fix that creates or appends a scoped exception entry via standard LSP `WorkspaceEdit`. When the policy file is open in the **same** `kubescape lsp` server, saved or not and even if it isn't on disk yet, the action needs only `workspace.workspaceEdit.documentChanges`, because the server has the open document's version (your editor must attach both the manifest and the JSON exceptions buffer to that same server instance; see [Using `--exceptions` with Neovim](#using---exceptions-with-neovim)). Only a policy file that is neither open in the server nor on disk also needs `create` in `workspace.workspaceEdit.resourceOperations`, and a file that is on disk but not open gets no action until you open it. See [When the Exclude quick fix is offered](#when-the-exclude-quick-fix-is-offered) for the details.
- **Live scanning while typing (`--scan-on-change`)**: Stages unsaved edits into a temporary overlay and scans on a debounce timer without writing to your workspace.
- **Dynamic multi-root workspaces**: Supports `workspaceFolders`, `rootUri`, `rootPath`, and `workspace/didChangeWorkspaceFolders` notifications.

---

## Prerequisites

- `kubescape` installed and available on your `PATH` (or note its absolute path via `which kubescape`). See the [Installation Guide](installation.md).
- Verify your binary includes the `lsp` subcommand:

```bash
kubescape lsp --help
```

---

## CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--debounce <duration>` | `500ms` | Wait time after the last save (or edit when `--scan-on-change` is set) before scanning. |
| `--scan-on-change` | `false` | Trigger debounced scans on unsaved buffer edits in addition to file saves. |
| `--frameworks <list>` | `workloadscan,allcontrols` *(when neither `--frameworks` nor `--controls` is set)* | Comma-separated frameworks to evaluate (for example `nsa,mitre`). When `--controls` is supplied without `--frameworks`, only the specified controls are evaluated. When both `--frameworks` and `--controls` are supplied, both selections are evaluated. |
| `--controls <list>` | *(none)* | Comma-separated control IDs to evaluate (for example `C-0017,C-0013`). |
| `--exclude-controls <list>` | *(none)* | Comma-separated control IDs to exclude from scans. |
| `--exceptions <path>` | *(none)* | Path to a Kubescape exceptions JSON file. Loads exceptions during scans, rescans automatically when the file changes, and enables per-workload `Kubescape: Exclude ...` quick-fix code actions targeting that file. If the file does not exist yet, scans still run with no local exceptions until the first exception is created. |

> **Protocol note:** Standard output (`stdout`) carries only LSP JSON-RPC frames. All Kubescape logs are redirected to standard error (`stderr`).

### Excluding an RBAC subject

For a finding on an RBAC subject (a `ServiceAccount`, `User` or `Group` named in a binding), the quick fix ends with `in every binding`. The exception selects the control and the subject, so it hides that control's findings for the subject in all of its bindings, including ones added later.

### When the Exclude quick fix is offered

Whether the `Kubescape: Exclude ...` quick fix is offered depends on the exceptions file and on what the editor supports:

| Exceptions file | Offered when the editor supports |
|---|---|
| Open in the editor, saved or not, even if it isn't on disk | `workspace.workspaceEdit.documentChanges`. The edit carries the open document's version, so the editor rejects it if the document has changed since. |
| Not open and not on disk | `workspace.workspaceEdit.documentChanges`, and `create` in `workspace.workspaceEdit.resourceOperations`. The edit creates the file with `CreateFile`, which fails rather than overwrite a file that was created in the meantime. The entry is then inserted without a version check, so a change made to the new file between those two steps isn't detected. |
| Not open but on disk | Not offered. Open the exceptions file in the editor, then ask for quick fixes again. |

When the editor also supports `textDocument.codeAction.dataSupport` and resolving the `edit` property (`textDocument.codeAction.resolveSupport`), the edit that creates a missing file is computed through `codeAction/resolve` when you pick the action.

The quick fix is also withheld when the exceptions file can't be read, when the new entry would make the file larger than 32 MiB, and, if the file isn't open, when its path is a dangling symlink.

---

## Editor Setup

### Neovim

#### Neovim 0.11+ (native `vim.lsp.config`)

Add the following to your `init.lua`:

```lua
vim.lsp.config('kubescape', {
  cmd = { 'kubescape', 'lsp', '--scan-on-change' },
  filetypes = { 'yaml', 'yaml.docker-compose' },
  root_markers = { '.git', 'kustomization.yaml', 'Chart.yaml' },
})

vim.lsp.enable('kubescape')
```

Alternatively, place the server table in `~/.config/nvim/lsp/kubescape.lua` (which must `return` the table) and keep `vim.lsp.enable('kubescape')` in `init.lua`:

```lua
-- ~/.config/nvim/lsp/kubescape.lua
return {
  cmd = { 'kubescape', 'lsp', '--scan-on-change' },
  filetypes = { 'yaml', 'yaml.docker-compose' },
  root_markers = { '.git', 'kustomization.yaml', 'Chart.yaml' },
}
```

```lua
-- init.lua
vim.lsp.enable('kubescape')
```

#### Neovim 0.10 (using `vim.lsp.start`)

Neovim 0.10 does not include the built-in `gra` code-action mapping added in 0.11, so map `vim.lsp.buf.code_action` on attach (for example `<leader>ca`):

```lua
vim.api.nvim_create_autocmd('FileType', {
  pattern = { 'yaml' },
  callback = function(args)
    vim.lsp.start({
      name = 'kubescape',
      cmd = { 'kubescape', 'lsp', '--scan-on-change' },
      root_dir = vim.fs.root(args.buf, { '.git', 'kustomization.yaml', 'Chart.yaml' }),
    })
    vim.keymap.set('n', '<leader>ca', vim.lsp.buf.code_action, {
      buffer = args.buf,
      desc = 'LSP code actions (Quick Fix)',
    })
  end,
})
```

#### Using `--exceptions` with Neovim

The YAML-only examples above do not attach `kubescape` to JSON buffers, so opening the exceptions file alone does not send `textDocument/didOpen` to any server. When using `--exceptions <path>`, pass `'--exceptions', '<path>'` in `cmd`, and make sure the exceptions buffer attaches to the **same** `kubescape` client as your manifests. Neovim reuses a running client only when the buffer resolves to the same root directory, so where the file lives matters:

- **Exceptions file inside the manifests' root** (the directory `root_markers` or `vim.fs.root` finds for them, such as the repository holding `.git`): include `'json'` in `filetypes` (0.11+) / `pattern` (0.10). The JSON buffer resolves to the same root and joins the manifests' client.
- **Exceptions file outside that root** (for example `~/kubescape/exceptions.json`): adding `'json'` is not enough. The JSON buffer resolves to a different root, or to none, so Neovim starts a separate `kubescape` server for it, which never sees your manifests and so never offers the quick fix. Attach the buffer to the manifests' existing client instead:

```lua
-- Attach the exceptions file to the kubescape client that serves your manifests.
-- FileType runs after Neovim chooses the clients for a buffer, so the attachment
-- is not undone, and it also fires for a policy that is not saved to disk yet.
local exceptions = vim.fs.normalize(vim.fn.expand('~/kubescape/exceptions.json'))
vim.api.nvim_create_autocmd('FileType', {
  pattern = 'json',
  callback = function(args)
    if vim.fs.normalize(vim.api.nvim_buf_get_name(args.buf)) ~= exceptions then
      return
    end
    local client = vim.lsp.get_clients({ name = 'kubescape' })[1]
    if client then
      vim.lsp.buf_attach_client(args.buf, client.id)
    end
  end,
})
```

Use the same path as in `--exceptions`, and open a manifest first so that its client is running. This works with both the 0.11+ and the 0.10 setups above; in 0.11+, attach on `FileType` as shown rather than on `BufReadPost`, because `vim.lsp.enable` detaches clients whose `filetypes` don't include the buffer's when its filetype is set. With manifests in several roots, Neovim runs one `kubescape` client per root: attach the exceptions buffer to the client of the root you are working in. The server recognizes the exceptions file by its path, not by a workspace root, so a buffer attached this way is used for the quick fix wherever it lives.

#### Useful Neovim keymaps

- **Hover card:** `K` (`vim.lsp.buf.hover()`, built-in default in Neovim 0.10+)
- **Quick Fix menu:** `gra` (built-in default in Neovim 0.11+) or `<leader>ca` (`vim.lsp.buf.code_action()`, mapped in the 0.10 snippet above)
- **Fix all auto-fixable Kubescape findings in the current file:**

```lua
vim.keymap.set('n', '<leader>kf', function()
  vim.lsp.buf.code_action({
    context = { only = { 'source.fixAll.kubescape' }, diagnostics = {} },
    apply = true,
  })
end, { desc = 'Kubescape: Fix all auto-fixable issues' })
```

---

### Zed

Zed binds third-party language servers to languages through a [Zed language extension](https://zed.dev/docs/extensions/languages) (written in Rust and compiled to WebAssembly). Once the extension is installed, you can optionally customize the `kubescape` binary path and CLI flags in `settings.json`.

#### 1. Create and install a local Kubescape Zed dev extension

Install the Rust toolchain with the `wasm32-wasip1` target (`rustup target add wasm32-wasip1`), then create a directory (for example `~/zed-kubescape-lsp`) with the following three files:

**`extension.toml`**

```toml
id = "kubescape-lsp"
name = "Kubescape LSP"
version = "0.1.0"
schema_version = 1
authors = ["Kubescape"]
description = "Kubescape security diagnostics and quick fixes for Kubernetes YAML"

[language_servers.kubescape]
name = "Kubescape"
languages = ["YAML"]
```

**`Cargo.toml`**

```toml
[package]
name = "kubescape-lsp"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
zed_extension_api = "0.7.0"
```

**`src/lib.rs`**

```rust
use zed_extension_api::{self as zed, Result};

struct KubescapeExtension;

impl zed::Extension for KubescapeExtension {
    fn new() -> Self {
        Self
    }

    fn language_server_command(
        &mut self,
        _language_server_id: &zed::LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<zed::Command> {
        let path = worktree
            .which("kubescape")
            .ok_or_else(|| "kubescape binary not found on PATH".to_string())?;
        Ok(zed::Command {
            command: path,
            args: vec!["lsp".to_string()],
            env: Default::default(),
        })
    }
}

zed::register_extension!(KubescapeExtension);
```

In Zed, open the Command Palette (`Cmd+Shift+P` / `Ctrl+Shift+P`), run **`zed: install dev extension`**, and select the `~/zed-kubescape-lsp` directory. See Zed's [Developing Extensions guide](https://zed.dev/docs/extensions/developing-extensions) for full extension workflow details.

#### 2. Optional: customize flags or binary path in Zed `settings.json`

After installing the extension above, you can optionally override the `kubescape` binary path, pass extra flags (such as `--scan-on-change`), or enable `source.fixAll.kubescape` on format in `settings.json` (`Cmd+,` / `Ctrl+,` or `.zed/settings.json` per project):

```json
{
  "languages": {
    "YAML": {
      "language_servers": ["kubescape", "..."],
      "code_actions_on_format": {
        "source.fixAll.kubescape": true
      }
    }
  },
  "lsp": {
    "kubescape": {
      "binary": {
        "path": "/usr/local/bin/kubescape",
        "arguments": ["lsp", "--scan-on-change", "--debounce", "500ms"]
      }
    }
  }
}
```

> **Tip:** Replace `/usr/local/bin/kubescape` with the absolute path printed by `which kubescape` (for example `/opt/homebrew/bin/kubescape` on Apple Silicon macOS). The `settings.json` override alone does not register the `kubescape` server for YAML — the extension from Step 1 is required. Omit `"code_actions_on_format"` if you prefer applying Quick Fixes manually with `Cmd+.` / `Ctrl+.`.

---

### VS Code

Install the [Generic LSP Client (`llllvvuu.llllvvuu-glspc`)](https://marketplace.visualstudio.com/items?itemName=llllvvuu.llllvvuu-glspc) extension ([source](https://github.com/llllvvuu/vscode-glspc)), then configure `kubescape lsp` in your User or Workspace `.vscode/settings.json`:

```json
{
  "glspc.serverCommand": "kubescape",
  "glspc.serverCommandArguments": ["lsp", "--scan-on-change"],
  "glspc.languageId": "yaml",
  "editor.codeActionsOnSave": {
    "source.fixAll.kubescape": "explicit"
  }
}
```

After configuring `glspc.serverCommand` for the first time, reload the VS Code window (**`Developer: Reload Window`** from the Command Palette, `Cmd+Shift+P` / `Ctrl+Shift+P`) so the extension starts `kubescape lsp`. For later setting changes while the client is already running, you can run **`Generic LSP Client: Restart server`**.

> **Tip:** If VS Code cannot find `kubescape` on its inherited `PATH` (`spawn kubescape ENOENT`), either set `"glspc.serverCommand"` to the absolute path from `which kubescape` or add `"glspc.environmentVariables": { "PATH": "/path/to/kubescape-directory:$PATH" }`. Replace `/path/to/kubescape-directory` with the directory that contains `kubescape`, which is the output of `which kubescape` without the final `/kubescape` (for example `/opt/homebrew/bin`), and keep `:$PATH` so the existing entries stay. Omit `"editor.codeActionsOnSave"` if you prefer applying Quick Fixes manually with `Cmd+.` / `Ctrl+.`.

---

## Troubleshooting

- **No diagnostics appear after opening a file**: Opening a file (`textDocument/didOpen`) does not schedule a scan, even with `--scan-on-change`. Save the file (`textDocument/didSave`), or make an edit after enabling `--scan-on-change`, to trigger diagnostics.
- **Server fails to start in Zed / Neovim**: Check that the `kubescape` binary is executable and either on `PATH` (Neovim) or referenced by its full absolute path in `settings.json` (Zed).
- **Inspecting server logs**: Because `stdout` is reserved for LSP JSON-RPC traffic, all logs are written to `stderr` (in Neovim, inspect `:LspLog`; in Zed, open `Zed: Open Log`).
- **Limiting noisy controls**: Pass `--frameworks nsa` or `--exclude-controls C-0017` in the server arguments to tailor findings to your policy set, or pass `--exceptions exceptions.json` to suppress individual controls per workload via Quick Fix while keeping them active on all other workloads.

