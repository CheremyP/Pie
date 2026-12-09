<p align="center">
  <img src="assets/darkpie.svg" alt="Darkpie" width="304">
</p>

<h1 align="center">Darkpie</h1>

<p align="center">
  <strong>Open-source AI penetration harness to find and fix your app’s vulnerabilities.</strong>
</p>

<p align="center">
  Built on <a href="https://github.com/can1357/oh-my-pi">oh-my-pi</a>, <a href="https://github.com/badlogic/pi-mono">Pi</a> by <a href="https://github.com/mariozechner">Mario Zechner</a>, and <a href="docs/t3-code.md">T3 Code</a> over ACP.
</p>

Darkpie points the `omp` agent at a target you are allowed to test. It reads the code, runs the shell, drives a browser, attaches a debugger, and writes fixes with `edit`. The command is `omp`.

## Overview

Give it a local tree, a cloned repository, or a running app on a host you control. It searches the code, tries the finding, and keeps the evidence from the tool that produced it. A guess that never ran is not a finding.

It does this with the tools already in the agent:

- **Code.** Read, search, and review a checkout for injection, broken access control, unsafe defaults, and known-vulnerable dependencies.
- **Web and API.** Open the app in the [browser](docs/tools/browser.md) and exercise the routes and endpoints you point it at.
- **Proof of concept.** Confirm a finding with the [shell](docs/tools/bash.md), the browser, or the [debugger](docs/tools/debug.md) before treating it as real.
- **Fixes.** Land the patch with [`edit`](docs/tools/edit.md). The default edit format is hashline.
- **CI.** Run the same prompt without a terminal UI: `omp -p`.

## Quick start

The installers below install the `omp` CLI.

**macOS · Linux**

```sh
curl -fsSL https://omp.sh/install | sh
```

On Alpine, install the libraries the musl build links first: `apk add libstdc++ libgcc`.

**Homebrew**

```sh
brew install can1357/tap/omp
```

**Bun**

```sh
bun install -g @oh-my-pi/pi-coding-agent
```

Requires bun ≥ 1.3.14.

**Nix**

```sh
nix run github:can1357/oh-my-pi
# or: nix profile add github:can1357/oh-my-pi
```

**Windows (PowerShell)**

```powershell
irm https://omp.sh/install.ps1 | iex
```

**mise**

```sh
mise use -g github:can1357/oh-my-pi
```

### First scan

From the application directory:

```sh
cd /path/to/your/app
omp -p "Find exploitable vulnerabilities in this directory. Validate what you can with the shell, browser, and debugger. Propose fixes through edit. Do not touch anything outside this directory."
```

`omp` with no `-p` opens the terminal UI instead of printing one answer and exiting. Shell completions: `omp completions zsh`, `omp completions bash`, or `omp completions fish`.

Provider keys and model choice are in [Providers](docs/providers.md). Tool prompts before a command, browser action, or edit are in [approval mode](docs/approval-mode.md).

## Features

| Capability | What it does |
| --- | --- |
| [Shell](docs/tools/bash.md) | Runs commands in the workspace. Search, find, and a set of Unix utilities run in-process, so a scan does not depend on those binaries being installed. |
| [Browser](docs/tools/browser.md) | Opens pages, inspects the DOM, and drives the app you point it at. |
| [Desktop](docs/computer-use.md) | Clicks, types, and screenshots on the host desktop. Off until `computer.enabled` is set. |
| [Debugger](docs/tools/debug.md) | Attaches a DAP session. Shipped adapters include gdb, lldb, delve, and debugpy. |
| [Subagents](docs/tools/task.md) | Splits a review across worker agents and reconciles what they return. |
| [`/review`](docs/slash-command-internals.md) | Reviews a local diff, a GitHub pull request, or a GitLab merge request. |
| [`security_scan`](docs/tools/security_scan.md) | Runs a native security review of a git repository. Off until `security.enabled` is set. |
| [Web search and fetch](docs/tools/web_search.md) | Looks up public writeups. Fetches of NVD, OSV, and CISA KEV pages use dedicated handlers for those hosts. |
| [`edit`](docs/tools/edit.md) | Applies a hashline patch to the files under test. |
| [ACP](docs/t3-code.md) | Lets [T3 Code](docs/t3-code.md) drive a scan over the Agent Client Protocol. The provider name to enter there is Darkpie. The executable is still `omp`. |

Language servers, when configured, are in [LSP configuration](docs/lsp-config.md).

## Usage

**Local tree**

```sh
cd /path/to/your/app
omp
```

Then ask it to review that directory. It stays in the working directory you launched.

**Cloned repository**

```sh
git clone https://github.com/example/app.git
cd app
omp -p "Review this repository for exploitable vulnerabilities. Stay inside this checkout. Report only findings you can demonstrate."
```

**Authenticated app**

Put the test account in the prompt, or name the local env file that holds the test credentials.

```sh
omp -p "Log in to http://127.0.0.1:3000 with the test account in .env.local. Stay on that origin. Map the authenticated routes and report vulnerabilities you can demonstrate."
```

**Headless**

```sh
omp -p "Summarize the exploitable issues in this checkout and the evidence for each one."
omp -p --mode json "List exploitable issues in this checkout." > findings.json
```

`--print` / `-p` writes the last answer to stdout and exits. See [headless / print mode](docs/cli-reference.md#headless--print-mode).

**GitHub Actions**

This workflow is an example. It is not a published action.

```yaml
name: darkpie
on:
  pull_request:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: oven-sh/setup-bun@v2
      - run: bun install -g @oh-my-pi/pi-coding-agent
      - name: Scan
        env:
          # A key for a provider you have configured. See docs/providers.md.
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        run: |
          omp -p "Review this checkout for exploitable vulnerabilities. Stay inside this repository. Report findings with the evidence you gathered, and propose fixes through edit."
```

## Configuration

Settings live in `~/.omp/agent/config.yml`, with an optional project file at `.omp/config.yml`. Keys, defaults, and the `/settings` panel are documented in [Settings](docs/settings.md). Models and API keys are in [Providers](docs/providers.md) and [Models](docs/models.md).

```sh
omp config path
omp config set security.enabled true
```

`security.enabled` only turns on the native [`security_scan`](docs/tools/security_scan.md) review. The shell, browser, debugger, and `edit` are available without it, subject to [approval mode](docs/approval-mode.md).

## Acknowledgements

Darkpie is this repository’s name for the harness. The agent is [oh-my-pi](https://github.com/can1357/oh-my-pi), itself a fork of [Pi](https://github.com/badlogic/pi-mono) by [Mario Zechner](https://github.com/mariozechner). [T3 Code](docs/t3-code.md) can drive it over ACP. [Stencil Labs](https://stencil.so) builds oh-my-pi.

## Authorized use

Darkpie runs the tools you point it at: shell commands, browser actions, debugger sessions, and file edits. Use it only on systems you own or have written permission to test. You are responsible for the scope, the credentials you supply, and the changes the agent writes.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Darkpie is licensed under the [MIT License](LICENSE).

Third-party and vendored code, including `crates/vendor/brush-core` and the third-party portions identified in `crates/pi-builtins/LICENSE`, remains under its respective upstream license. See `THIRD-PARTY-NOTICES.txt` and component-local notices for attribution and additional terms.

© 2025 Mario Zechner  
© 2025-2026 Can Bölük  
© 2026 [Stencil Labs, Inc.](https://stencil.so)
