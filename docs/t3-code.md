# T3 Code

T3 Code can drive omp through the generic Agent Client Protocol. Use a Local ACP command. No T3 connector package is required. The built-in Pi connector speaks `pi --mode rpc` and loads `@earendil-works/pi-coding-agent`, so it does not launch this checkout.

In T3: Settings → Providers → Add provider → Show more → Local ACP command. If that entry is missing, update T3 first.

## Source checkout

Runs the checkout you point at, rather than whatever `omp` is on `PATH`.

| Field | Value |
| --- | --- |
| Name | `Darkpie` |
| Executable | `bun` |
| Arguments | `<checkout>/packages/coding-agent/src/cli.ts`, then `acp` |

One argument per row. Example arguments:

```text
/path/to/oh-my-pi/packages/coding-agent/src/cli.ts
acp
```

The native addon next to that checkout has to match the JavaScript. An older addon fails before ACP `initialize` (`Process.startTime` missing is the usual symptom) and T3 reports that the agent could not create a test session, with only a fallback Default model. Rebuild natives, or install the published addon for the same version as `packages/coding-agent/package.json`.

## Installed binary

| Field | Value |
| --- | --- |
| Name | `Darkpie` |
| Executable | `omp` |
| Arguments | `acp` |

This is the `omp` on `PATH`. It is not the source checkout above unless that checkout is what `PATH` runs.

## Authentication

omp advertises two methods when the client supports them:

- **Use existing local credentials** — provider keys and OAuth state already under the omp config directory.
- **Set up omp in terminal** — T3 opens a terminal so you can sign in there. Shown only when the client advertises terminal auth.

Pick a model whose provider is actually signed in. A model that routes through Amazon Bedrock returns 403 when Bedrock has no valid token. That failure is the provider, not the ACP session. Switch to a signed-in provider instead of changing the protocol.

## Troubleshooting

- **Command timeout on first discovery.** Startup can exceed a short client limit (T3's default is about two minutes). Raise the provider command timeout, restart T3, and check discovery again. A timeout here is not a broken session format.
- **Could not create a test session / only Default.** The process exited before `initialize`. Check the native addon version against the checkout (see above) and that stdout is clean JSON-RPC. `console.log` from agent code corrupts the stream.
- **403 from Bedrock (or another host).** The ACP session came up. The selected model’s provider rejected the credential. Choose a provider that already has local credentials.
- **Session missing after a T3 restart.** omp advertises native session list, resume, and fork. Reload the provider after restart and resume the listed session. A provider that only has the fallback Default model never stored one.
