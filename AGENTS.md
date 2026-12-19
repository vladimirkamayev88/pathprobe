# Agent operating instructions

## Delegation (strict Orca chat)

The DeepSeek worker is explicitly exempt from delegation: execute the assigned task directly; do not start nested workers, subagents, helper chats or recursive calls.

The orchestrator is permitted only to coordinate Orca workers, define architecture and task boundaries, review evidence and relay results and PR links to the owner in Russian. The orchestrator must not implement tasks, run task commands, open PRs or take over work manually. Every task step - from first analysis through commands, code, git, tests, verification, docs, PR creation and cleanup - is executed by the DeepSeek worker via Orca chat. The DeepSeek worker opens PRs, runs verification and reports observed evidence; the orchestrator only reviews evidence and relays the direct links. No manual fallback.

Use only the official DeepSeek-V4.1-Flash provider: Orca agent `dsh`, chat surface, model `deepseek-official` / `deepseek-flash`. No Aethel/OpenCode, automatic/default model, legacy MCP (`ask_deepseek`, `mcp__...`) or terminal fallback. Before launch, verify availability:

```powershell
& $env:ORCA_CLI_COMMAND agent models --agent dsh --json
```

If the worker or model is unavailable, report the blocker.

Start with a short handshake prompt to confirm the worker before sending the task. Windows PowerShell 5 must keep the literal backslashes before all four inner double quotes shown below (ASCII 92):

```powershell
& $env:ORCA_CLI_COMMAND agent launch --agent dsh --surface chat --model '[\"deepseek-official\",\"deepseek-flash\"]' --prompt $handshake --json
```

In modern shells (not PS5), pass plain JSON instead:

```bash
"$ORCA_CLI_COMMAND" agent launch --agent dsh --surface chat --model '["deepseek-official","deepseek-flash"]' --prompt "$handshake" --json
```

Confirm the returned `result.outcome.sessionId`, structured `result.outcome.kind`, expected worktree and model, then send the task text with positional arguments:

```powershell
& $env:ORCA_CLI_COMMAND agent show <sessionId> --json
& $env:ORCA_CLI_COMMAND agent read <sessionId>
& $env:ORCA_CLI_COMMAND agent send <sessionId> "<task text>"
& $env:ORCA_CLI_COMMAND agent wait <requestId>
& $env:ORCA_CLI_COMMAND agent read <sessionId>
```

Do not repeat a launch or send with a duplicate retry. If the worker fails or is unavailable, report the blocker.

Keep secrets local: never transmit credentials, keys, live subscriptions, raw logs, personal data or unauthorized source; use synthetic fixtures. The DeepSeek worker verifies the exact repository, branch, HEAD and rights before writing, opens the PR, runs verification and reports the direct PR link and observed evidence. The orchestrator only reviews evidence and relays the link to the owner. Preserve unrelated edits; treat mirrors separately and do not edit mirrors without explicit owner authorization. The owner alone merges, deploys and changes settings. For docs-only changes use `[skip ci]` only where the CI provider supports it and inspect triggers first. Avoid changes outside the requested scope.
