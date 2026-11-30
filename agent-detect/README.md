# agent-detect

Which AI coding agent, if any, is running the current process: Claude Code, Codex, Gemini CLI, Copilot, Cursor, Amp,
OpenCode, Cline, Roo Code, Goose, Windsurf, Amazon Q, Augment, Qwen Code, Kiro, Junie and more (21 ids).

Coding agents set environment variables in the shells they start, and a git hook or MCP server they launch inherits
them. `detectAgent(env)` reads those variables and returns an id or `null`. It also honours the cross-tool
`AI_AGENT=<name>` announcement and `PUSH_GUARD_AGENT=1` as an explicit opt-in.

```js
import { detectAgent } from './agent.js';
detectAgent(process.env); // 'claude-code' | 'codex' | ... | null
```

**It is a hint, not proof.** An agent can unset these variables and a person can set them. Use it to *ask for more*
(a reason, a log entry, a confirmation), never to allow anything. push-guard uses it that way.

Two implementations give the same answers, checked against the shared `agent-vectors.json`:

| | File | Check |
|---|---|---|
| JavaScript | `agent.js` | `node --test agent-detect/` |
| Swift | `CodingAgent.swift` | `xcrun swiftc -o /tmp/agentcheck agent-detect/check-vectors.swift agent-detect/CodingAgent.swift && /tmp/agentcheck agent-detect/agent-vectors.json` |

`push-guard/agent.js` is a copy of `agent.js` (the installer copies one folder); a test keeps them identical.

Credit: the signal list follows the [detect-coding-agent](https://github.com/sunsided/detect-coding-agent) crate
(MIT / Apache-2.0), high- and medium-confidence signals only.
