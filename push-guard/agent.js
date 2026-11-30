// Which coding agent, if any, is running this process. Coding agents set environment variables in the shells they
// start; a git hook or MCP server they launch inherits them. Used to record WHO acted (person or agent) and to ask an
// agent for a reason before it skips a check. It is a hint, not proof: an agent can unset these variables, and a person
// can set them. Never used to allow anything.
//
// Signal list after the detect-coding-agent crate (github.com/sunsided/detect-coding-agent, MIT/Apache-2.0), high and
// medium confidence signals only, plus the cross-tool AI_AGENT announcement and PUSH_GUARD_AGENT (explicit opt-in for
// harnesses not listed). The Swift copy (agent-detect/CodingAgent.swift in this repo) must give the same
// answers: both are checked against agent-detect/agent-vectors.json.

const set = (env, k) => env[k] !== undefined && env[k] !== '';
const eq = (env, k, v) => env[k] === v;
const truthy = (v) => v !== undefined && !/^(|0|false|no|off)$/i.test(String(v).trim());

// Order matters: Cowork also sets CLAUDECODE; Copilot's cloud agent also sets the CLI variables.
export const AGENTS = [
  ['claude-cowork', (e) => set(e, 'CLAUDE_CODE_IS_COWORK')],
  ['claude-code', (e) => eq(e, 'CLAUDE_CODE_CHILD_SESSION', '1') || set(e, 'CLAUDECODE')],
  ['codex', (e) => ['CODEX_THREAD_ID', 'CODEX_SESSION_ID', 'CODEX_CI', 'CODEX_SANDBOX', 'CODEX_SANDBOX_NETWORK_DISABLED'].some((k) => set(e, k))],
  ['gemini-cli', (e) => eq(e, 'GEMINI_CLI', '1')],
  ['copilot', (e) => set(e, 'COPILOT_AGENT_SESSION_ID') || set(e, 'COPILOT_AGENT_JOB_ID') || eq(e, 'COPILOT_CLI', '1') || eq(e, 'COPILOT_AGENT', '1')],
  ['cursor', (e) => truthy(e.CURSOR_AGENT)],
  ['amp', (e) => set(e, 'AMP_CURRENT_THREAD_ID') || eq(e, 'AGENT', 'amp')],
  ['opencode', (e) => eq(e, 'OPENCODE', '1') || set(e, 'OPENCODE_SESSION_ID')],
  ['cline', (e) => eq(e, 'CLINE_ACTIVE', 'true')],
  ['roo-code', (e) => eq(e, 'ROO_ACTIVE', 'true')],
  ['goose', (e) => eq(e, 'GOOSE_TERMINAL', '1') || eq(e, 'AGENT', 'goose')],
  ['crush', (e) => eq(e, 'CRUSH', '1') || eq(e, 'AGENT', 'crush')],
  ['windsurf', (e) => set(e, 'WINDSURF_CASCADE_TERMINAL')],
  ['amazon-q', (e) => String(e.AWS_EXECUTION_ENV || '').includes('AmazonQ-For-CLI')],
  ['augment', (e) => eq(e, 'AUGMENT_AGENT', '1')],
  ['qwen-code', (e) => eq(e, 'QWEN_CODE', '1')],
  ['kilo', (e) => eq(e, 'KILO', '1')],
  ['junie', (e) => set(e, 'JUNIE_DATA') || set(e, 'JUNIE_SHIM_PATH')],
  ['kiro', (e) => set(e, 'KIRO_AGENT_PATH')],
  ['trae', (e) => set(e, 'TRAE_AI_SHELL_ID')],
  ['antigravity', (e) => set(e, 'ANTIGRAVITY_AGENT')],
];

// AI_AGENT=name, name@1.2, name_1.2_mode, or just 1/true ("some agent"). Only a short, plain name is kept.
function announced(v) {
  if (!truthy(v)) return null;
  const s = String(v).trim().toLowerCase();
  if (/^(1|true|yes|on)$/.test(s)) return 'unknown-agent';
  const name = s.split('@')[0].replace(/_\d.*$/, '');
  return /^[a-z][a-z0-9.-]{0,39}$/.test(name) ? name : 'unknown-agent';
}

// -> agent id ('claude-code', ...), 'unknown-agent', or null (no agent seen).
export function detectAgent(env = process.env) {
  for (const [id, test] of AGENTS) if (test(env)) return id;
  return announced(env.AI_AGENT) || (truthy(env.PUSH_GUARD_AGENT) ? 'unknown-agent' : null);
}
