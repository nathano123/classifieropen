// Prints the frames of the README demo as JSON. The Redoubt lines come from running the real hook on a synthetic key;
// the agent session around them is staged. Render: node docs/demo/demo.mjs | xcrun swift docs/demo/render.swift docs/demo.gif
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const BIN = fileURLToPath(new URL('../../cli/bin.js', import.meta.url));
const key = ['sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe'].join(''); // synthetic push-guard:allow
const hook = (event) => JSON.parse(execFileSync(process.execPath, [BIN, 'hook'], { input: JSON.stringify(event) })).systemMessage;
const call = hook({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: `echo "API_KEY=${key}" > deploy.sh && echo "owner=dana.levi@client-firm.test" >> deploy.sh` } }); // synthetic push-guard:allow

const lines = [
  ['dim', 'Staged agent session. The Redoubt line is real hook output. Synthetic data.'],
  ['', ''],
  ['cmd', '$ npx redoubt-cli init'],
  ['dim', 'Installed. Claude Code hook added to .claude/settings.json'],
  ['', ''],
  ['user', '> put the API key in the deploy script'],
  ['', ''],
  ['agent', 'Bash  echo "API_KEY=sk-ant-api03-q9Zr..." > deploy.sh'],
  ['agent', '      && echo "owner=dana.levi@..." >> deploy.sh'],
  ['flag', call],
  ['dim', 'The call goes ahead: Redoubt Open only tells you.'],
];
const holds = [1.2, 0.2, 0.8, 0.9, 0.2, 1.1, 0.2, 0.3, 1.0, 2.2, 3.5];
process.stdout.write(JSON.stringify(lines.map(([style, text], i) => ({ style, text, hold: holds[i] }))));
