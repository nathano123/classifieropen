// Many-short-lines input must not slow the scan (or the hook) down: padding a prompt with tiny
// lines used to push the hook past its 10 s timeout, so a key after the padding went unreported.
// Synthetic data only; key-shaped values are built at run time.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../presence.js';
import { messageFor } from '../hook.js';

const j = (...p) => p.join('');
const KEY = j('sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe');

test('a key after 1 MB of tiny lines is found fast', () => {
  const text = 'a\n'.repeat(500_000) + `const k = "${KEY}";\n`;
  const start = performance.now();
  const items = scanText(text, 'app.js');
  const elapsed = performance.now() - start;
  assert.deepEqual(items.map((i) => i.category), ['API key']);
  assert.ok(elapsed < 3000, `scan took ${Math.round(elapsed)} ms`);
});

test('the hook reports a key after tiny-line padding', () => {
  const prompt = 'a\n'.repeat(1_500_000) + KEY;
  const start = performance.now();
  const message = messageFor({ hook_event_name: 'UserPromptSubmit', prompt });
  const elapsed = performance.now() - start;
  assert.match(message, /1 sensitive item in this prompt \(API key\)/);
  assert.ok(elapsed < 5000, `hook took ${Math.round(elapsed)} ms`);
});

test('short formats under 20 characters are still found', () => {
  for (const [line, category] of [
    [j('sk_live_', '1234567890abcdef'), 'API key'],
    [j('xoxb-', '1234567890'), 'API key'],
    ['password="abc12345"', 'Password'],
  ]) {
    assert.deepEqual(scanText(line, 'app.js').map((i) => i.category), [category], line);
  }
});
