// node --test agent-detect/
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { detectAgent } from './agent.js';

const vectors = JSON.parse(fs.readFileSync(new URL('./agent-vectors.json', import.meta.url), 'utf8'));

test('every shared vector gives the expected agent', () => {
  for (const v of vectors) assert.equal(detectAgent(v.env), v.agent, JSON.stringify(v.env));
});

test('push-guard ships the same agent.js', () => {
  const a = fs.readFileSync(new URL('./agent.js', import.meta.url), 'utf8');
  const b = fs.readFileSync(new URL('../push-guard/agent.js', import.meta.url), 'utf8');
  assert.equal(a, b);
});
