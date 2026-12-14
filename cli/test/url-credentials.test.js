// Credentials in URLs: scheme://user:password@host for databases, queues, web and FTP, including an empty user
// (password-only Redis). Placeholders are not credentials, and the user:password@ part is not an email address.
// Synthetic data only: every password is built at run time.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { scanText } from '../presence.js';

let counter = 0;
const pw = () => createHash('sha256').update(`url-cred:${counter++}`).digest('base64').replace(/[+/=]/g, '').slice(0, 14);
const cats = (line, file = 'config.yml') => scanText(line, file).map((i) => i.category);

test('credentials in database, queue, web and FTP URLs are found, and are not also an email address', () => {
  for (const url of [
    `postgres://svc:${pw()}@db.internal:5432/app`,
    `redis://:${pw()}@cache.internal:6379/0`,
    `rediss://default:${pw()}@cache.internal:6380`,
    `amqp://worker:${pw()}@mq.internal/vhost`,
    `https://deploy:${pw()}@registry.internal/v2/`,
    `http://admin:${pw()}@10.0.0.5:8080/`,
    `ftp://upload:${pw()}@files.internal/in/`,
    `ftps://upload:${pw()}@files.internal/in/`,
  ]) assert.deepEqual(cats(`DATABASE_URL=${url}`, '.env'), ['Connection string'], url.split(':')[0]);
});

test('URLs without a password, and documented placeholders, are not reported', () => {
  for (const line of [
    'https://github.com/nathano123/classifieropen',
    'git clone https://user@host.internal/repo.git',
    'http://localhost:8080/health',
    'postgres://user:password@localhost/db',
    'redis://:<password>@cache.internal:6379',
    'https://user:${TOKEN}@registry.internal/',
    'amqp://guest:changeme@mq.internal/',
    'ftp://anonymous:xxxx@files.internal/',
    'https://a:b@host.internal/?abc#foo',
  ]) assert.deepEqual(cats(line), [], line);
});

test('a real email address next to a URL is still found', () => {
  assert.deepEqual(cats(`contact dana.levi@client-firm.test or see https://docs.internal/help`, 'README.md'), ['Email address']);
});
