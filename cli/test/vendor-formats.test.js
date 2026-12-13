// Vendor formats with hex or lower-case bodies are invisible to the entropy detector;
// their distinctive prefixes must be recognised directly. Synthetic data only,
// values built at run time from joined parts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../presence.js';

const j = (...p) => p.join('');
const HEX32 = '0123456789abcdef0123456789abcdef';
const cats = (line) => scanText(line, 'app.js').map((i) => i.category);

test('hex-bodied vendor tokens are found', () => {
  for (const line of [
    j('shp', 'at_', HEX32),
    j('shp', 'ss_', HEX32),
    j('MAILGUN_API_KEY=', 'key', '-', HEX32),
    j('sbp', '_', HEX32, '01234567'),
    j('sk-or', '-v1-', HEX32, HEX32),
    j('WC_CONSUMER_KEY=', 'c', 'k_', HEX32, '01234567'),
    j('woocommerce secret: ', 'c', 's_', HEX32, '01234567'),
    j('pat', 'Ab3dEf6hIjKlMn', '.', HEX32, HEX32),
    j('pat', '-na1-12345678-1234-1234-1234-', '0123456789ab'),
    j('NRA', 'K-', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ1'),
    j('access_token', '$production$', 'Ab3dEf6hIjKlMnOp', '$', HEX32),
    j('AGE-SECRET', '-KEY-1', 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHQP'),
    j('oauth', ':', 'abcdefghijklmnopqrstuvwxyz0123'),
    j('EAA', 'B', 'Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789Ab3dEf6hIjKlMnOp'),
    j('ATAT', 'T3xFfGF0', 'Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789-_'.repeat(4)),
  ]) assert.deepEqual(cats(line), ['API key'], line.slice(0, 24));
  assert.deepEqual(cats('-----BEGIN PGP PRIVATE KEY BLOCK-----'), ['Private key']);
});

test('look-alikes with the same prefixes are not reported', () => {
  for (const line of [
    j('shp', 'at_', 'not-hex-at-all'),
    'the key-rotation policy is documented here',
    j('sbp', '_', 'short'),
    'oauth: the flow starts with a redirect',
    // Mailgun and WooCommerce bodies are bare hex after prefixes ids also use: these need context.
    j('cache-', 'key', '-', HEX32),
    j('id: ', 'c', 's_', HEX32, '01234567'),
  ]) assert.deepEqual(cats(line), [], line);
});
