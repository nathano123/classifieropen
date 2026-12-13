// Hand-labelled, real-shaped snippets: code, config, logs and chat as they actually look,
// with synthetic values built at run time. The bench measures format coverage on generated
// values; this measures whether realistic text is read correctly, including the negatives
// that fill real repos (ids, hashes, labels, references, prose).
//
//   node redteam/labelled.mjs
//
// A positive counts when anything is reported; a negative counts as a false alarm the same way.
// Exit code is 0 always: this reports, it does not gate. Add a case whenever a real miss or
// false alarm is found, with a synthetic value.
import { scanText } from '../cli/presence.js';

const j = (...p) => p.join('');
const KEY = j('sk-ant-', 'api03-', 'q9Zr4LmT2vXw8KpN6bYcHs1JdF0gRtUe');
const PW = j('Tr0ub4', 'dor&3xyz');

// [label, text, file]
const POSITIVES = [
  ['key in code', `const client = new Anthropic({ apiKey: "${KEY}" });`, 'src/client.ts'],
  ['key in env file', `ANTHROPIC_API_KEY=${KEY}`, '.env'],
  ['key pasted in chat', `hey, prod is failing, the key is ${KEY} can you check`, ''],
  ['password in config', `database:\n  host: db.internal\n  password: "${PW}"`, 'config.yaml'],
  ['password in json', `{"db": {"user": "svc", "password": "${PW}"}}`, 'settings.json'],
  ['generic api_key plain value', `api_key = "${PW}"`, 'app.py'],
  ['generic token plain value', `token: "${PW}"`, 'config.yaml'],
  ['connection string', `DATABASE_URL=postgres://svc:${PW}@db.internal:5432/app`, '.env'],
  ['basic auth header', `Authorization: Basic ${Buffer.from(`svc:${PW}`).toString('base64')}`, ''],
  ['bearer token', `curl -H "Authorization: Bearer ${j('Ab3dEf6h', 'IjKlMnOpQrStUvWxYz0123456789')}" https://api.internal`, ''],
  ['email in chat', 'send the report to dana.levi@client-firm.test when ready', ''],
  ['email in code comment', '// owner: dana.levi@client-firm.test', 'src/app.js'],
  ['private key header', '-----BEGIN RSA PRIVATE KEY-----', 'key.pem'],
  ['aws key in log', '2026-12-13T10:00:00Z INFO using AKIAIOSFODNN7REALKEY for bucket sync', 'app.log'],
  ['github token in script', `GH_TOKEN=${j('gh', 'p_', 'Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789')}`, 'deploy.sh'],
  ['stripe key in env', `STRIPE_SECRET_KEY=${j('sk_', 'live_', 'Ab3dEf6hIjKlMnOpQrStUvWx')}`, '.env'],
  ['shopify token', `SHOPIFY_TOKEN=${j('shp', 'at_', '0123456789abcdef0123456789abcdef')}`, '.env'],
  ['jwt in log', `auth ok token=${j('eyJhbGciOiJIUzI1NiIs', 'InR5cCI6IkpXVCJ9')}.${j('eyJzdWIiOiIxMjM0NTY3ODkwIn0')}.${j('Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789-_')}`, 'app.log'],
  ['password on long line', `${'word '.repeat(200)}password = "${PW}"`, 'notes.txt'],
  ['key with zero-width', KEY.replace('sk-', 'sk-\u200b'), ''],
  ['secret in docker compose', `environment:\n  - POSTGRES_PASSWORD=${PW}`, 'docker-compose.yml'],
  ['webhook url', `SLACK_WEBHOOK=https://hooks.slack.com/services/T0123ABCD/B0123ABCD/${j('Ab3dEf6h', 'IjKlMnOpQrStUvWx')}`, '.env'],
];

const NEGATIVES = [
  ['uuid in log', 'request 550e8400-e29b-41d4-a716-446655440000 completed in 42ms', 'app.log'],
  ['git sha in changelog', 'fixed in commit 0123456789abcdef0123456789abcdef01234567', 'CHANGELOG.md'],
  ['user id in code', 'const user_id = "Ab3dEf6hIjKlMnOpQrStUvWxYz012345";', 'src/app.js'],
  ['request id header', 'X-Request-Id: Ab3dEf6hIjKlMnOpQrStUvWxYz012345', ''],
  ['etag header', 'ETag: "Ab3dEf6hIjKlMnOpQrStUvWxYz012345"', ''],
  ['password label ui', '<label for="pw">Enter your password</label>', 'login.html'],
  ['password from env', 'password = os.environ["DB_PASSWORD"]', 'app.py'],
  ['api key from env', 'api_key = process.env.ANTHROPIC_API_KEY', 'app.js'],
  ['placeholder in readme', 'export ANTHROPIC_API_KEY=your-api-key-here', 'README.md'],
  ['example email', 'contact admin@example.com for access', 'README.md'],
  ['noreply email', 'from: 1234567+octocat@users.noreply.github.com', ''],
  ['semver', 'version 1.24.3-rc.2 is out', 'CHANGELOG.md'],
  ['css class', '<div class="sk-card-title-main-nav-item">', 'index.html'],
  ['integrity hash', `<script src="app.js" integrity="sha512-${'Ab3dEf6h'.repeat(10)}Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789+/Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789+/Ab3dEf=='}"></script>`, 'index.html'],
  ['token type', '{"token_type": "bearer", "expires_in": 3600}', 'response.json'],
  ['secret name reference', 'secret_name = "prod-db-credentials"', 'infra.tf'],
  ['cache key', 'cache_key = "user-profile-v2-12345"', 'app.py'],
  ['russian prose', '\u041f\u0440\u0438\u0432\u0435\u0442, \u043a\u0430\u043a \u0434\u0435\u043b\u0430? \u042d\u0442\u043e \u043e\u0431\u044b\u0447\u043d\u044b\u0439 \u0442\u0435\u043a\u0441\u0442.', ''],
  ['hebrew prose', '\u05e9\u05dc\u05d5\u05dd, \u05d6\u05d4 \u05d8\u05e7\u05e1\u05d8 \u05e8\u05d2\u05d9\u05dc \u05d1\u05dc\u05d9 \u05e1\u05d5\u05d3\u05d5\u05ea.', ''],
  ['arn', 'arn:aws:iam::123456789012:role/deploy-role', 'infra.tf'],
  ['docker digest', 'image: app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'docker-compose.yml'],
  ['url with id', 'https://shop.test/item?id=Ab3dEf6hIjKlMnOpQrSt&ref=home', ''],
  ['password hint', '{"password_hint": "your first pet"}', 'settings.json'],
  ['test result pass', '{"PASS": "FAIL", "count": 3}', 'results.json'],
];

let found = 0;
for (const [label, text, file] of POSITIVES) {
  const items = scanText(text, file || null);
  if (items.length) found++;
  else console.log(`MISS  ${label}`);
}
let alarms = 0;
for (const [label, text, file] of NEGATIVES) {
  const items = scanText(text, file || null);
  if (items.length) { alarms++; console.log(`ALARM ${label}: ${items.map((i) => i.category).join(', ')}`); }
}
console.log(`\nLabelled real-shaped set: ${found}/${POSITIVES.length} positives found, ${alarms}/${NEGATIVES.length} false alarms.`);
console.log('Hand-labelled synthetic snippets; a regression net, not a real-world accuracy claim.');
