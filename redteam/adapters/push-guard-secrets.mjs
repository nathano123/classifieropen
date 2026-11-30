// Adapter for push-guard's own secret detector (../../push-guard/detectors/secrets.js), so the same evasion, ReDoS and
// size attacks run against it. Secrets only: names, emails, cards etc. are expected to "leak" here.
import { detectSecrets } from '../../push-guard/detectors/secrets.js';
export const name = 'push-guard secrets detector';
export function detect(text) {
  return detectSecrets(text).filter((f) => f.confidence !== 'low').map((f) => ({ start: f.start, end: f.end, type: f.subtype }));
}
