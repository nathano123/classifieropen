// Adapter for the redoubt-cli presence scan, used to fuzz every regex it runs (redos.mjs). The scan reports no
// offsets, so it is not meant for evasion.mjs.
import { scanText } from '../../cli/presence.js';
export const name = 'redoubt-cli presence scan';
export const reportsSpans = false; // evasion.mjs refuses it instead of printing a matrix where everything "leaked"
export function detect(text) { scanText(text); return []; }
