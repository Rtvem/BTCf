// Builds apps/web/dist without any dependency: copies src/ and turns the SDK's TypeScript into
// browser modules with Node's own type stripping (Node >= 23.2). Usage: node apps/web/build.mjs
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.removeAllListeners('warning');
const here = dirname(fileURLToPath(import.meta.url));
const sdk = join(here, '../../packages/sdk/src');
const dist = join(here, 'dist');

// Empty dist/ rather than deleting it: a running node (or Windows) may hold the directory open.
mkdirSync(dist, { recursive: true });
for (const name of readdirSync(dist)) rmSync(join(dist, name), { recursive: true, force: true });
mkdirSync(join(dist, 'sdk'));

for (const name of readdirSync(join(here, 'src'))) {
  copyFileSync(join(here, 'src', name), join(dist, name));
}
for (const name of readdirSync(sdk)) {
  if (name.endsWith('.test.ts')) continue;
  if (name.endsWith('.ts')) {
    const js = stripTypeScriptTypes(readFileSync(join(sdk, name), 'utf8')).replace(/(from\s+'\.\/[\w-]+)\.ts'/g, "$1.js'");
    writeFileSync(join(dist, 'sdk', name.replace(/\.ts$/, '.js')), js);
  } else if (name.endsWith('.wasm')) {
    copyFileSync(join(sdk, name), join(dist, 'sdk', name));
  }
}
const wasm = join(sdk, 'btcf_pq.wasm');
if (!existsSync(wasm)) throw new Error('missing packages/sdk/src/btcf_pq.wasm; build crates/btcf-pq-wasm for wasm32');
// Lets Node load the same modules (tests, smoke checks); browsers rely on <script type="module">.
writeFileSync(join(dist, 'package.json'), '{ "type": "module" }\n');
console.log(`apps/web/dist built from apps/web/src and packages/sdk/src`);
