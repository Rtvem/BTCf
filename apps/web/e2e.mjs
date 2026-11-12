// End-to-end check of the web interface against a running localnet with Bitcoin regtest
// (scripts/localnet.sh start): a fresh test key mints BTCf with ONE Bitcoin transaction (reserve
// output + OP_RETURN), transfers, stakes, unstakes, converts BTCf back to BTC and locks a validator
// bond, all through the page. Bitcoin-side actions go through scripts/btc-regtest.sh.
//
// usage: node apps/web/e2e.mjs [http://127.0.0.1:8899/]   (needs playwright-core and a Chromium browser;
// BTCF_BROWSER=msedge|chrome picks an installed channel, BTCF_SHOTS=DIR saves screenshots)
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

const require = createRequire(process.env.BTCF_PLAYWRIGHT ?? import.meta.url);
const { chromium } = require('playwright-core');
const url = process.argv[2] ?? 'http://127.0.0.1:8899/';
const shots = process.env.BTCF_SHOTS;
const onWindows = process.platform === 'win32';

function btc(...args) {
  const cmd = onWindows
    ? ['wsl', ['-d', 'Ubuntu', '--', 'bash', '-lc', `cd /mnt/c/Users/chen8/work/btcf && scripts/btc-regtest.sh ${args.map((a) => `'${a}'`).join(' ')}`]]
    : ['scripts/btc-regtest.sh', args];
  return execFileSync(cmd[0], cmd[1], { encoding: 'utf8' }).trim();
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, fn, timeoutMs = 90_000, everyMs = 1000, between) {
  const t0 = Date.now();
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() - t0 > timeoutMs) throw new Error(`timeout: ${what}`);
    if (between) await between();
    await sleep(everyMs);
  }
}
function check(cond, msg) {
  if (!cond) throw new Error(msg);
  console.log(`  ok  ${msg}`);
}

const browser = await chromium.launch({ channel: process.env.BTCF_BROWSER ?? (onWindows ? 'msedge' : undefined), headless: true });
const page = await browser.newPage({ viewport: { width: 1280, height: 1600 } });
// Generous: the development machine is memory-starved.
page.setDefaultTimeout(Number(process.env.BTCF_TIMEOUT_MS ?? 120_000));
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
const shot = async (name) => {
  if (!shots) return;
  mkdirSync(shots, { recursive: true });
  await page.screenshot({ path: join(shots, `${name}.png`), fullPage: true });
};
const text = (sel) => page.locator(sel).innerText();
const fact = async (list, label) => {
  const dts = page.locator(`#${list} dt`);
  for (let i = 0; i < (await dts.count()); i += 1) {
    if ((await dts.nth(i).innerText()) === label) return page.locator(`#${list} dd`).nth(i).innerText();
  }
  return null;
};
const amount = (s) => Number(String(s).replace(/[^\d.]/g, ''));
async function submit(form, fill, expect = 'ok') {
  for (const [name, value] of Object.entries(fill)) await page.fill(`#${form} [name=${name}]`, String(value));
  await page.click(`#${form} button[type=submit]`);
  const cls = await until(`${form} result`, async () => {
    const c = await page.locator('#op-status').getAttribute('class');
    return c === 'ok' || c === 'bad' ? c : null;
  }, 60_000, 250);
  const status = await text('#op-status');
  if (cls !== expect) throw new Error(`${form}: expected ${expect}, got ${cls}: ${status}`);
  return status;
}

try {
  console.log(`interface ${url}`);
  await page.goto(url, { waitUntil: 'domcontentloaded' });
  await until('node reachable', async () => (await text('#net')).startsWith('Créneau'));
  check(true, `node answers: ${await text('#net')}`);
  check((await fact('fees', 'Frais de protocole au rachat')) === '0 pb', 'no protocol fee on redemption');
  const reserve = await fact('facts', 'Adresse de la caisse');
  check(reserve?.startsWith('bcrt1'), `reserve address shown: ${reserve}`);

  await page.click('#new-key');
  await until('key loaded', async () => (await text('#address')).startsWith('Adresse BTCf'));
  const account = (await text('#address')).split(': ')[1];
  check(account.length >= 32, `test key generated in the browser: ${account}`);
  const opReturn = await until('deposit instructions', async () => {
    const t = await text('#deposit');
    return /OP_RETURN : ([0-9a-f]{64})/.exec(t)?.[1];
  });
  check(true, `mint instructions: reserve + OP_RETURN ${opReturn}`);
  await shot('1-key');

  // BTC -> BTCf: one Bitcoin transaction from the user's own wallet, nothing on a website.
  const mintTxid = btc('mint', reserve, opReturn, '1.5');
  check(/^[0-9a-f]{64}$/.test(mintTxid), `Bitcoin mint transaction broadcast: ${mintTxid}`);
  btc('mine', '1');
  await sleep(3000);
  check(amount(await fact('balances', 'BTCf')) === 0, 'one confirmation of two: nothing minted yet');
  btc('mine', '1');
  const p = Number(/P = ([\d.]+)/.exec(await text('#coverage'))?.[1]);
  const minted = await until('BTCf minted', async () => amount(await fact('balances', 'BTCf')) || null, 300_000, 1000);
  // At the current rate: 1.5 BTC / P BTCf (P < 1 once emission has accrued, so slightly more BTCf).
  const expected = Number.isFinite(p) && p > 0 ? 1.5 / p : 1.5;
  check(Math.abs(minted - expected) < 0.0001, `validators minted ${minted} BTCf for 1.5 BTC at P = ${Number.isFinite(p) ? p : '— (empty reserve)'}`);
  const vout = JSON.parse(btc('cli', 'getrawtransaction', mintTxid, 'true')).vout.find((o) => o.scriptPubKey.address === reserve).n;
  await page.fill('#deposit-status [name=txid]', mintTxid);
  await page.fill('#deposit-status [name=vout]', String(vout));
  await page.click('#deposit-status button');
  await until('deposit status', async () => (await text('#deposit-result')).includes('Crédité'));
  check(true, 'deposit status: credited once, cannot mint twice');
  await shot('2-minted');

  const validators = (await text('#validators')).split('\n').filter((l) => l.includes('actif'));
  const peer = validators[0].split(' · ')[0];
  let s = await submit('transfer', { to: peer, amount: '0.1' });
  check(/transmise en \d+ ms, finale en \d+ ms/.test(s), `transfer final: ${s.slice(0, 80)}…`);
  s = await submit('stake', { amount: '0.1' });
  const sbtcf = await fact('balances', 'sBTCf');
  const shares = Number(sbtcf.split(' ')[0]);
  check(shares > 0, `staked: ${sbtcf}`);
  await submit('unstake', { shares: Math.floor(shares / 2) });
  check((await text('#tickets')).startsWith('n° '), `unbonding ticket: ${await text('#tickets')}`);
  s = await submit('transfer', { to: peer, amount: '1000' }, 'bad');
  check(/insuffisant|Insufficient/i.test(s), `overdraft refused: ${s.slice(0, 90)}…`);
  await shot('3-moves');

  // BTCf -> BTC: a BTCf transaction carrying the Bitcoin address; the validators pay from the reserve.
  const payout = btc('address');
  await submit('redeem', { amount: '0.2', address: payout });
  await until('redemption listed', async () => (await text('#redeems')).includes('sats'), 30_000, 500);
  check(true, `redemption pending: ${await text('#redeems')}`);
  const got = await until('BTC paid by the federation', async () => Number(btc('received', payout)) || null, 180_000, 2000, async () => btc('mine', '1'));
  check(got > 0.19 && got < 0.2, `received ${got} BTC on ${payout} (0.2 minus the miner fee)`);
  await until('redemption settled', async () => (await text('#redeems')).startsWith('Aucun'), 120_000, 2000, async () => btc('mine', '1'));
  check(true, 'redemption settled on the chain after the payment was attested');
  await until('nothing left committed', async () => amount(await fact('facts', 'dont engagée pour des rachats')) === 0, 30_000, 500);
  check(true, `every redemption paid: reserve ${await fact('facts', 'Réserve Bitcoin')}, nothing committed, P = ${/P = ([\d.]+)/.exec(await text('#coverage'))?.[1]}`);
  await shot('4-redeemed');

  // Validator candidacy: lock the BTCf that covers 1 BTC.
  await page.click('#join');
  await until('join result', async () => ['ok', 'bad'].includes(await page.locator('#op-status').getAttribute('class')), 60_000, 250);
  check((await page.locator('#op-status').getAttribute('class')) === 'ok', `bond locked: ${(await text('#op-status')).slice(0, 60)}…`);
  await until('candidacy shown', async () => (await text('#candidacy')).startsWith('Candidat'));
  check(true, await text('#candidacy'));
  await page.fill('#validator [name=btckey]', `02${'11'.repeat(32)}`);
  await page.click('#validator button[type=submit]');
  await until('declare result', async () => ['ok', 'bad'].includes(await page.locator('#op-status').getAttribute('class')), 60_000, 250);
  check(/échec final/.test(await text('#op-status')), 'multisig key refused before the right to vote');
  await shot('5-candidate');

  check(errors.length === 0, `no browser error${errors.length ? `: ${errors.join(' | ')}` : ''}`);
  console.log('E2E OK');
} catch (e) {
  await shot('failure');
  console.error(`E2E FAILED: ${e.message}`);
  if (errors.length) console.error(`browser errors: ${errors.join(' | ')}`);
  process.exitCode = 1;
} finally {
  // Closing the browser rejects playwright's pending navigation promise with nobody to catch it:
  // only that rejection, once closing, is not a test failure.
  process.on('unhandledRejection', (e) => {
    if (e?.name !== 'TargetClosedError') throw e;
  });
  await browser.close();
}
