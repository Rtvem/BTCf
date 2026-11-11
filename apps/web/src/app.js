// BTCf test wallet. Signs in the browser with WebCrypto Ed25519 through packages/sdk (same bytes as
// docs/instruction-vectors.json) and talks to the node that serves this page. Test keys only.
import { BtcfRpc, Keypair, PublicKey, base58Decode, formatAmount, hexDecode, hexEncode, ix, parseAmount, ratio, segwitScript } from './sdk/index.js';

const KEY = 'btcf-test-key';
const rpc = new BtcfRpc(new URL('/', location.href).href);
let me = null;
let bitcoinNetwork = null;

const $ = (id) => document.getElementById(id);
const btcf = (fsat) => `${formatAmount(fsat)} BTCf`;
const sats = (n) => `${Number(n).toLocaleString('fr-FR')} sats`;
const when = (ts) => new Date(ts * 1000).toLocaleString('fr-FR');

function setStatus(text, kind = '') {
  $('op-status').textContent = text;
  $('op-status').className = kind;
}

function facts(el, rows) {
  el.replaceChildren(...rows.flatMap(([k, v]) => {
    const dt = document.createElement('dt');
    const dd = document.createElement('dd');
    dt.textContent = k;
    dd.textContent = v;
    return [dt, dd];
  }));
}

function list(el, items, empty) {
  const rows = items.length ? items : [empty];
  el.replaceChildren(...rows.map((text) => {
    const li = document.createElement('li');
    li.textContent = text;
    return li;
  }));
}

function forms(on) {
  document.querySelectorAll('.ops button').forEach((b) => { b.disabled = !on; });
  $('save-key').disabled = !on;
  $('forget-key').disabled = !on;
}

async function remember(kp) {
  me = kp;
  try { sessionStorage.setItem(KEY, kp.toSolanaJson()); } catch { /* private mode: key lives in memory only */ }
  $('address').textContent = `Adresse BTCf : ${kp.publicKey.toBase58()}`;
  forms(true);
  await refresh();
}

function forget() {
  me = null;
  try { sessionStorage.removeItem(KEY); } catch { /* nothing stored */ }
  $('address').textContent = 'Aucune clé chargée.';
  facts($('balances'), []);
  $('deposit').replaceChildren(paragraph('Chargez une clé : votre adresse BTCf existe avant tout dépôt.'));
  $('candidacy').textContent = '';
  list($('history'), [], 'Pas de clé, pas d’historique.');
  list($('tickets'), [], 'Aucun ticket.');
  forms(false);
}

function paragraph(text, tag = 'p') {
  const p = document.createElement(tag);
  p.textContent = text;
  return p;
}

const ERRORS = {
  InsufficientBalance: 'solde insuffisant (la mise d’un candidat validateur reste verrouillée)',
  InsufficientFundsForFee: 'pas assez de BTCf pour payer le frais réseau',
  BlockhashNotFound: 'transaction expirée, réessayez',
  AlreadyProcessed: 'transaction déjà traitée',
};

function explain(err) {
  const text = typeof err === 'string' ? err : JSON.stringify(err);
  const known = Object.keys(ERRORS).find((k) => text.includes(k));
  return known ? `${ERRORS[known]} (${text})` : text;
}

/** Signs, sends and waits: transmission (accepted by the node) is not finality (certified by the quorum). */
async function send(instructions, label) {
  if (!me) throw new Error('chargez d’abord une clé');
  setStatus(`${label} : signature et envoi…`, 'wait');
  const r = await rpc.send(instructions, [me]);
  const t = `transmise en ${Math.round(r.acceptedMs)} ms, finale en ${Math.round(r.finalizedMs)} ms. Signature ${r.signature}`;
  if (r.err) setStatus(`${label} : échec final, le frais réseau est payé — ${explain(r.err)} ; ${t}`, 'bad');
  else setStatus(`${label} : ${t}`, 'ok');
  await refresh();
  return r;
}

function action(form, label, build) {
  $(form).addEventListener('submit', (ev) => {
    ev.preventDefault();
    run(label, () => build(new FormData(ev.target)));
  });
}

function run(label, build) {
  Promise.resolve()
    .then(build)
    .then((ixs) => send(ixs, label))
    .catch((e) => setStatus(`${label} : ${explain(e.message ?? e)}`, 'bad'));
}

const field = (data, name) => String(data.get(name) ?? '').trim();
const integer = (s) => {
  if (!/^\d+$/.test(s)) throw new Error('nombre entier attendu');
  return BigInt(s);
};

async function refresh() {
  let net;
  try {
    net = await rpc.call('btcf_getNetwork');
  } catch (e) {
    $('net').textContent = `Nœud injoignable (${e.message}). Ouvrez cette page depuis un nœud BTCf.`;
    return;
  }
  try {
    const [ledger, fee, reserve, validators, redeems] = await Promise.all([
      rpc.ledger(), rpc.call('btcf_getFees'), rpc.call('btcf_getReserve'), rpc.call('btcf_getValidators'), rpc.call('btcf_getRedeems'),
    ]);
    bitcoinNetwork = reserve.network ?? null;
    const fin = net.finalityMs == null ? 'finalité pas encore mesurée' : `finalité médiane ${net.finalityMs} ms`;
    $('net').textContent = `Créneau ${net.slot} · ${net.validators.length} validateurs, quorum ${net.quorum} · ${fin} · ${net.peers} pairs`;

    const p = ratio(ledger.coverage.sats, ledger.coverage.fsat, 8);
    $('coverage').querySelector('.num').textContent = `P = ${p}`;
    $('coverage').querySelector('.den').textContent = `${sats(ledger.coverage.sats)} libres / ${btcf(ledger.coverage.fsat)} effectifs`;
    facts($('facts'), [
      ['Réserve Bitcoin', sats(ledger.reserveTotal)],
      ['dont engagée pour des rachats', sats(ledger.reserveCommitted)],
      ['Supply', btcf(ledger.supply)],
      ['Émission courue, pas encore distribuée', btcf(ledger.pending)],
      ['BTCf liquides', btcf(ledger.liquid)],
      ['Pool de staking', `${btcf(ledger.poolAssets)} pour ${ledger.poolShares} parts`],
      ['Récompenses de staking en cours d’acquisition', btcf(ledger.unvestedRewards)],
      ['En sortie de staking', btcf(ledger.unbondingTotal)],
      ['Récompenses de validateurs non retirées', btcf(ledger.validatorUnclaimed)],
      ['Époque', `${ledger.epoch}, se termine le ${when(ledger.epochEndTs)}`],
      ['Inflation', `${ledger.annualRate} par an : validateurs ${ledger.validatorShare}, stakers ${ledger.stakerShare}`],
      ['Adresse de la caisse', reserve.address ?? 'pont Bitcoin non configuré sur ce nœud'],
      ['Réseau Bitcoin', reserve.network ?? '—'],
      ['Signatures requises', reserve.threshold == null ? '—' : `${reserve.threshold} sur ${reserve.signers}`],
    ]);
    facts($('fees'), [
      ['Frais réseau', `${btcf(fee.feePerSignature)} par signature, payés en BTCf`],
      ['Frais de protocole à l’émission', `${fee.mintFeeBps} pb`],
      ['Frais de protocole au rachat', `${fee.redeemFeeBps} pb`],
      ['Frais du mineur Bitcoin d’un rachat', fee.btcWithdrawalFeeSats == null ? '—' : sats(fee.btcWithdrawalFeeSats)],
      ['Émission minimale', sats(fee.minDepositSats)],
      ['Rachat minimal', sats(fee.minRedeemSats)],
      ['Stake minimal', btcf(fee.minStake)],
      ['Sortie du staking', `${Math.round(fee.unbondingSeconds / 86400)} jours`],
      ['Confirmations Bitcoin avant émission', fee.btcConfirmations == null ? '—' : String(fee.btcConfirmations)],
      ['Finalité BTCf', 'un créneau certifié par le quorum'],
    ]);
    list($('redeems'), redeems.map((r) => `n° ${r.id} · ${sats(r.payoutSats)} · ${r.owner}`), 'Aucun rachat en attente de paiement Bitcoin.');
    list($('validators'), validators.map((v) => {
      if (v.active) return `${v.pubkey} · actif · ${v.points} points ce mois · ${btcf(v.unclaimed)} à retirer`;
      if (v.candidateSince != null) return `${v.pubkey} · candidat depuis le ${when(v.candidateSince)} · ${v.checks} vérifications`;
      return `${v.pubkey} · sorti · ${btcf(v.unclaimed)} à retirer`;
    }), 'Aucun validateur.');

    if (me) await refreshAccount(fee, reserve, validators);
  } catch (e) {
    setStatus(`Lecture du nœud : ${e.message}`, 'bad');
  }
}

async function refreshAccount(fee, reserve, validators) {
  const key = me.publicKey.toBase58();
  const [account, tickets, history] = await Promise.all([
    rpc.account(key), rpc.call('btcf_getTickets', [key]), rpc.call('getSignaturesForAddress', [key, { limit: 15 }]),
  ]);
  const mine = validators.find((v) => v.pubkey === key);
  facts($('balances'), [
    ['BTCf', btcf(account.btcf)],
    ['sBTCf', `${account.sbtcf} parts, valant ${btcf(account.sbtcfValue)}`],
    ...(mine && mine.unclaimed ? [['Récompenses de validateur', btcf(mine.unclaimed)]] : []),
  ]);
  if (!mine) $('candidacy').textContent = 'Vous n’êtes ni candidat ni validateur.';
  else if (mine.active) $('candidacy').textContent = 'Vous êtes validateur actif.';
  else if (mine.candidateSince != null) {
    const key = mine.signingKey ? ` Clé du multisig : ${mine.signingKey}.` : '';
    $('candidacy').textContent = `Candidat depuis le ${when(mine.candidateSince)} ; ${mine.checks} vérifications comptées.${key}`;
  } else $('candidacy').textContent = 'Ancien validateur.';

  const deposit = $('deposit');
  if (!reserve.address) {
    deposit.replaceChildren(paragraph('Ce nœud n’a pas de pont Bitcoin : pas d’émission possible depuis cette page.'));
  } else {
    const data = hexEncode(me.publicKey.bytes);
    const flag = reserve.network === 'signet' ? '-signet' : '-regtest';
    deposit.replaceChildren(
      paragraph('Une seule transaction Bitcoin, avec deux sorties : un paiement à la caisse (son montant est le collatéral) et un OP_RETURN de 32 octets qui porte votre adresse BTCf. Les validateurs voient la transaction, attendent les confirmations et émettent les BTCf au taux du moment, inflation comprise.'),
      paragraph(`Caisse : ${reserve.address}`),
      paragraph(`OP_RETURN : ${data}`),
      paragraph(`Minimum ${sats(fee.minDepositSats)}, ${fee.btcConfirmations} confirmations, aucun frais de protocole.`),
      paragraph(`bitcoin-cli ${flag} -named send outputs='[{"${reserve.address}":0.5},{"data":"${data}"}]'`, 'code'),
    );
  }
  list($('tickets'), tickets.map((t) => `n° ${t.id} · ${btcf(t.assets)} · disponible le ${when(t.unlockTs)}`), 'Aucun ticket.');
  list($('history'), history.map((h) => `${h.err ? 'échouée' : 'finale'} · créneau ${h.slot} · ${h.signature}`), 'Aucune transaction finale pour ce compte.');
}

$('new-key').addEventListener('click', () => Keypair.generate().then(remember));
$('forget-key').addEventListener('click', forget);
$('save-key').addEventListener('click', () => {
  if (!me) return;
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([me.toSolanaJson()], { type: 'application/json' }));
  a.download = `btcf-test-${me.publicKey.toBase58().slice(0, 8)}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
});
$('import-key').addEventListener('change', async (ev) => {
  const file = ev.target.files?.[0];
  if (!file) return;
  try {
    await remember(await Keypair.fromSolanaJson(await file.text()));
  } catch (e) {
    setStatus(`Clé refusée : ${e.message}`, 'bad');
  }
});

action('transfer', 'Envoi', (d) => [ix.transfer(me.publicKey, new PublicKey(field(d, 'to')), parseAmount(field(d, 'amount')))]);
action('redeem', 'Conversion en BTC', (d) => {
  if (!bitcoinNetwork) throw new Error('ce nœud n’a pas de pont Bitcoin');
  const script = segwitScript(field(d, 'address'), bitcoinNetwork);
  return [ix.requestRedeem(me.publicKey, parseAmount(field(d, 'amount')), 0, script)];
});
action('stake', 'Stake', (d) => [ix.stake(me.publicKey, parseAmount(field(d, 'amount')))]);
action('unstake', 'Sortie du staking', (d) => [ix.requestUnstake(me.publicKey, integer(field(d, 'shares')))]);
action('claim', 'Récupération du ticket', (d) => [ix.claimUnstake(me.publicKey, integer(field(d, 'ticket')))]);
action('epoch', 'Clôture d’époque', () => [ix.advanceEpoch()]);
action('rewards', 'Retrait des récompenses', () => [ix.claimValidatorRewards(me.publicKey)]);
action('validator', 'Clé du multisig', (d) => [ix.declareSigner(me.publicKey, hexDecode(field(d, 'btckey')))]);
$('join').addEventListener('click', () => run('Mise de validateur', () => [ix.join(me.publicKey)]));
$('leave').addEventListener('click', () => run('Arrêt du validateur', () => [ix.leave(me.publicKey)]));
$('verify').addEventListener('click', () => run('Vérification', async () => [ix.check(me.publicKey, base58Decode(await rpc.latestBlockhash()))]));

forms(false);
list($('tickets'), [], 'Aucun ticket.');
list($('redeems'), [], 'Aucun rachat en attente de paiement Bitcoin.');
list($('history'), [], 'Pas de clé, pas d’historique.');
try {
  const stored = sessionStorage.getItem(KEY);
  if (stored) await remember(await Keypair.fromSolanaJson(stored));
} catch { /* no usable stored key */ }
await refresh();
setInterval(refresh, 4000);
