# BTCf

BTCf est une chaîne indépendante dont l'unique actif circulant, le BTCf, est une part d'une réserve de bitcoins.
La réserve est une adresse multisignature des validateurs (Taproot, jusqu'à 100 clés) : aucun ne peut la dépenser
seul et sa clé n'est jamais reconstituée. La chaîne n'a pas d'émetteur ni d'opérateur ; elle est tenue par ses validateurs.

- **BTCf** : la monnaie de la chaîne. Tous les frais se paient en BTCf.
- **sBTCf** : les parts de staking (pool BTCf).
- **Inflation** : la masse de BTCf croît de 4 % par an, émis chaque jour (taux journalier composé, `1,04^(1/365,25) − 1`, versé automatiquement par le premier bloc de chaque jour) ;
  ces BTCf nouveaux vont pour 25 % aux validateurs et 75 % aux stakers. Ce n'est pas un rendement de 4 % : les
  stakers se partagent 3 % de la masse, soit un rendement nominal de 3 % / (part stakée) — 4 % si 75 % de la masse est
  stakée, 6 % si 50 % l'est — payé par la dilution des BTCf non stakés.
- **Couverture** `P = réserve libre / supply effective` (BTC par BTCf) : 1 BTCf = 1 BTC à l'origine.

Il n'existe aucun autre jeton : la chaîne n'a que deux programmes intégrés (jetons et banque) et aucun déploiement
de programme. Solana en est la base technique (format des transactions et des clés, comptes, RPC compatible),
pas le réseau hôte : BTCf n'est pas un jeton sur Solana.

> **Non audité. Réseaux de test uniquement** : Bitcoin regtest ou Signet (le pont refuse toute autre chaîne), chaîne
> BTCf locale. Aucune clé ni aucun fonds réel.

## Utiliser la chaîne

Le pont entre Bitcoin et BTCf ne passe par aucun site : ce sont des transactions.

**BTC → BTCf.** Votre adresse BTCf existe déjà (`btcf keygen`, ou l'interface). Vous envoyez **une** transaction
Bitcoin avec deux sorties : un paiement à l'adresse de la caisse (son montant est le collatéral) et un `OP_RETURN` de
32 octets qui porte votre adresse BTCf. Chaque validateur voit la transaction sur Bitcoin, attend les confirmations
et l'atteste ; au quorum `floor(2n/3)+1`, la chaîne émet les BTCf au taux courant, inflation courue comprise. Une
même sortie Bitcoin n'émet qu'une fois.

```sh
btcf mint-info --key moi.json                                     # adresse de la caisse (lue sur la chaîne) + OP_RETURN
bitcoin-cli -regtest -named send outputs='[{"<caisse>":0.5},{"data":"<op_return>"}]'
```

**BTCf → BTC.** Une transaction BTCf porte la commande et votre adresse Bitcoin. Elle ne paie que le frais réseau
(aucun frais de protocole). Les validateurs construisent le paiement depuis la caisse et le signent ; dès que le
seuil de signatures est atteint, il part sur Bitcoin, avec le frais du mineur déduit. Le rachat est réglé sur la
chaîne quand le quorum a attesté la transaction Bitcoin confirmée.

```sh
btcf redeem --key moi.json --amount 0.2 --address bcrt1q...
```

**Sur la chaîne** : `btcf transfer` (avec `--sponsor` pour faire payer le frais par un autre compte), `stake`,
`unstake`, `claim`, `claim-rewards`. Guide complet : `docs/CLI.md`.

**Validateurs.** Pour entrer, un compte verrouille l'équivalent de 1 BTC en BTCf au taux du moment (`btcf join`) ;
la mise est rendue s'il s'arrête (`btcf leave`). Six mois sans rôle, puis six mois de vérifications. Après un an, et
seulement avec au moins 95 % de vérifications justes sur au moins 20, il donne sa clé Bitcoin et entre dans
l'ensemble qui vote les blocs et les envois. La clé n'est pas demandée avant. Le pont du candidat fait tout cela
seul (une vérification par heure, puis la clé de son fichier `bitcoin.key`) ; `btcf verify` et
`btcf declare-signer` restent disponibles à la main.

**La caisse suit les validateurs.** Le multisig de la caisse est celui des clés des validateurs actifs, enregistré
sur la chaîne. Quand un validateur entre ou part, les ponts déplacent toute la réserve vers le nouveau multisig, en
une transaction Bitcoin signée par l'ancien, et la chaîne bascule quand le quorum l'a vérifiée. L'adresse de la
caisse change donc : `btcf mint-info` la lit sur la chaîne.

**Résistance quantique.** Les signatures de la chaîne sont hybrides : ed25519 et ML-DSA-65 (NIST FIPS 204). Les
validateurs ont chacun une clé ML-DSA indépendante dès la genèse ; propositions, votes, certificats de bloc et
attestations des ponts portent les deux signatures. Un compte enregistre la sienne avec `btcf pq-register` ; ensuite
ed25519 seul ne signe plus pour lui. Un candidat validateur doit l'avoir fait avant `join`. Bitcoin, lui, n'a pas
encore de signature post-quantique : la caisse reste un multisig secp256k1. Elle est en Taproot, seule façon de
dépasser 20 clés, et Taproot expose une clé de sortie : face à un ordinateur quantique, c'est moins bien que l'ancien
P2WSH (voir `docs/THREAT_MODEL.md`).

**Validateurs : jusqu'à 100.** Quorum `floor(2n/3)+1` (67 sur 100). La caisse Bitcoin est une sortie Taproot dont
seule une feuille `OP_CHECKSIGADD` (BIP 342) dépense : Bitcoin Core a accepté et miné une dépense 67-sur-100 dans
les tests (`crates/btcf-bitcoin/tests/regtest.rs`, 8 200 unités de poids par entrée). Le consensus à 100 validateurs,
dont 33 arrêtés, est vérifié en simulation (`crates/btcf-node/tests/consensus.rs`). Au-delà de 100, le coût vient
des votes post-quantiques (3,3 Ko chacun, de chaque validateur vers chaque autre) : environ 66 Mo échangés par bloc
à 100 validateurs, sans agrégation possible avec ML-DSA.

**Blocs.** Finalité BFT en un bloc (au plus 8 000 transactions et 8 Mo). Une hauteur ne démarre que s'il y a des
transactions (sinon un bloc vide par minute, pour montrer que le réseau vit) : une chaîne inactive ne grossit presque
pas. Pour aller vite sans rien vérifier de moins : hash d'état incrémental (seuls les comptes modifiés sont
rehachés), copie d'état en O(1), signatures vérifiées en parallèle hors du fil de consensus et une seule fois par
nœud, blocs partagés au lieu d'être copiés, lots JSON-RPC (`docs/RPC.md`). Les propositions voyagent compactes :
l'en-tête et la première signature de chaque transaction, que les validateurs ont déjà reçue du relais ; ils
reconstruisent le bloc depuis leur mempool et ne demandent au proposeur que ce qui leur manque.

Mesure locale, tout sur un seul portable (Ryzen 5 5500U, 6 cœurs, WSL 2,8 Go), clients compris, 32 000 transferts
ed25519 envoyés par lots de 250 :

| Validateurs | Finalisées par seconde |
|---|---|
| 1 | environ 16 000 |
| 4, sur les mêmes cœurs (chacun vérifie et exécute tout) | 4 500 à 6 200 (et jusqu'à 1 700 quand d'autres programmes chargent le portable) |

Ces chiffres sont meilleurs que ceux de la version précédente (12 000 et 1 700 à 5 200), mais la machine était moins
chargée : la part des propositions compactes dans le gain n'est pas isolée. Ce qu'elles changent sûrement, c'est
la taille d'un bloc de 8 000 transferts sur le réseau : 512 Ko au lieu de 1,7 Mo, envoyés à chaque validateur.

Commande : `BTCF_VALIDATORS=4 BTCF_PER_SENDER=1000 cargo test --release -p btcf-node --test network throughput --
--ignored --nocapture` (`BTCF_TRACE=1` détaille chaque bloc).

**Et Solana ?** La comparaison à nombre égal de validateurs n'a pas encore été faite : il faut lancer un validateur
Solana (Agave) sur la même machine, avec la même charge. Ces chiffres ne permettent donc pas de dire que BTCf est
plus rapide que Solana. Ils ne viennent pas non plus d'un vrai réseau : 4 validateurs sur un portable se disputent
les mêmes cœurs. Enfin, BTCf a au plus 100 validateurs, bien moins qu'un réseau Solana public.

**Pas de rechargement de toute l'histoire.** Comme Kaspa, un nœud écrit un instantané de l'état tous les 1024 blocs,
lié au hash du bloc. Au redémarrage, il le charge et ne rejoue que les blocs suivants. `--prune` efface les blocs
plus anciens. Un nœud neuf peut partir de l'instantané d'un bloc dont il connaît le hash (`--trust-block H:HASH`)
au lieu de rejouer depuis la genèse. Voir `docs/CLI.md` (instantanés d'état).

**Réseau local** (WSL/Linux) : `scripts/localnet.sh start` lance 4 validateurs, un `bitcoind` regtest isolé, un pont
par validateur et l'interface sur <http://127.0.0.1:8899/>. `scripts/btc-regtest.sh` joue le portefeuille Bitcoin de
test (envoi d'une émission, minage).

## Contenu

| Chemin | Rôle |
|---|---|
| `docs/SPEC.md` | spécification : unités, émission, staking, validateurs, pont, invariants |
| `docs/THREAT_MODEL.md` | modèle de menaces et limites |
| `crates/btcf-core` | moteur monétaire `no_std`, sans dépendance, entiers vérifiés uniquement |
| `crates/btcf-chain` | banque : fédération, quorum, points, rachats, tickets de sortie, candidats validateurs, dépôts crédités |
| `crates/btcf-runtime` | exécution des transactions au format Solana : BTCf/sBTCf, banque, frais en BTCf, attestations, signatures ML-DSA |
| `crates/btcf-pq-wasm` | ML-DSA-65 en WebAssembly pour le portefeuille web : le même code que la chaîne (`scripts/build-pq-wasm.sh` régénère `packages/sdk/src/btcf_pq.wasm`) |
| `crates/btcf-node` | nœud validateur : consensus BFT (Tendermint), réseau, journal des blocs, JSON-RPC, CLI `btcf` |
| `crates/btcf-bitcoin` | Bitcoin : adresse de la caisse, lecture des émissions `OP_RETURN`, réorganisations, PSBT multisig |
| `crates/btcf-bridge` | pont d'un validateur : attestations d'émission, cosignature et attestation des paiements |
| `crates/btcf-sim` | simulateur économique (`scripts/sim.sh`) |
| `packages/sdk` | SDK TypeScript sans dépendance : clés Ed25519 WebCrypto, transactions, instructions, RPC |
| `apps/web` | interface (français) servie par le nœud ; `node apps/web/build.mjs` produit `apps/web/dist` |
| `reference/` | modèle de référence Python indépendant et vecteurs différentiels |
| `docs/research/zbtcf.md` | étude de faisabilité zBTCf (non implémenté) |

## Vérifier

Dans WSL/Linux (la machine de développement a peu de mémoire : une seule compilation à la fois) :

```sh
. scripts/dev-env.sh
scripts/test-core.sh --workspace --release     # tous les tests Rust ; journal complet dans .logs/
(cd packages/sdk && node --test src/*.test.ts) # SDK, dont les octets figés de docs/instruction-vectors.json
python3 reference/test_ref.py                  # modèle Python contre ses vecteurs, invariants
scripts/localnet.sh start && node apps/web/e2e.mjs   # parcours complet dans un navigateur (playwright-core)
```

Les tests `btcf-bitcoin` et `btcf-bridge` démarrent un `bitcoind` regtest isolé
(`crates/btcf-bitcoin/install-bitcoin.sh`) ; sans `bitcoind`, ils affichent SKIP.

Un réseau local créé avant le 14 novembre 2026 doit être recréé (`scripts/localnet.sh reset`) : format
d'instantané 3 (cible du déplacement de la caisse fixée), et les paiements de rachat portent désormais leur
identifiant dans une sortie `OP_RETURN` (un paiement de l'ancien format n'est plus attesté).

## État vérifié (v0.2)

Mesuré sur la machine de développement (6 Go, WSL), réseau local de 4 validateurs :

- 125 tests Rust du workspace (plus 3 lancés à la main : 2 mesures de débit et le consensus hybride à 100
  validateurs, environ 20 minutes), modèle de référence Python, 35 tests du SDK : verts ; parcours navigateur
  (`apps/web/e2e.mjs`) : émission, transfert, staking, rachat, candidature de validateur ;
- de bout en bout sur Bitcoin regtest (`crates/btcf-bridge/tests/regtest_e2e.rs`), caisse Taproot : émission par
  une transaction, rachat payé par le multisig, départ d'un validateur, déplacement de la réserve vers le multisig
  3-sur-3 des autres, puis rachat et émission sur la nouvelle adresse, réserve Bitcoin égale aux comptes ;
- 100 validateurs : dépense 67-sur-100 acceptée et minée par Bitcoin Core ; consensus simulé avec 33 validateurs
  arrêtés (décide) et 34 (s'arrête sans fourche) ; certificat de 67 signatures hybrides : 228 723 octets ;
- 4 400 à 5 200 transferts finalisés par seconde avec 4 validateurs sur la même machine, 14 700 à 17 700 avec un
  seul (16 000 transferts par lots de 250, clients sur la même machine ; voir « Blocs ») ; finalité médiane d'environ 370 ms sur le réseau local au repos ;
- chaîne au repos : un bloc vide par minute, environ 0,7 Mo par jour (calculé d'après la taille des
  enregistrements : 157 octets par bloc vide, plus un certificat ML-DSA d'environ 10 Ko tous les 32 blocs ; 15 Mo par
  jour en v0.2, qui gardait un certificat par bloc) ;
- binaires (release, Linux x86-64) : `btcf-node` 3,9 Mo, `btcf` 1,5 Mo, `btcf-bridge` 5,3 Mo.

**Limites connues** : non audité ; Signet configuré (`start_height`) mais pas encore testé, mainnet refusé ;
pas de slashing (par conception, la mise est rendue au départ) ; la caisse Bitcoin reste un multisig secp256k1,
non post-quantique, et Taproot expose sa clé de sortie ; débit mesuré sur une seule machine, pas sur un réseau
réel ; 100 validateurs vérifiés en simulation, pas sur 100 machines ; le taux de frais Bitcoin est configuré, pas
estimé d'après le marché.

## Licence

MIT OR Apache-2.0.
