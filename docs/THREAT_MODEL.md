# Modèle de menaces — BTCf v0

Non audité. Ce document dit ce que la v0 résiste, et ce qu’elle ne résiste pas.
Il ne remplace pas un audit.

## Ce que le système est

BTCf est sa propre chaîne. Solana fournit le format des transactions et l’idée de comptes verrouillés, pas le réseau
ni les validateurs. Une fédération d’au plus 100 validateurs produit les blocs (BFT, quorum `q = floor(2n/3)+1`) et
cosigne la réserve Bitcoin (même seuil, feuille tapscript `OP_CHECKSIGADD` d’une sortie Taproot dont la clé interne
est inutilisable). Les clés Bitcoin ne sont pas rassemblées : chaque validateur signe depuis son propre pont.

## Hypothèse de confiance

- Sûreté : moins de `q` validateurs malveillants. Deux quorums disjoints sont impossibles (`crates/btcf-core/src/quorum.rs`).
- Vivacité : moins de `n − q + 1` validateurs muets. En dessous, plus de bloc, plus d’attestation, plus de retrait.
- Un nouveau validateur verrouille l’équivalent de 1 BTC en BTCf, mais il n’y a pas de slashing en v0 : la mise est
  rendue à l’arrêt (`Leave`, sans délai) et un validateur malveillant n’est pas puni économiquement par le protocole.
- La période d’essai (vérifications du mois 6 au mois 12) mesure la présence, pas l’honnêteté : un candidat qui
  recopie le dernier hash de bloc réussit ses vérifications.
- Le multisig Bitcoin de la caisse suit les validateurs actifs : un candidat admis apporte sa clé, un validateur qui
  part retire la sienne. La chaîne enregistre le multisig qui détient la réserve ; quand l’ensemble change, le
  coordinateur déplace toute la réserve vers le nouveau multisig, en une transaction signée par l’ancien, et la chaîne
  bascule quand un quorum l’a vérifiée sur Bitcoin (`AttestRotation`). Pendant le déplacement, les retraits attendent.
  La cible est fixée au début du déplacement et ne change plus avant son attestation : si l’ensemble change encore,
  un second déplacement suit, vers un multisig dont certains membres peuvent être déjà partis.
  Un validateur qui part doit laisser tourner son pont tant qu’un multisig qui contient sa clé (actuel, cible ou
  précédent) détient des sats et qu’il fait partie des `q` signatures nécessaires ; sinon le seuil peut ne plus être
  atteint et ces sats restent bloqués.
- Un envoi vers l’adresse de réserve d’un multisig remplacé n’est plus crédité. Les portefeuilles lisent l’adresse
  sur la chaîne (`btcf_getReserve`) à chaque émission ; dès qu’un déplacement commence, c’est la nouvelle adresse qui
  est annoncée.
- L’absence de contrôle unilatéral de la réserve n’est pas l’absence de confiance : `q` signataires peuvent déplacer les sats.

## Ce que les règles empêchent

- Émettre des BTCf sans dépôt attesté par `q` validateurs, ou émettre deux fois le même `(txid, vout)`.
- Payer un rachat au-delà de la réserve libre, ou laisser la somme des créances dépasser `R_com`.
- Compter deux fois les BTCf stakés : ils restent dans `S`, les sBTCf sont un titre sur le pool.
- Faire échouer un changement d’époque par un débordement : l’émission est tronquée à `MAX_SUPPLY`.
- Retarder l’émission journalière en n’envoyant pas de transaction : chaque bloc, même vide, clôt d’abord les époques
  échues. Un producteur peut dater son bloc en arrière (sans recul sous le bloc parent) ou jusqu’à 10 s en avance :
  il décale la clôture de quelques secondes, ou d’un bloc par producteur complice ; le premier producteur honnête
  qui suit la fait.
- Inclure une transaction dont la signature, le compte en lecture seule ou le frais ne sont pas ceux annoncés.
- Accepter un horodatage de bloc plus de 10 secondes dans le futur, ou qui recule.

## Ce que la v0 ne promet pas

- La finalité n’est pas en millisecondes. Un bloc n’existe pour les clients qu’une fois certifié. L’acceptation par un
  nœud n’est pas une finalité.
- Une réorganisation Bitcoin peut retirer un dépôt pas encore attesté. Après `ReorgAlert`, le pont ne doit pas créditer
  tant que la sortie n’est pas de nouveau confirmée sur la meilleure chaîne. Un crédit déjà finalisé sur BTCf n’est pas
  annulé par une réorg plus profonde que la fenêtre de confirmations : c’est un risque de la fédération, pas un
  automatisme.
- Le journal de l’observateur peut perdre une livraison si le processus meurt après l’écriture et avant le retour.
  Les ponts s’appuient sur l’état de la chaîne (déjà crédité ou non), pas sur un rejeu aveugle.
- Le frais de minage d’une transaction de la caisse suit son poids (`fee_rate_sat_vb` de la configuration, 2 par
  défaut, avec un minimum), mais le taux n’est pas estimé d’après le marché : un taux trop bas peut laisser un retrait
  non confirmé. Les ponts refusent de construire une transaction sous 1 sat/vB ou au-dessus du poids standard
  (400 000 unités : une cinquantaine d’entrées à 100 validateurs). Le taux et le frais minimum sont des paramètres
  locaux de chaque pont, pas de la chaîne : des ponts configurés différemment ne s’accordent sur aucune transaction
  de la caisse (pas de perte, mais plus de retraits ni de déplacement). Pour que tout rachat et le déplacement de la
  réserve tiennent toujours en une transaction, le coordinateur fusionne les plus petites sorties de la caisse dès
  qu’elle en a plus que ce nombre (ou que `max_reserve_utxos`), ou les plus grosses si les plus petites ne couvrent
  pas le frais de la fusion (n’importe qui peut envoyer à l’adresse de réserve beaucoup de sorties à peine au-dessus
  du frais de leur entrée) ; une fusion qui échoue ne bloque pas les retraits. Un cosignataire ne signe une fusion
  que si sa propre vue dépasse ce plafond et qu’elle en dépense exactement autant, et la chaîne ne passe le frais en
  perte qu’une fois qu’un quorum l’a vérifiée sur Bitcoin (`AttestConsolidation`).
- Les ponts ne construisent ni ne cosignent un déplacement, une fusion ou un balayage dont le frais dépasse la réserve
  libre : il entamerait les sats engagés pour les rachats en attente. Un déplacement dans ce cas attend que les rachats
  soient payés (ils sont payés pendant le déplacement). Si la réserve libre baisse entre la signature et
  l’attestation, la chaîne ne passe en perte que la réserve libre et journalise le reste, qui demeure dans les comptes
  (limite connue : le dernier rachat payé peut alors manquer d’autant sur Bitcoin ; SPEC §10).
- La caisse ne dépense que ses propres sorties : émissions créditées et sorties de ses propres transactions. Ce que
  n’importe qui envoie d’autre à une adresse de la caisse (poussière, nombreuses petites sorties, envoi sans message
  d’émission) n’est pas dans les comptes et n’est jamais dépensé : personne ne peut ainsi faire payer des fusions ou
  des balayages à la réserve. Les ponts ignorent aussi toute sortie qui vaut moins que le frais de sa propre entrée,
  ne créent jamais de monnaie, de fusion, de balayage ni de déplacement dont la sortie serait aussi petite, et
  déplacent la caisse sans transaction quand rien ne vaut d’être déplacé.
- La chaîne garde les 4 derniers multisigs quittés. Une émission envoyée à l’ancienne adresse est encore créditée ;
  avec la monnaie d’un paiement confirmé après le déplacement et ce qu’une version antérieure du déplacement a laissé,
  elle est déplacée vers la destination de la réserve par les détenteurs de l’ancien multisig, même pendant un
  déplacement suivant. Si leur seuil n’est plus atteint, ou si le multisig sort de la liste, elle reste bloquée (sans
  bloquer les retraits) et les comptes de la chaîne la comptent encore.
- Un déplacement miné vide la caisse avant d'avoir assez de confirmations pour être attesté. Pour ne pas le prendre
  pour « rien à déplacer » (ce qui changerait la caisse de mains sans passer son frais en perte), chaque pont parcourt
  les 144 derniers blocs Bitcoin et refuse le déplacement vide tant qu'il voit un déplacement vers la cible qui dépense
  la caisse, ou une dépense de la caisse dans les `confirmations + 1` derniers blocs. Le même parcours retrouve le
  paiement d'un rachat signé par des validateurs partis depuis : il est attesté réglé et jamais remboursé. Au-delà de
  144 blocs sans pont actif, ce paiement n'est plus retrouvé que par les ponts qui l'ont signé (limite connue).
- Un remboursement fondé sur les sorties de la caisse (paiement trop cher ou monnaie indépensable) n'est attesté que
  sur une vue stable (aucune fusion due, aucune transaction du pont en vol) et s'il tient depuis `confirmations`
  blocs. Un balayage confirmé après que son multisig source est sorti des 4 derniers ne peut plus être attesté (son
  frais n'est pas passé en perte) ; sa sortie reste dépensable pour les ponts qui l'ont signé ou vu (limite connue).
  Les ponts n'attestent pas de déplacement vide tant qu'un balayage est en vol ou récemment miné, mais deux
  déplacements réels pendant la confirmation d'un balayage, quand la liste est pleine, suffisent à le faire sortir.
- Un multisig vers lequel la réserve revient (A→B→A) devient la cible, et sort de la liste des multisigs quittés : les
  deux listes ne se recoupent jamais (un pont balaierait sinon la cible dans elle-même). Si le quorum baisse sous les
  attestations déjà enregistrées (un validateur part), l'un des attestataires peut les compléter en réattestant.
- Un paiement vu dans un bloc récent (avec le mémo du rachat, dépensant la caisse) suspend toute nouvelle version : le
  coordinateur ne le reconstruit pas et les cosignataires le refusent, pendant que son règlement est attesté. Les
  dépenses non confirmées d'une ancre ne comptent pas : une version retenue par celui qui a réuni les signatures ne
  peut pas être confirmée à côté d'une seconde. Un paiement que le nœud Bitcoin ne connaît plus est reconstruit autour
  de la même ancre.
- Limite connue : si les rachats en attente engagent presque toute la réserve libre (moins que le frais d'un
  déplacement signé avant eux), le dernier peut manquer d'autant sur Bitcoin et ne pas être remboursable tant que la
  réserve libre est nulle et l'offre non nulle (le prix de remboursement divise par la réserve libre) ; ses sats restent
  engagés, rien n'est perdu ni payé deux fois. Les ponts évitent le cas en n'émettant pas de déplacement dont le frais
  dépasse la réserve libre, mais une course entre la signature et l'attestation reste possible.
- Le déplacement porte un mémo (`"btcf-rotate"` + hash de la cible) : un balayage ou une fusion signé puis retenu ne peut
  pas être présenté plus tard comme le déplacement de la réserve (scénario A→B→A→B), ce qui aurait laissé la réserve
  derrière. La gouvernance (`SetValidators`) peut rediriger un déplacement vers un autre multisig (cible dont une clé
  est perdue) ; la cible abandonnée rejoint les multisigs quittés.
- Une transaction Bitcoin ne justifie qu’une opération : la chaîne enregistre le txid de chaque règlement, déplacement
  ou fusion et refuse de le compter une seconde fois (sinon un paiement pourrait régler un second rachat vers la même
  adresse, ou un ancien déplacement être rejoué quand deux multisigs alternent). Chaque entrée doit dépenser la sortie
  Taproot d’un multisig de la caisse, par sa feuille et son bloc de contrôle.
- Le paiement d’un rachat porte son identifiant (sortie `OP_RETURN` de 19 octets) et n’est attesté que s’il a
  exactement la forme reconstruite par les ponts, le frais exact de son poids, et fait perdre à la caisse exactement le
  montant du rachat. Un seul validateur malveillant pouvait auparavant proposer qu’un paiement règle un autre rachat
  vers le même script (même plus petit), ou qu’un déplacement de réserve règle un rachat vers l’adresse cible : les
  autres l’auraient vérifié et attesté. Les fusions et balayages n’ont qu’une sortie, un paiement et un déplacement
  portent chacun leur propre mémo : aucune confusion possible.
- Chaque pont retient l’« ancre » (première entrée de la première version) de chaque paiement qu’il signe et ne signe
  d’autre version que si elle la dépense : deux versions ne peuvent pas être confirmées toutes deux. Un coordinateur
  malveillant peut envoyer à chaque cosignataire une version avec une première entrée différente : chacun retient une
  ancre différente et ce rachat ne réunit plus de quorum tant que ces ancres ne sont pas dépensées par d’autres
  paiements. La sûreté tient (aucun double paiement), mais ce rachat peut être retardé indéfiniment, sans
  remboursement possible (limite connue) ; les rachats suivants ne sont pas retenus. Il peut aussi imposer une petite première
  entrée, ce qui coûte au demandeur le frais d’une entrée de plus.
- Un rachat dont la destination n’est pas un script Bitcoin standard (`P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`) est refusé à l’entrée (`RequestRedeem`). Si un rachat accepté s’avère impayable sur Bitcoin (montant inférieur au frais minimum de son paiement et au seuil de poussière, ou paiement que les sorties de la caisse rendent plus cher que le rachat ou qui laisserait une monnaie indépensable), il ne bloque pas la file des retraits : les ponts le sautent et attestent automatiquement son remboursement (`AttestRefund`), reconverti en BTCf au quorum. Un pont qui a signé une version de son paiement encore susceptible d’être confirmée (connue de Bitcoin, ou dont l’ancre n’est pas dépensée) n’atteste pas son remboursement : un rachat devenu impayable après un changement de multisig ne peut pas être à la fois payé et remboursé.
- Un pont qui renvoie une PSBT invalide est ignoré : le coordinateur ne garde que les parts identiques à la
  transaction qu’il a construite, aux signatures valides, et compte les signataires distincts.
- Une clé Bitcoin déclarée par un candidat doit être un point valide de secp256k1 dont la coordonnée x n’est celle
  d’aucune autre clé de validateur ; sinon la chaîne la refuse (une seule clé invalide rendrait le multisig suivant
  impossible à construire).
- L’interface garde une clé de test dans le navigateur. Ce n’est pas un portefeuille matériel, et la page ne doit pas
  être servie hors du nœud local.
- zBTCf n’existe pas. Les soldes et les transferts sont publics. Voir `docs/research/zbtcf.md`.
- Il n’y a pas d’émetteur ni d’opérateur. Aucun auteur du logiciel ne détient la réserve, ne signe pour la fédération,
  et ne peut arrêter la chaîne. `q` validateurs indépendants le peuvent, ensemble, et personne seul.

## Ordinateur quantique

Un ordinateur quantique assez grand casserait ed25519 et secp256k1 (algorithme de Shor). La chaîne BTCf se défend en
**hybride** : ML-DSA-65 (NIST FIPS 204, 2024, catégorie de sécurité 3) en plus d’ed25519, via la crate `fips204`
(`crates/btcf-runtime/src/pq.rs`). Forger exige alors de casser les deux schémas.

- **Validateurs** : chaque validateur de la genèse a une clé ML-DSA indépendante, enregistrée dans la genèse
  (`btcf-node genesis` écrit `vN/identity.pq.json`). Propositions, votes et certificats de bloc portent les deux
  signatures (contexte FIPS 204 `btcf-consensus-mldsa65-v1`) ; un vote sans signature ML-DSA valide est ignoré et un
  certificat qui en contient un est refusé. Les attestations des ponts (dépôts, paiements) sont des transactions
  hybrides. Un candidat doit avoir enregistré une clé ML-DSA avant `Join`.
- **Comptes** : un compte enregistre sa clé (`RegisterPqKey`, signée par la nouvelle clé : preuve de possession ;
  `btcf pq-register`). Ensuite toute transaction qu’il signe doit contenir sa signature ML-DSA (instruction du
  programme `PQ_PROGRAM`, contexte `btcf-tx-mldsa65-v1`), sinon elle est refusée. Une signature ML-DSA est payée
  comme une signature ed25519.
- **Clés indépendantes** : la graine ML-DSA ne dérive pas de la clé ed25519 (sinon casser ed25519 la donnerait).

Limites, à ne pas confondre avec une protection :

- **Bitcoin n’a pas de signature post-quantique.** La caisse est un multisig secp256k1. Tant que Bitcoin n’adopte
  pas un tel schéma (BIP-360 n’est qu’une proposition), la réserve est aussi exposée que n’importe quel bitcoin.
- **Compromis du passage à Taproot** (nécessaire au-delà de 20 validateurs : `OP_CHECKMULTISIG` en P2WSH s’arrête
  là). Une sortie P2TR publie sa clé de sortie `Q` dès sa création. Un attaquant quantique qui calcule le logarithme
  discret de `Q` dépense par le chemin de clé, sans aucune signature de validateur : il lui faut **une** clé à
  casser, contre **`q`** avec l’ancien P2WSH (dont les clés n’étaient visibles qu’après la première dépense, et
  toutes les sorties de la caisse partagent le même script). C’est un recul face à un ordinateur quantique, pas face
  à un attaquant classique. La feuille seule (clé interne NUMS, une seule feuille) correspond à ce que propose
  BIP-360 (sorties sans chemin de clé) : si Bitcoin l’adopte, la même feuille pourra y migrer sans changer de règle.
- Un compte qui n’a pas enregistré de clé ML-DSA reste protégé par ed25519 seul.
- Les clés et signatures sont grosses (1 952 et 3 309 octets) : une transaction hybride fait environ 5 Ko (limite
  12 Ko), un certificat de bloc environ 3,3 Ko par validateur signataire. C’est pourquoi une chaîne inactive ne
  produit pas de blocs vides, sauf un battement par minute (`btcf-node run --idle-block-ms`), et pourquoi un nœud
  ne conserve que les certificats des points de contrôle (tous les 32 blocs), des blocs qui changent l’ensemble des
  validateurs et du dernier bloc : un bloc certifié rend finaux ses ancêtres par la chaîne des hachages parents.
- Rattrapage : un nœud en retard reçoit des blocs sans certificat et ne les exécute qu’à l’arrivée d’un descendant
  certifié (au plus tard le point de contrôle suivant), vérifié contre l’ensemble de validateurs courant ; si cet
  ensemble change avant le bloc certifié, le lot est refusé (un tel changement garde son certificat). La sécurité
  est celle d’un certificat par bloc : signer un descendant engage le même quorum que signer chaque ancêtre.
- Remplacer une clé ML-DSA demande les signatures de l’ancienne et de la nouvelle : une clé ML-DSA perdue bloque le
  compte (ed25519 seul ne suffit plus, par construction).
- L’implémentation `fips204` n’a pas été auditée dans le cadre de ce projet.

## Instantanés d’état

- Un instantané local n’est pas cru sur parole : il doit redonner le `stateHash` de l’en-tête du bloc, lui-même
  enchaîné aux blocs certifiés. Un fichier altéré est refusé, et le nœud retombe sur l’instantané précédent ou sur
  le rejeu depuis la genèse.
- `--trust-block H:HASH` est une **confiance faible** (weak subjectivity) : le nœud neuf ne rejoue pas les blocs
  1 à `H`, il croit que `HASH` est sur la chaîne finalisée. Les en-têtes BFT seuls ne prouvent pas les changements
  d’ensemble de validateurs, donc une ancre fausse donne au nœud une fausse chaîne. Ce hash doit venir d’une source
  de confiance (son propre nœud, plusieurs opérateurs). Les pairs, eux, ne peuvent pas tromper le nœud : un
  instantané dont l’état ne correspond pas à `HASH` est refusé.
- Un nœud `--prune` ne peut plus servir les anciens blocs ni prouver l’historique des transactions plus anciennes. Au
  moins quelques nœuds `--archive` doivent garder toute l’histoire pour les audits.
- Un instantané contient tout l’état, y compris les clés publiques ; il ne contient aucune clé privée.

## Optimisations de débit

Chaque raccourci garde la même vérification ; seul le travail répété disparaît.

- **Hash d’état incrémental** (`btcf-state-v3`) : les comptes sont rangés en 4 096 groupes selon les premiers bits de
  leur adresse, et seuls les groupes modifiés sont rehachés. Un attaquant qui fabrique des adresses tombant toutes dans
  le même groupe ne fait que perdre ce gain : le coût revient à celui d’un hachage complet, borné par les limites de
  bloc. Le hash ne change pas de sens (toujours tout l’état), mais son format a changé : un réseau v2 doit repartir
  de zéro.
- **Signatures vérifiées une fois** : un nœud mémorise l’empreinte SHA-256 des **octets complets** des transactions
  dont il a vérifié les signatures (au plus 400 000, environ 30 Mo, les plus anciennes oubliées d’abord). Une copie
  modifiée, même d’un seul bit de signature, a une autre empreinte et est vérifiée à nouveau (test
  `a_checked_transaction_does_not_vouch_for_a_forged_copy`). Seuls les succès sont mémorisés. Remplir ce cache de
  transactions valides mais inutiles ne fait que dégrader le gain, jamais la vérification.
- **Admission hors du fil de consensus** : le décodage et la vérification ed25519 se font dans les fils HTTP et
  réseau, avec au plus « cœurs − 1 » fils d’aide pour tout le processus. Un afflux de transactions ralentit
  l’admission, pas le vote.
- **Limites de bloc** : 8 000 transactions et 8 Mo par bloc, sous la limite de 16 Mo d’un message entre nœuds. Un
  bloc plus gros est refusé (« too many bytes »).
- **Renvois** : une proposition déjà soutenue par un quorum de prévotes n’est plus renvoyée, seuls les votes le
  sont. Un nœud qui l’a manquée reçoit le bloc par la synchronisation une fois décidé.
- **Propositions compactes** : une proposition porte l’en-tête et la première signature de chaque transaction
  (64 octets au lieu de 215 pour un transfert ed25519, 5 Ko pour une transaction hybride) : 512 Ko au lieu de 1,7 Mo
  pour 8 000 transferts. Le destinataire vérifie d’abord la signature du proposeur (un pair quelconque ne peut pas lui
  faire parcourir sa mempool), reconstruit le bloc depuis sa mempool, et demande au pair les transactions qui lui
  manquent. Le bloc reconstruit doit redonner le `tx_root` de l’en-tête signé, sinon il est écarté ; ses
  transactions jamais vues sont vérifiées comme celles de tout bloc. Le pire cas (personne n’a les transactions)
  coûte un aller-retour de plus, pas de sécurité.

## Réseaux

Regtest ou Signet pour Bitcoin. Chaîne BTCf locale. Jamais de mainnet, jamais de clé réelle.
