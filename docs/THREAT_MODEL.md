# Modèle de menaces — BTCf v0

Non audité. Ce document dit ce que la v0 résiste, et ce qu’elle ne résiste pas.
Il ne remplace pas un audit.

## Ce que le système est

BTCf est sa propre chaîne. Solana fournit le format des transactions et l’idée de comptes verrouillés, pas le réseau
ni les validateurs. Une fédération d’au plus 16 validateurs produit les blocs (BFT, quorum `q = floor(2n/3)+1`) et
cosigne la réserve Bitcoin (même seuil, multisignature P2WSH). Les clés Bitcoin ne sont pas rassemblées : chaque
validateur signe depuis son propre pont.

## Hypothèse de confiance

- Sûreté : moins de `q` validateurs malveillants. Deux quorums disjoints sont impossibles (`crates/btcf-core/src/quorum.rs`).
- Vivacité : moins de `n − q + 1` validateurs muets. En dessous, plus de bloc, plus d’attestation, plus de retrait.
- Un nouveau validateur verrouille l’équivalent de 1 BTC en BTCf, mais il n’y a pas de slashing en v0 : la mise est
  rendue à l’arrêt (`Leave`, sans délai) et un validateur malveillant n’est pas puni économiquement par le protocole.
- La période d’essai (vérifications du mois 6 au mois 12) mesure la présence, pas l’honnêteté : un candidat qui
  recopie le dernier hash de bloc réussit ses vérifications.
- Un candidat admis entre dans l’ensemble qui produit les blocs, mais pas encore automatiquement dans le multisig
  Bitcoin de la caisse (configuration des ponts) : cette rotation de clés reste une opération de la fédération.
- L’absence de contrôle unilatéral de la réserve n’est pas l’absence de confiance : `q` signataires peuvent déplacer les sats.

## Ce que les règles empêchent

- Émettre des BTCf sans dépôt attesté par `q` validateurs, ou émettre deux fois le même `(txid, vout)`.
- Payer un rachat au-delà de la réserve libre, ou laisser la somme des créances dépasser `R_com`.
- Compter deux fois les BTCf stakés : ils restent dans `S`, les sBTCf sont un titre sur le pool.
- Faire échouer un changement d’époque par un débordement : l’émission est tronquée à `MAX_SUPPLY`.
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
- Les frais de retrait Bitcoin sont fixés par la configuration, pas estimés. Un frais trop bas peut laisser un retrait
  non confirmé jusqu’à ce que la fédération le constate.
- L’interface garde une clé de test dans le navigateur. Ce n’est pas un portefeuille matériel, et la page ne doit pas
  être servie hors du nœud local.
- zBTCf n’existe pas. Les soldes et les transferts sont publics. Voir `docs/research/zbtcf.md`.
- Il n’y a pas d’émetteur ni d’opérateur. Aucun auteur du logiciel ne détient la réserve, ne signe pour la fédération,
  et ne peut arrêter la chaîne. `q` validateurs indépendants le peuvent, ensemble, et personne seul.

## Réseaux

Regtest ou Signet pour Bitcoin. Chaîne BTCf locale. Jamais de mainnet, jamais de clé réelle.
