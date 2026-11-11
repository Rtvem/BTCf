# zBTCf — faisabilité, pas un prototype

BTCf v0 n’a pas de variante confidentielle. Ce texte dit pourquoi, et ce qu’il faudrait pour en avoir une sans casser
la réserve.

## Contrainte qui passe avant la confidentialité

La réserve doit rester vérifiable. Les adresses de séquestre sont publiques, la supply `S` et la couverture `P` aussi.
Un mécanisme qui cache `S` ou qui permet une émission non comptée dans `S` est hors sujet.

## Ce qui ne s’applique pas

Token-2022 et ses transferts confidentiels sont des fonctions du réseau Solana. BTCf n’y est pas déployé. Les recopier
supposerait d’importer le runtime Solana, pas seulement le format de transaction déjà utilisé.

## Ce qui serait possible plus tard

Un pool séparé, dont le solde public fait partie de `S`, et dont chaque transfert prouve en connaissance nulle :

- que les montants d’entrée égalent les montants de sortie plus les frais ;
- que le détenteur avait le droit de dépenser ;
- que le pool ne crée pas de BTCf.

Le coût est une preuve par transfert, une courbe et un circuit à figer, et une surface d’audit plus grande que le
moteur actuel. Les montants cachés restent corrélables par les montants Bitcoin qui entrent et sortent de la réserve,
par les horaires, et par le fait que le staking et les rachats doivent redevenir publics pour toucher la réserve.

## Décision v0

Pas de zBTCf dans cette livraison. Aucun anonymat n’est promis. Les transferts BTCf sont publics.
