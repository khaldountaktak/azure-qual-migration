# QUAL | Réplication de la hiérarchie Azure

Le script Bash lance un orchestrateur Python qui appelle Azure CLI (`az rest` et `az account management-group subscription add`). Il travaille dans un seul tenant Azure public. La découverte interroge Azure. Les photos servent à contrôler la cohérence de l’inventaire. Aucun nom de souscription, GUID tronqué ou libellé de rôle ne sert à attribuer un droit.

**Commencer par `discover` et `plan`.** Ces deux commandes n’écrivent rien dans Azure. La commande `stage` crée de vrais groupes et de vraies autorisations, y compris les rôles privilégiés du plan. `move` change le parent d’un seul abonnement. Aucun groupe source n'est supprimé.

## 1. Architecture proposée

Extrait du résultat avec les noms par défaut. Les points de suspension représentent les autres groupes découverts. Tous les groupes, même vides, sont répliqués. Les deux racines ont pour parent le Tenant Root Group.

```text
Tenant Root Group
├── AZURE-LANDING-ZONE                       source conservée
└── AZURE-LANDING-ZONE-V2                    cible proposée
    ├── ALZ-LandingZones-V2
    │   ├── CIB → EMEA → LAB → NON-PROD / PROD
    │   ├── ITGP
    │   │   ├── EMEA → LAB → NON-PROD / PROD
    │   │   └── OCP
    │   │       ├── NON-PROD / PROD
    │   │       └── Policy-dev → NON-PROD / PROD
    │   ├── Dynamics Management Group → NON-PROD / PROD
    │   └── DECOMMISSIONED
    ├── Platform → Connectivity, Identity, Management, …
    ├── Sandbox → ITGP, …
    └── SandboxHub
```

Le suffixe `-V2` est une proposition modifiable pour chaque ID. L’affichage des enfants reste celui de la source. Vérifier les IDs dans le portail. Les niveaux 1 à 6 sont comptés sous le Tenant Root Group, abonnement exclu. Les chemins LAB et Policy-dev atteignent le niveau 6 avec la couche d’environnement. Un septième niveau bloque le plan. Les deux environnements héritent des mêmes contrôles de départ. La création des groupes seule ne retire aucun droit de production hérité d’un ancêtre.

## 2. Identité et accès

Utiliser un SP **dédié et temporaire**. Les affectations directes de l’ID objet fourni pour ce SP sont exclues de la copie. Ne pas utiliser un SP métier dont les droits doivent être conservés. Comparer les trois GUID avec Entra ID. Le script contrôle le tenant et l’ID client de la session CLI. L’ID objet de l’application d’entreprise est fourni par l’opérateur.

- Pour la découverte, prévoir la lecture de toute la branche source et des ressources Microsoft.Authorization. Un périmètre de lecture partiel peut donner un inventaire incomplet.
- Pour créer la racine sœur, prévoir les droits de création au niveau du tenant selon les paramètres de hiérarchie. Donner Owner uniquement sur l’ancienne racine ne couvre pas la nouvelle branche. Prévoir des droits sur les deux branches, les parents et les abonnements concernés, y compris la lecture des calendriers PIM, l’écriture des rôles et des stratégies, et les autorisations relatives aux exemptions.
- Si Owner est hérité de l’ancienne branche, vérifier que le SP reste Owner côté cible, y compris pour le retour arrière. Un Owner temporaire au Tenant Root Group couvre un périmètre très large. Limiter sa durée et contrôler les éventuelles affectations automatiques au créateur des groupes. Ne pas retirer les droits de secours avant la fin des vérifications.
- Vérifier les droits sur les identités utilisateur réutilisées et les ressources externes. Une condition ABAC, un deny assignment ou une restriction de tenant peut bloquer une opération malgré Owner.

Prérequis Linux ou macOS, Bash, Python 3.10+ standard et Azure CLI récente avec `az login --certificate`. Utiliser un profil CLI dédié et un répertoire privé persistant. Les valeurs ci-dessous sont à remplacer localement. Éviter les secrets dans la ligne de commande et les journaux CI.

```bash
chmod +x migrate.sh
export AZURE_TENANT_ID="<GUID du tenant QUAL vérifié>"
export AZURE_CLIENT_ID="<ID client du SP>"
export AZURE_SP_OBJECT_ID="<ID objet de l’application d’entreprise>"
export AZURE_CLIENT_CERTIFICATE_PATH="/chemin/protege/sp.pem"
./migrate.sh discover
./migrate.sh plan
```

Le certificat PEM contient la clé privée et le certificat public. Si le job CI effectue déjà `az login` avec une identité fédérée de SP, laisser `AZURE_CLIENT_CERTIFICATE_PATH` non définie. Utiliser un seul processus à la fois avec ce profil et ce dossier d’état. Les tests unitaires s’exécutent par `python3 -m unittest -v` sans Azure.

## 3. Inventaire et arbitrage

Le dossier local `qual-state/` contient des données de sécurité sensibles. Le protéger, le sauvegarder entre les jobs et le garder hors Git. Pour un autre dossier, ajouter le même `--state CHEMIN` à chaque commande. Ne pas recommencer une découverte sur une campagne déjà déployée.

| Fichier | Utilisation |
|---|---|
| source.json | Instantané des groupes, abonnements et objets directs. Ne pas éditer. |
| policy-counts.json | Comparaison des nombres d’affectations avec les captures. |
| mapping.json | Mapping de référence. Relire tous les IDs cibles avant la création. |
| plan.json | Bloc éditable directGroups, parents, cibles, rôles, corps ARM prévus et références aux futures identités système. |
| identities.json | Après préparation avec identités système, table ancien principal → nouveau principal. |
| stage.json, verified.json, events.jsonl | Reprise, contrôle du plan et journal des tentatives et déplacements. Le journal n’est pas un verrou distribué. |

Contrôler les affectations directes de stratégies observées dans les captures. Les chiffres de référence sont 10 à la racine AZURE-LANDING-ZONE, 7 sur LandingZones, 1 sur OCP, 7 sur Dynamics, 1 sur Platform et 74 sur Sandbox. Le détail visible de Sandbox ne justifie pas à lui seul les 74 affectations. Examiner chaque écart dans Azure. Les deux stratégies MFA du Tenant Root Group restent héritées. Ne pas dupliquer ces stratégies.

Les groupes directement porteurs d’abonnements sous ALZ-LandingZones reçoivent par défaut deux enfants, sauf les groupes dont l’ID contient DECOMMISSIONED. Pour toute autre branche, dont Platform et Sandbox, choisir le même découpage en remplissant `environments` ou conserver `{}`. Le nom des abonnements ne détermine jamais l’environnement.

Exemple de valeur d’une entrée de `groups` pour OCP dans `mapping.json` :

```json
{
  "id": "ALZ-LandingZones-ITGP-OCP-V2",
  "display": "OCP",
  "environments": {
    "NON-PROD": "ALZ-LandingZones-ITGP-OCP-V2-NON-PROD",
    "PROD": "ALZ-LandingZones-ITGP-OCP-V2-PROD"
  }
}
```

Pour chaque entrée de `subscriptions`, conserver la clé GUID et la valeur de `source`. Modifier uniquement `environment`. Les valeurs possibles sont `HOLD` pour laisser en place, `NON-PROD` ou `PROD` pour un groupe dédoublé et `DIRECT` pour la copie du parent sans dédoublement. Tous les abonnements démarrent sur HOLD. Garder les autres sur HOLD pour le pilote. Figer les groupes dès le premier stage. Les abonnements déjà déplacés doivent conserver leur destination lors des vagues suivantes.

### Paramétrer les groupes DIRECT dans plan.json

Après `./migrate.sh plan`, le bloc `directGroups` contient chaque MG dont le mapping a un objet `environments` vide, y compris les groupes sans abonnement. La clé est l’ID source. Modifier `id` et `display` pour configurer séparément l’ID et le nom affiché de sa copie. Chaque abonnement figure sous son parent source et propose un champ `environment`. Exemple d’entrée dans ce bloc :

```json
{
  "ALZ-Platform-Connectivity": {
    "id": "qual-connectivity",
    "display": "Connectivité QUAL",
    "subscriptions": {
      "00000000-0000-0000-0000-000000000001": {
        "display": "Abonnement exemple",
        "environment": "NON-PROD"
      }
    }
  }
}
```

Avec cette entrée, la destination est `qual-connectivity → qual-connectivity-NON-PROD → abonnement`. Le premier choix PROD ou NON-PROD prévoit les deux groupes enfants. DIRECT conserve l’abonnement directement sous la copie du parent. HOLD le laisse en attente. Choisir les branches qui auront besoin de ces groupes avant le premier stage, même si les déplacements se feront plus tard.

Après édition, exécuter **`./migrate.sh plan --from-plan`**. La commande valide les parents à partir de l’inventaire, enregistre les paramètres dans `mapping.json` et recalcule les destinations, la gouvernance et le SHA256. Utiliser cette nouvelle empreinte pour la suite. Un simple `plan` régénère le fichier depuis le mapping. Pour une campagne existante, générer le nouveau format avec `plan` et relancer `verify` avant la prochaine bascule.

## 4. Préparation et pilote

Suspendre les modifications concurrentes de hiérarchie, RBAC, Policy et les pipelines Terraform concernés. Comparer le plan aux droits directs dans IAM, notamment les rôles personnalisés, les rôles Owner, les administrateurs RBAC avec et sans condition ABAC, ainsi que les SP OCP. Une affectation sans condition à un niveau inférieur peut étendre les droits malgré une condition à la racine.

```bash
# Après édition de mapping.json
./migrate.sh plan
SUB="<GUID du pilote déjà classé NON-PROD>"
./migrate.sh preflight --subscription "$SUB" --environment NON-PROD

# Après revue du plan et des dépendances, recopier son empreinte affichée
HASH="<SHA256 affiché par plan>"
./migrate.sh stage --apply "$HASH" --governance-reviewed
./migrate.sh verify
./migrate.sh status
```

`stage` refuse les collisions d’ID et une cible préexistante à la première exécution. Il prépare les groupes vides, les définitions de rôles personnalisés à portée unique, les définitions de stratégies, les initiatives, les affectations, les exemptions puis le RBAC direct. Les nouveaux GUID de rôles et d’affectations RBAC sont déterministes. Les références aux groupes et rôles sont adaptées. Examiner les chaînes, exclusions, paramètres, conditions et versions dans le plan. La comparaison est stricte. Une normalisation différente par ARM peut nécessiter un examen manuel.

Les identités système des nouvelles affectations sont créées par Azure. Les marqueurs `RESOLVE_AFTER_STAGE` sont remplacés avant l’écriture du RBAC. Les identités utilisateur existantes sont réutilisées. Les affectations du SP opérateur sur la cible sont signalées séparément. `verify` vérifie la topologie et les objets directs couverts. Il ne prouve ni la conformité effective ni le bon fonctionnement des applications.

Si Azure tarde à propager les créations, contrôler le journal et l’état réel. Après propagation, relancer le même stage avec le même dossier et le même plan tant qu’aucun abonnement n’a bougé. Les objets identiques sont ignorés et les conflits bloquent la reprise. Un échec peut laisser une cible partiellement créée. Aucune suppression ou correction destructive automatique. Prévoir plusieurs minutes par contrôle sur une grande hiérarchie.

### Contrôles avant tout déplacement

1. Vérifier les permissions des nouvelles identités système sur les workspaces Log Analytics, comptes de stockage, Sentinel, DNS et autres cibles externes. Comparer les accès aux anciennes identités, accorder séparément les rôles nécessaires et tester les remédiations Modify et DeployIfNotExists. Le script recopie uniquement les affectations directes des groupes couverts.
2. Examiner les rôles à portées multiples, les éligibilités et calendriers PIM, les deny assignments, les définitions versionnées, les exemptions au niveau abonnement ou ressource, les exclusions hors branche et les références codées en dur. Une activation temporaire détectée sur un groupe bloque la préparation. Le script ne migre pas les éligibilités PIM ni l’historique des versions. Pour les rôles personnalisés à plusieurs portées, définir un traitement séparé avant la campagne.
3. `preflight` cherche des références bloquantes dans les affectations remontées par ARM sous l’abonnement. Un ancien rôle personnalisé ou une exemption qui vise un ancien ID peut bloquer le déplacement ou cesser de fonctionner. Vérifier également les références au niveau ressource et les applications externes. Le contrôle ne simule pas les autorisations d’écriture ni toutes les dépendances Azure.
4. Mettre à jour les références Terraform, notamment `spn-rbac-mg-role-assignment-test/`, `custom-role-definition-contributor-qual/` et `mg-capabilities-test/`. Sauvegarder le state. Importer les nouveaux objets à leurs nouvelles adresses et contrôler le plan sans destruction des anciens. Examiner Defender for Cloud, budgets, exports, Lighthouse, automatisations et filtres CI/CD.
5. Contrôler que la nouvelle hiérarchie est visible après propagation. Tester le chemin de secours et les permissions du SP sur les deux parents. L’empreinte protège des changements accidentels de plan. Elle ne remplace pas l’approbation CI.

```bash
./migrate.sh move --subscription "$SUB" --environment NON-PROD \
    --apply "$HASH" --external-reviewed
./migrate.sh status
./migrate.sh verify
az policy state trigger-scan --subscription "$SUB"
```

Comparer les droits effectifs d’un utilisateur et des SP de déploiement, vérifier les logs, le réseau, les tags obligatoires, un déploiement de test, les restrictions Deny et la conformité après évaluation. Pour Dynamics, tester les restrictions de localisation et de types de ressources. Pour Sandbox, contrôler particulièrement les zones DNS privées et DORA. Pour Platform, prévoir une fenêtre spécifique et vérifier la connectivité partagée.

Procéder abonnement par abonnement, d’abord le pilote, puis le reste du Non-Prod, puis la Prod après validation. Les abonnements DIRECT ont leur propre décision de bascule. Après changement du mapping, relancer `plan`, relire la nouvelle empreinte, exécuter `preflight` avec le GUID et l’environnement correspondant, puis `verify` avant `move`. Le script n’impose pas l’ordre métier des vagues.

## 5. Retour arrière

Si la confirmation du déplacement expire, vérifier le parent réel dans Azure et attendre la fin de la propagation. Ne jamais retirer l’association au préalable. Pour le pilote, avec le dossier et le plan utilisés pour son transfert et après vérification de la gouvernance source :

```bash
./migrate.sh rollback --subscription "$SUB" --environment NON-PROD --apply "$HASH"
./migrate.sh status
```

Le retour vérifie le journal et les chemins des parents. Il ne dépend pas de la conformité de la branche cible. Il rétablit le parent d’origine. Les modifications de ressources par remédiation, les droits ajoutés à l’extérieur de la hiérarchie et les changements Terraform doivent être traités séparément. Garder la source jusqu’à validation de chaque vague. Contrôler qu’elle est vide avant toute suppression manuelle, puis retirer les privilèges temporaires du SP, y compris les affectations directes sur les groupes créés.

### Documentation Microsoft

- [Hiérarchie, profondeur et rôles personnalisés](https://learn.microsoft.com/azure/governance/management-groups/overview)
- [Droits de déplacement et Azure CLI](https://learn.microsoft.com/azure/governance/management-groups/manage#move-management-groups-and-subscriptions)
- [Portées des rôles personnalisés](https://learn.microsoft.com/azure/role-based-access-control/custom-roles)
- [Identités et remédiation Azure Policy](https://learn.microsoft.com/azure/governance/policy/how-to/remediate-resources)
