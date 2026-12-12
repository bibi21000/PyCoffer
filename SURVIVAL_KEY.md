# SURVIVAL_KEY — La clé de survie PyCoffer

> **Statut :** spécification / feuille de route (document de travail)
> **Prérequis :** lire [docs/usage/rescue.rst](docs/usage/rescue.rst) (concept LTB) et [AUDITS.md](AUDITS.md) (rapport v1.0)

---

## Partie 1 — Concept et explications

### 1.1 Le scénario

Imaginez que toutes les données connectées deviennent inaccessibles : prise de
contrôle des comptes cloud, ransomware généralisé, lock-out de vos fournisseurs,
disparition d'un hébergeur, censure, faillite... Le scénario « IA » n'est qu'un
habillage : **les exigences de conception sont identiques** à celles d'un
sinistre cloud classique.

Le seul moyen de survivre est de disposer, **hors ligne**, de :

1. **Vos données personnelles**, chiffrées dans un conteneur intègre ;
2. **Les clés de déchiffrement**, stockées sur un support *différent* ;
3. **Les utilitaires** capables de relire ces données, sur **n'importe quel OS**.

### 1.2 Le principe : la règle des trois supports

| Support | Contenu | Pourquoi séparé ? |
|---|---|---|
| **Clé A — Données** | Coffers (`bank`), utilitaires (`pycoffer_static.bin` / `.pyz`), notice | Volable seul : inutilisable sans la clé |
| **Clé B — Clés** | Clés de déchiffrement (fichier, Yubikey, papier) | Volable seul : ne révèle rien |
| **Clé C — Procédure** | Notice papier : checksums, phrase secrète maîtresse, étapes de restauration | Survit à la panne électronique |

La séparation A/B est la garantie centrale : **une clé volée ne vaut rien,
l'autre seule ne vaut rien**. La séparation A/C protège contre la perte de
mémoire humaine et la corruption des checksums.

### 1.3 Pourquoi PyCoffer est le bon socle

- Type **`bank`** : noms, tailles, structure **et** contenu chiffrés et
  authentifiés — un attaquant ne peut ni lire, ni retirer, ni permuter un
  fichier sans détection (voir le contre-exemple `market` dans le README et
  les conclusions de l'audit dans [AUDITS.md](AUDITS.md)).
- **`safepickle`** : un coffer hostile ne peut pas exécuter du code
  (`UnsafePickleError`) — indispensable quand on ouvre des coffers vieux de
  10 ans sur une machine qu'on ne contrôle plus.
- **Plugins** (`password`, `chrome`, `opera`, `crypt`, `rsync`) : export de la
  vie numérique réelle, pas seulement de fichiers.
- **`static.sh` / Nuitka** : un binaire quasi autonome déjà documenté dans
  [docs/usage/rescue.rst](docs/usage/rescue.rst) (concept LTB).

---

## Partie 2 — Limitations et menaces

À connaître **avant** de se fier à la clé. Chaque limitation a une Parade (colonne
de droite), implémentée ou planifiée en Partie 3.

### 2.1 Menaces techniques

| # | Limitation / menace | Impact | Parade |
|---|---|---|---|
| L1 | **Bootstrap** : pas de réseau ⇒ pas de `pip install`. Les utilitaires doivent être *sur* la clé. | Fatale si négligé | Utilitaires embarqués sur la clé (`.bin` Nuitka et/ou `.pyz`) |
| L2 | **Binaire lié à libc** : `pycoffer_static.bin` reste lié à glibc (documenté dans rescue.rst). En 2075, il faut une libc compatible. | Le binaire ne démarre pas | Format `.pyz` + Python embarqué par OS sur la clé ; docker image de libc compatible (déjà suggéré dans rescue.rst) |
| L3 | **Windows sans Python** : aucune install Python préinstallée. | Impossible d'ouvrir un `.pyz` | Python embarqué zippé sur la clé (`python-embed`) |
| L4 | **Pérennité du format** : un coffer écrit en 2025 doit être lisible en 2075. | Données perdues | Contrat de version : coffer version X ⇔ reader version X, figé sur la clé |
| L5 | **Bit rot des médias** : une clé USB non alimentée/peu utilisée se corrompt en 5–10 ans. | Perte silencieuse | 2–3 exemplaires sur supports différents, rafraîchissement annuel |
| L6 | **Système de fichiers** : FAT32 limite à 4 Go/fichier ; NTFS illisible en écriture sous macOS. | Coffer tronqué ou illisible | **exFAT** obligatoire pour le volume de données |
| L7 | **Altération physique de la clé A** : les utilitaires embarqués peuvent être remplacés. | Exécution de code hostile | Support read-only / switch de protection ; checksum papier de chaque binaire |
| L8 | **Exfiltration à la restauration** : déchiffrer sur la machine compromise = fuite immédiate. | Tout est perdu à la fin | Procédure : restaurer sur machine **offline / live-USB** uniquement |
| L9 | **Perte de la clé maîtresse** : un coffer sans clé = bruit chiffré. | Définitif | Copie papier de la clé (ou partage type Shamir en 2-de-3) |

### 2.2 Limitations humaines

- **Le drill n'est pas optionnel** : un backup jamais restauré n'est pas un
  backup. Toute mise à jour de la clé doit passer par un test de restauration
  complet (outil `rescue-drill`, phase D3).
- **La notice doit être hors ligne et lisible sans ordinateur** pour les étapes
  critiques (partie 4 est imprimable telle quelle).
- **La rotation** : la vie numérique évolue (nouveaux comptes, nouvelles
  photos). La clé a une date de péremption — celle de son dernier drill.

### 2.3 Hors périmètre (assumé)

- La Survival Key **ne protège pas** contre un adversaire qui a à la fois la
  clé A et la clé B (cambriolage ciblé du même coffre-fort physique).
- Elle n'est pas un canal de communication, seulement un coffre de reprise.
- La confidentialité dépend de la force de la phrase maîtresse / de la clé B.

---

## Partie 3 — Plan de développement (prioritaire)

> **Objectif produit :** `make rescue-key` produit une clé USB complète et
> vérifiée ; `pycoffer rescue-drill` prouve qu'elle est restaurable.

### 3.1 Vue d'ensemble des phases

| Phase | Livrable | Priorité | Effort estimé | Dépend de |
|---|---|---|---|---|
| D1 | Build `.pyz` signé et auto-contenu (`make zipapp`) | **P0** | 1–2 j | rien |
| D2 | Recette de clé `make rescue-key` + layout standard | **P0** | 2–3 j | D1 |
| D3 | Commande `pycoffer rescue-drill` | **P0** | 1–2 j | D2 |
| D4 | Contrat de version format/reader (`pycoffer version --contract`) | **P1** | 0,5 j | D1 |
| D5 | Plugin Yubikey (HMAC-SHA1 challenge-response) | **P1** | 3–5 j | D2 |
| D6 | Kit Windows : python-embed + lanceurs `.bat`/`.ps1` | **P1** | 1 j | D2 |
| D7 | Notice offline + checksums papier générés automatiquement | **P1** | 1 j | D2, D3 |
| D8 | CI : build reproductible du `.pyz` + artefact publié par release | **P2** | 1 j | D1 |
| D9 | Partage Shamir de la clé maîtresse (2-de-3) | **P2** | 2 j | D5 |

**Total réaliste : ~3 semaines de développement à temps partiel.**

### 3.2 Planning indicatif

```
Semaine 1 : D1 (zipapp) ──► D4 (contrat version) ──► début D2
Semaine 2 : D2 (recette rescue-key) ──► D3 (drill) ──► D6 (Windows)
Semaine 3 : D7 (notice + checksums) ──► D5 (Yubikey) ──► D8, D9
Jalon v1.0 : la clé de la semaine 3 passe un drill complet sur
             Linux + Windows + macOS, à partir de la notice seule.
```

### 3.3 Détail des phases

#### D1 — Zipapp `.pyz` (P0)

Un seul fichier exécutable avec n'importe quel Python ≥ 3.9, sans installation.
`pycoffer/main_static.py` importe déjà tout le monde de façon aplatie : c'est
la base idéale.

- **Faire :** cible `make zipapp` qui produit `pycoffer.pyz` (code + deps
  `cofferfile`, `pyzstd`, `filelock` embarquées ; `click` optionnel).
- **Tester :** `python3 pycoffer.pyz check system` sur Linux, macOS, Windows.
- **Signer :** publication du sha256 dans les release notes + fichier
  `pycoffer.pyz.sha256`.

#### D2 — Recette de clé (P0)

Layout standard, versionné, généré par `make rescue-key` :

```
SURVIVAL_KEY/
├── pycoffer.pyz                 # utilitaire universel (D1)
├── pycoffer_static.bin          # binaire Nuitka (déjà fait, static.sh)
├── pycoffer_static.bin.infos    # infos système du build
├── python-embed-win/            # Python embarqué Windows (D6)
├── coffers/
│   ├── identity.coffer          # type bank
│   ├── passwords.coffer         # plugin password
│   └── browser.coffer           # plugins chrome/opera
├── MANIFEST.sha256              # checksums de tout ce qui précède
├── NOTICE.md                    # notice = Partie 4 de ce doc
└── NOTICE.pdf                   # version imprimable
```

- Le volume est **exFAT** (cf. L6).
- Le script refuse de finir si un checksum manque ou si le drill échoue.

#### D3 — `pycoffer rescue-drill` (P0)

Commande qui prouve la restaurabilité sans toucher aux données réelles :

1. vérifie les checksums (`MANIFEST.sha256`) ;
2. crée un coffer temporaire, y écrit, le relit, compare ;
3. ouvre **chaque** coffer réel en lecture seule et vérifie l'authenticité ;
4. affiche un rapport : OK / échec + date, à conserver avec la clé.

À lancer à chaque mise à jour de la clé. Un échec = clé invalide.

#### D4 — Contrat de version (P1)

`pycoffer version --contract` : affiche la version exacte du reader et le hash
du format. Le fichier `pycoffer_static.bin.infos` existe déjà — généraliser le
principe au `.pyz`. Règle documentée : **on ne met sur la clé que le reader
exactement compatible avec les coffers présents.**

#### D5 — Plugin Yubikey (P1)

Dériver la clé maîtresse d'un secret Yubikey : HMAC-SHA1 challenge-response.

- Un challenge (stocké en clair sur la clé C / papier) + le secret Yubikey ⇒
  clé de déchiffrement, **jamais stockée** sur un support lisible.
- Perte de la Yubikey = coffre perdu, sauf si la clé a aussi été extraite et
  scellée papier (recommandé, cf. L9).

#### D6 — Kit Windows (P1)

`python-embed` zippé sur la clé + `run.bat` / `run.ps1` qui lancent
`pycoffer.pyz` sans installation ni variable d'environnement.

#### D7 — Notice offline + checksums papier (P1)

Génération automatique de `NOTICE.pdf` (contenu : Partie 4) et d'une fiche
papier avec les sha256 de `pycoffer.pyz` et `pycoffer_static.bin`. Imprimée,
rangée avec la clé C.

#### D8 — CI reproductible (P2)

Workflow qui construit le `.pyz` à chaque release, publie l'artefact et son
sha256. Un build reproductible permet de vérifier en 2075 que le binaire
correspond au source.

#### D9 — Shamir 2-de-3 (P2)

Découper la clé maîtresse en 3 parts papier à conserver en lieux séparés ;
2 parts suffisent à reconstituer. Protège contre la perte ET contre la
corruption d'une part.

---

## Partie 4 — Notice utilisateur

> Cette partie est conçue pour être imprimée telle quelle et posée dans le
> coffre-fort avec la clé C.

### 4.1 Ce que contient la clé

- **Clé A (USB exFAT)** : vos coffers chiffrés + les utilitaires pour les lire
  + une notice numérique.
- **Clé B (fichier / Yubikey / papier, support séparé)** : les clés de
  déchiffrement.
- **Clé C (papier)** : cette notice + les checksums + la phrase maîtresse.

### 4.2 Utilisation normale (écriture)

1. Mettre à jour vos données : `pycoffer` (commande normale, sur votre machine).
2. Copier les coffers mis à jour sur la clé A.
3. Lancer le drill : `pycoffer rescue-drill /media/SURVIVAL_KEY`.
4. Noter la date du drill sur la fiche papier (clé C).
5. Ranger : clé A et clé B dans des lieux séparés, clé C avec chacune.

### 4.3 Mode survie (lecture, après sinistre)

1. **Trouver** : clé A + clé B + clé C. Il faut les trois idéalement.
2. **Ne pas connecter la clé à la machine compromise.** Utiliser une machine
   saine, si possible un live-USB sans réseau (cf. L8).
3. Vérifier l'utilitaire avant tout (checksums de la fiche papier) :
   ```
   sha256sum pycoffer.pyz        # Linux / macOS
   certutil -hashfile pycoffer.pyz SHA256   # Windows
   ```
4. Vérifier les coffers :
   ```
   python3 pycoffer.pyz rescue-drill /media/SURVIVAL_KEY
   ```
   (Windows : `python-embed-win\python.exe pycoffer.pyz rescue-drill X:\SURVIVAL_KEY`)
5. Restaurer vers un disque local sain :
   ```
   python3 pycoffer.pyz extract coffers/identity.coffer ~/restaure/
   ```
6. Réimporter les plugins (mots de passe, navigateur) selon les besoins.
7. **Après restauration : changer tous les mots de passe** avant de
   reconnecter les comptes.

### 4.4 Maintenance

| Fréquence | Action |
|---|---|
| Trimestrielle | Ajouter les nouvelles données (comptes, documents) puis drill |
| Annuelle | Rafraîchir le média : recopier la clé A sur un support neuf, re-drill |
| Annuelle | Vérifier que le `.pyz` de la clé correspond à une release encore téléchargeable (sinon mettre à jour reader ET coffers ensemble) |
| À chaque drill | Noter la date sur la fiche papier de la clé C |

### 4.5 En cas de problème

- **Drill en échec** : ne pas écraser la clé. Tester l'exemplaire de secours
  (vous en avez 2–3, cf. L5). Si tous échouent : média corrompu probable,
  remplacer immédiatement et re-synchroniser depuis les données vivantes.
- **Checksum du `.pyz` faux** : ne pas exécuter l'utilitaire. La clé a pu être
  altérée (L7). Utiliser un exemplaire de secours, déduire l'origine.
- **Clé B perdue** : les données sont perdues si aucune copie papier n'existe.
  C'est la raison du Shamir 2-de-3 (D9) — à activer en priorité.

---

*Document de travail — dernière mise à jour lors de la rédaction de cette
spécification. Les évolutions du plan se consignent dans la table des phases
(Partie 3), les audits de sécurité dans [AUDITS.md](AUDITS.md).*
