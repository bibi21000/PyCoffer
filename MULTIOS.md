# PyCoffer Multi-OS — état des lieux

> Rapport écrit depuis un poste de développement **Linux uniquement**.
> Objectif : savoir ce qui est déjà couvert pour Windows et macOS, ce qui ne
> l'est pas, et où se trouvent les vrais risques — sans avoir à maintenir ces
> deux plateformes au quotidien.
>
> Version analysée : 0.1.4, commit `beaf5e3` (main, 2026-12-13).

## TL;DR

- La partie la plus critique du projet — la clé de survie (extracteur C,
  runtimes portables CPython, `pycoffer.pyz`) — est **déjà prouvée sur les
  runners natifs Windows et macOS** par GitHub Actions, sans aucune action de
  ta part.
- Tout le reste (suite de tests complète, plugins navigateurs, CLI au
  quotidien, fido) n'est **testé que sur Linux** (CircleCI). Les branches
  `os.name == 'nt'` / `Darwin` du code ne sont jamais exécutées par les tests.
- Le seul workflow rouge sur `main` est `binaries`, et la cause est une
  infrastructure Linux (musl.cc injoignable), pas Windows/macOS.

## 1. Ce qui est déjà multi-OS et prouvé par la CI

| Workflow | Ce qu'il prouve | Windows | macOS | Statut (2026-12-13) |
|---|---|---|---|---|
| `extractor.yml` | Compilation de l'extracteur avec msvc (`/W4 /WX`), Apple clang, gcc/clang/tcc Linux + selftest | ✅ | ✅ | Vert partout |
| `binaries.yml` | Binaire statique `extractor.exe` (MSVC `/MT`, CRT statique) et `extractor-macos` (universal x86_64 + arm64), selftest + PROVENANCE + sha256 | ✅ | ✅ | Vert (le job `linux-musl` est rouge, voir §5) |
| `runtime.yml` | `pycoffer runtime -p windows\|macos` préparé **sur le runner natif** : runtime CPython embarqué + `pycoffer.pyz` + roundtrip complet d'un coffer survival (generate → add → ls → extract) | ✅ | ✅ | Vert |

C'est exactement le chemin qui compte pour la promesse « la clé se restaure
sous Windows/macOS sans rien installer » (SURVIVAL_KEY.md, D1/D6/D8). Si tu ne
touches pas à `pycoffer/plugins/survival.py`, `pycoffer/runtime.py` et à
l'extracteur, ces plateformes restent couvertes automatiquement.

Côté code, les adaptations nécessaires existent déjà et sont correctement
isolées :

- chemins des profils navigateurs pour `nt` et `Darwin` (voir §7 : l'audit
détaillé des plugins par OS) ;
- `fsync` de répertoire impossible sous Windows (`pycoffer/__init__.py:819`) ;
- signaux : `SIGHUP` n'existe pas sous Windows, c'est géré par
  `getattr(signal, name, None)` (`pycoffer/__init__.py:388`) ;
- détection FAT/exFAT sur les trois OS (`/proc/mounts`, `mount` macOS,
  `GetVolumeInformationW` Windows — `pycoffer/plugins/survival.py:183`) ;
- refus de préparer un runtime d'une autre plateforme que l'hôte
  (`pycoffer/runtime.py`).

## 2. Ce qui n'est prouvé QUE sur Linux

- **La suite de tests complète** : CircleCI (Python 3.9 → 3.12, lint, bandit,
  codecov, job `survival` avec drill complet) tourne dans des conteneurs
  `cimg/python` — Linux uniquement. Les workflows GitHub Actions
  `tests-windows.yml` et `tests-macos.yml` (un par OS, un badge dynamique
  chacun) font tourner un **sous-ensemble cœur** (coffers, contrats survival,
  layer 2) sur les runners natifs `windows-latest` et `macos-latest`
  (macOS sur ses deux architectures, gratuits pour un dépôt public) ; les
  tests POSIX-only (geteuid, /proc, SIGHUP, assert mode 600) restent
  réservés à Linux. Les runners Windows/macOS ne prouvent donc que ce chemin
  cœur + le chemin survival (runtime + pyz + roundtrip).
- **Les plugins navigateurs** : les branches Windows (`APPDATA`,
  `LOCALAPPDATA`) et macOS (`~/Library/Application Support`) ne sont jamais
  exécutées par les tests ; elles peuvent donc casser sans le savoir.
- **fido2[pcsc]** : dépend de `libpcsclite-dev` (paquet apt installé dans
  CircleCI). Non testé hors Linux, et absent des wheels embarquées dans les
  runtimes (`pycoffer/runtime.py`, liste `WHEELS`).
- **pyperclip** : nécessite `xclip` sous Linux (installé en CI) ; natif sous
  Windows/macOS mais non testé (`pycoffer/plugins/password_cli.py:92`).
- **Le Makefile** (`venv`, `venv_nuitka`) suppose des dépôts siblings
  `../CofferFile`, `../NaclFile`, etc. : c'est le workflow de développement
  Linux, rien ne prétend le contraire.

## 3. Limitations connues et documentées

- **Pas de nettoyage des orphelins sous Windows** : `clean_orphans` retourne 0
  sans `fcntl` (audit P-11 dans `AUDITS.md`, documenté). Impact faible.
- **Droits de la config non vérifiés hors POSIX** : `_check_private` retourne
  immédiatement si `os.name != 'posix'` (`pycoffer/config.py:57`). Sous
  Windows, personne ne vérifie que le fichier de configuration (qui contient
  les clés en clair) n'est pas lisible par d'autres utilisateurs ; sous macOS
  la vérification POSIX s'applique normalement.
- **Verrouillage** : le lock de répertoire (anti-orphelins) repose sur
  `fcntl.flock`, indisponible sous Windows ; le fallback `filelock` prend le
  relais pour le coffer lui-même.
- **Système de fichiers de la clé** : FAT32 plafonne à 4 GiB et NTFS est
  read-only sous macOS → exFAT obligatoire, contrôle fail-closed implémenté
  sur les trois OS (L7 de SURVIVAL_KEY.md).

## 4. Trous de couverture à connaître

- **`RUNTIMES` couvre désormais deux machines par OS** (`pycoffer/runtime.py`) :
  `x86_64` et `aarch64` pour linux, windows et macos (ARM64 Windows, ARM64
  Linux et Mac Intel inclus). L'asset suit la machine de l'hôte
  (`-m/--machine` pour forcer) et le runtime d'une machine étrangère refuse
  de se construire (son interpréteur ne peut pas tourner ici) — un runtime
  Mac Intel ne peut donc être préparé que sur un Mac Intel. Le répertoire
  garde le nom historique `runtime-<os>` pour la machine par défaut (x86_64
  pour linux/windows, aarch64 pour macos), les autres sont
  `runtime-<os>-<machine>`. Pas de musl statique pour l'instant (D1 de
  SURVIVAL_KEY.md le mentionne) ; testé sur CircleCI par le job
  `runtime-arm64` (runner ARM natif) et sur GitHub Actions par le job
  `assets` de `runtime.yml` (résolution des 6 combos dans la release
  épinglée).
- **Nuitka / `pycoffer_static.bin`** : build Linux uniquement, binaire lié à
  la libc, rétrogradé « confort optionnel » (L2 de SURVIVAL_KEY.md). Rien à
  faire.
- **La suite de tests n'est pas portable telle quelle** : `os.geteuid()` est
  évalué au paramétrage de `tests/test_robustness.py:176` (AttributeError sous
  Windows), `/proc/<pid>/status` est lu dans `tests/test_security.py:809`
  (Linux only). La suite ne tournerait donc pas telle quelle sous Windows sans
  des `skipif`.
- **La documentation ne mentionne ni Windows ni macOS** (rien dans
  `docs/usage/` ni `docs/dev/`, exemples Linux seulement dans
  `rescue.rst`), alors que `pyproject.toml` déclare `Operating System ::
  OS Independent` — un peu optimiste au vu de ce qui précède.

## 5. État de la CI au moment du rapport

| Workflow | Dernier run sur `main` | Note |
|---|---|---|
| `extractor` | ✅ succès | Linux, macOS, Windows |
| `runtime` | ✅ succès | macOS (arm64), Windows (x86_64) |
| `binaries` | ❌ échec | Job `linux-musl` : `curl: (28) Failed to connect to musl.cc port 443` — musl.cc était injoignable. Les jobs `windows-static-crt` et `macos-universal` passent. Rien à voir avec Windows/macOS. |
| CircleCI (tests complets) | Linux uniquement | Hors périmètre de ce rapport |

## 6. Recommandations (du point de vue « je ne m'occupe pas de Windows/macOS »)

1. **Réparer le job `linux-musl`** : c'est le seul rouge, c'est de la
   plateforme Linux et ça bloque les artifacts de release (`release-artifacts`
   dépend des trois jobs). Musl.cc est notoirement instable : basculer sur un
   miroir, un `zig cc -target x86_64-linux-musl`, ou `musl-cross-make`.
2. ✅ **Fait** : un job `pytest` cœur tourne désormais sur `windows-latest` et
   `macos-latest` (workflows `tests-windows.yml` / `tests-macos.yml`, un
   badge dynamique par OS), sans fcntl/geteuid/proc ; le coût de maintenance
   reste nul tant que les tests non portables restent hors du sous-ensemble.
3. **Marquer les tests non portables** avec
   `@pytest.mark.skipif(os.name == 'nt', ...)` (ou un marker `posix_only`
   déclaré dans `conftest.py`) pour que la suite soit prête si un jour elle
   tourne ailleurs.
4. ✅ **Fait** : `RUNTIMES` couvre `x86_64` et `aarch64` pour chaque OS, et
   `runtime.yml` prouve désormais `runtime-windows-aarch64` sur le runner
   gratuit `windows-11-arm` et `runtime-macos-x86_64` sur le label gratuit
   `macos-15-intel` (dernière image Intel : retrait prévu vers août 2027,
   basculer alors sur Rosetta depuis les runners ARM).
5. ✅ **Fait** : la matrice réelle de support est dans le README (badges
   dynamiques par OS : CircleCI pour la suite complète Linux,
   `tests-windows`/`tests-macos` pour le sous-ensemble cœur,
   `runtime`/`extractor`/`binaries` pour le chemin survival) avec un renvoi
   vers ce rapport.

## 7. Plugins navigateurs et messagerie : audit des 3 OS (2026-12-13)

### 7.1 Plugins existants : les 3 OS étaient déjà couverts

Les 4 plugins existants déclarent déjà les bons chemins pour les 3 OS
(vérifiés contre les documentations officielles des produits) :

| Plugin | Windows | macOS | Linux |
|---|---|---|---|
| `chrome` | `%LOCALAPPDATA%\Google\Chrome\User Data` | `~/Library/Application Support/Google/Chrome` | `~/.config/google-chrome` |
| `opera` | `%APPDATA%\Opera Software\Opera Stable` | `~/Library/Application Support/com.operasoftware.Opera` | `~/.config/opera` |
| `firefox` | `%APPDATA%\Mozilla\Firefox` | `~/Library/Application Support/Firefox` | `~/.mozilla/firefox` |
| `thunderbird` | `%APPDATA%\Thunderbird` | `~/Library/Thunderbird` | `~/.thunderbird` |

Le code d'analyse (sqlite3, json, csv) est de la stdlib pure : il se comporte
pareil partout. Le vrai facteur limitant n'est donc **pas** le code Python :

- **Windows** : les bases sqlite (`Web Data`, `History`, ...) sont verrouillées
  tant que le navigateur tourne (copier le profil avant l'import) ; pas de
  `fcntl` donc pas de nettoyage des répertoires clear orphelins (P-11, déjà
  documenté au §3) ;
- **macOS** : le TCC (transparency, consent and control) peut refuser la
  lecture de certains répertoires au terminal (Full Disk Access à donner une
  fois) ;
- **Linux** : rien de particulier.

### 7.2 Nouveaux plugins (cette session)

Tous partagent les importeurs Chromium (`ChromiumBrowser`, profils
Default/Profile N) ou les importeurs mail mbox déjà éprouvés par Thunderbird :

| Plugin | Famille | Windows | macOS | Linux | Catégories |
|---|---|---|---|---|---|
| `edge` | Chromium | oui | oui | oui | bookmarks, passwords, addresses, autofill, history, search, preferences, extensions |
| `brave` | Chromium | oui | oui | oui | idem edge |
| `vivaldi` | Chromium | oui | oui | oui | idem edge |
| `chromium` | Chromium | oui | oui | oui | idem edge |
| `safari` | Apple | non (fini en 2012) | oui | non | bookmarks, history |
| `applemail` | Apple | non | oui | non | mail (boîtes mbox locales + caches IMAP) |
| `evolution` | GNOME | non | non | oui | mail (dossiers mbox) |

Limites assumées, documentées dans les docstrings :

- `safari` : les mots de passe sont dans le trousseau système (aucun export
  possible), l'auto-remplissage est dans des conteneurs protégés (TCC) ; la
  lecture de `~/Library/Safari` demande le Full Disk Access ;
- `applemail` : les boîtes locales `.mbox` sont importées telles quelles et
  les caches IMAP (messages `.eml` individuels dans `<name>.mbox/Data/Messages`)
  sont reconstruits en une entrée mbox par boîte ; les réglages de comptes
  restent dans le trousseau ; Full Disk Access requis ;
- `evolution` : les carnets d'adresses et calendriers appartiennent à
  Evolution Data Server, dont les formats disque changent selon les versions.

### 7.3 Clients non couverts (volontairement)

- **Microsoft Outlook** : le courrier est dans des fichiers PST/OST
  propriétaires (parser lourd, aucune raison d'ajouter une dépendance) ;
- **KMail** : les données passent par Akonadi (serveur + base MySQL) ;
- **Mutt/Neomutt** : maildir (un fichier par message), incompatible avec
  l'importeur mbox ; possible un jour si besoin.

### 7.4 Preuve en CI

Les tests des plugins (nouveaux et existants) construisent des profils
factices avec la seule stdlib et simulent la plateforme (`os.name`,
`os.uname`) : ils tournent à l'identique partout. Ils sont exécutés par les
workflows `tests-windows` et `tests-macos` en plus de la suite CircleCI : les
chemins des 3 OS sont donc **prouvés à chaque push**.

## 8. Steam et environnement dev (2026-12-13)

Deux nouveaux plugins hors navigateurs, avec les mêmes mécanismes que les
autres (manifeste JSON lisible dans le coffre, version du client, commande
`restore` — voir FORMAT.md).

### 8.1 `steam`

La donnée précieuse de Steam est minuscule : les fichiers `.vdf` de
configuration et les jetons d'authentification `ssfn*`. Les jeux
(`steamapps`) et les saves couvertes par Steam Cloud ne sont **pas** importés
(volontairement).

| Catégorie | Contenu | Linux | Windows | macOS |
|---|---|---|---|---|
| `config` | `config/*.vdf` + `libraryfolders.vdf` (texte) | oui | oui | oui |
| `ssfn` | jetons `ssfn*` de la racine Steam | oui | oui | oui |
| `userdata` | `userdata/<id>/**/*.vdf` | oui | oui | oui |

Chemins : `~/.local/share/Steam` (ou `~/.steam/steam`),
`%PROGRAMFILES(X86)%\Steam`, `~/Library/Application Support/Steam`. Steam
peut être installé ailleurs : passer le répertoire avec `--profile`. Version
détectée depuis `package/steam_client_*.manifest` (best effort). Les
contenus `.vdf` sont du texte : ils sont dans le manifeste JSON ; les jetons
`ssfn` (binaires) n'y sont pas.

### 8.2 `dev`

L'environnement de développement : les fichiers qui prennent des heures à
reconstruire. Les entrées sont nommées par leur chemin relatif au home et la
restauration les réécrit à la même place (modes inclus, jamais
d'écrasement).

| Catégorie | Contenu | Linux | Windows | macOS |
|---|---|---|---|---|
| `ssh` | `~/.ssh` (clés, config, known_hosts) | oui | oui | oui |
| `gpg` | `~/.gnupg` (sockets et verrous exclus) | oui | oui | oui |
| `tokens` | `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config/gh`, `~/.config/pip`, `~/.git-credentials` | oui | oui | oui |
| `git` | `~/.gitconfig`, `~/.config/git` | oui | oui | oui |
| `vscode` | `settings.json`, `keybindings.json`, `snippets`, `extensions.json` | `~/.config/Code/User` | `%APPDATA%\Code\User` | `~/Library/Application Support/Code/User` |

Limites documentées : les clés privées et les tokens sont le contenu des
entrées (chiffrés dans le coffre, jamais dans le manifeste JSON) ; les
chemins VS Code de la plateforme source sont conservés tels quels (restaurer
sur un autre OS les écrit au même endroit relatif — sans conséquence, à
déplacer à la main si besoin).

### 8.3 Non couverts (volontairement)

- le trousseau macOS, DPAPI Windows, KWallet : chiffrés par des clés système ;
- le registre Windows brut (`NTUSER.DAT`) : préférer un export `.reg` texte ;
- les clients de jeux (GOG, Epic, Battle.net) : licences liées aux comptes,
  configs minuscules — possible un jour sur le même modèle que `steam`.

## Conclusion

En tant que développeur Linux-only, tu es **déjà bien couvert** : le chemin
critique multi-OS (clé de survie : extracteur, runtimes, pyz, drill) est
prouvé automatiquement par des runners natifs à chaque push sur `main`, et les
adaptations Windows/macOS du code noyau existent et sont isolées. Les plugins
navigateurs et messagerie (11 produits à présent) sont audités par OS (§7) et
leurs tests tournent désormais sur les 3 OS. Les angles morts réels restants
sont la suite de tests complète (Linux only, par choix : tests POSIX-only) et
les runtimes portables (un seul asset/OS). Aucune
urgence côté Windows/macOS ; le seul feu rouge actuel est l'infrastructure
musl.cc du job `binaries` Linux.
