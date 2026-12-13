# Le format des données dans le coffre (lisible en 2075)

Question : « sous quel format stockes-tu les données dans le coffre ?
idéalement celles-ci devraient pouvoir être lues par un humain en 2075 ».

Réponse courte : le coffre est un conteneur **tar + zstd + chiffrement** (AES
ou NaCl) — un format standard, documenté et décodable par les outils fournis
(`extractor` C autonome, `pycoffer extract`). À l'intérieur, chaque plugin
navigateur/messagerie stocke désormais **deux** fichiers :

| Fichier dans le coffre | Format | Lisible en 2075 par |
|---|---|---|
| `.plugins/<plugin>` | pickle restreint (index + données) | pycoffer (python) |
| `.plugins/<plugin>.json` | **JSON brut, indenté, UTF-8** | n'importe quel humain ou outil |

## 1. Le manifeste JSON

Chaque plugin de la famille navigateurs/messagerie écrit, à chaque
modification de son store, un manifeste JSON lisible :
`.plugins/chrome.json`, `.plugins/firefox.json`, `.plugins/applemail.json`,
etc. Il décrit **toutes** les entrées (catégorie, nom, dates, données) sans
les valeurs sensibles ni volumineuses (`password`, `content`) :

```json
{
  "entries": [
    {
      "category": "bookmarks",
      "ctime": "2026-12-13T14:09:21",
      "data": {"folder": "Bookmarks bar", "url": "https://www.example.com/"},
      "mtime": "2026-12-13T14:09:21",
      "name": "Example",
      "owner": null
    }
  ],
  "format": 1,
  "plugin": "chrome"
}
```

Les données elles-mêmes sont, dès l'import, des **formats standards** :
bookmarks/données sqlite converties en dictionnaires, mbox (texte brut),
JSON (Preferences, extensions), CSV (mots de passe exportés). Le manifeste
donne la carte ; `pycoffer <plugin> restore` (voir §3) remet les données à
plat dans des fichiers que n'importe quel navigateur de 2075 saura importer.

Les mots de passe restent chiffrés dans le coffre (pickle) et ne figurent
jamais dans le manifeste ni dans `getmembers`.

## 2. La version du navigateur ou du client de messagerie

Chaque import détecte la version du client et la stocke avec les entrées
(`source_version` dans les données, visible dans `pycoffer <plugin> show` et
dans le manifeste) :

| Client | Source de la version |
|---|---|
| Chrome, Edge, Brave, Vivaldi, Chromium | fichier `Last Version` du répertoire utilisateur |
| Firefox, Thunderbird | `LastVersion=` de `compatibility.ini` du profil |
| Apple Mail | `ProductVersion` de macOS (`SystemVersion.plist`) |
| Opera, Safari, Evolution | non détectée (aucun fichier fiable) : pas de champ |

Exemple : `source_version: Chrome 120.0.6099.129`. En 2075, le manifeste dit
quel client (et quelle version) a produit chaque donnée.

## 3. Restaurer dans un profil utilisateur différent

Nouvelle commande `restore` (disponible sur tous les plugins
navigateurs/messagerie) :

```
pycoffer chrome restore --category bookmarks --to ~/restauration
pycoffer chrome restore --category passwords --to ~/restauration
pycoffer applemail restore --category mail --to /Users/autre/Mail --into-profile
```

Sans `--into-profile`, les fichiers sont écrits dans un répertoire, dans des
formats qu'un client importe nativement :

| Catégorie | Fichier écrit | Importable par |
|---|---|---|
| bookmarks | `bookmarks.html` (format Netscape) | tous les navigateurs |
| passwords | `passwords.csv` (format Chromium, chmod 600) | Chrome, Firefox, Edge... |
| mail | `<dossier>.mbox` | Thunderbird, Evolution, Apple Mail, mutt... |
| history, autofill, addresses, search, extensions, preferences, ... | `<categorie>.json` | humain et outils |

Avec `--into-profile`, la cible est le profil d'un **autre** utilisateur et
les fichiers natifs du client sont écrits directement, **uniquement s'ils
n'existent pas déjà** (jamais d'écrasement) :

| Client | Écrit dans le profil |
|---|---|
| famille Chromium | `Bookmarks` (JSON), `Preferences` (JSON) |
| Firefox | `prefs.js` |
| Thunderbird | `Mail/Local Folders/<dossier>` (+ `.sbd/` pour l'imbrication) |
| Evolution | `mail/local/<dossier>` (+ `.sbd/`) |
| Apple Mail | `<chemin>/<dossier>.mbox/mbox` |

Le `bookmarks.html`, le `passwords.csv` et les `.mbox` restent écrits à côté
comme alternative universelle. Les mots de passe ne sont jamais écrits dans
un profil (ils sont chiffrés par les clés du système) : le CSV est le seul
chemin d'import.
