# Audit de sécurité — pycoffer

Périmètre : tout `pycoffer/` **sauf le module fido** (expérimental, non audité, non modifié).
Méthode : lecture du code, sondes exécutées sur le code réel (dépendances : cofferfile 1.0.1,
aesfile 1.0.0, naclfile 1.0.1, pyzstd 0.20), puis tests automatisés.
Modèle de menace : l'attaquant peut lire, copier et modifier le fichier de coffre et ses
sauvegardes **sans avoir les clés** ; un coffre reçu peut être hostile ; la machine est
partagée (autres utilisateurs, `/tmp`, logs).

Les tests `xfail(strict=True)` de `tests/test_security.py` décrivent chaque point ouvert :
ils deviendront rouges quand la protection sera ajoutée → retirer alors le marqueur.

## 1. Corrigé pendant l'audit

| Id | Constat | Correction |
|----|---------|-----------|
| C1 | **Perte de données** : si l'écriture échouait (disque plein, interruption), le coffre était tronqué à 0 octet (avec `close()` nettoyant le répertoire clair, plus rien de récupérable). | Écriture atomique : fichier temporaire `0600` dans le même dossier → `fsync` → `os.replace` → `fsync` du dossier. Le coffre précédent survit à tout échec. |
| C2 | `CofferStore` en mode `a`/`w` : `read`, `readlines`, `pickle_load`, `extract` plantaient (option de compression `CParameter` refusée en lecture par pyzstd ≥ 0.18). | Options de compression transmises uniquement en écriture. |
| C3 | Un nouveau coffre était créé en `0644`. | Créé en `0600` ; les droits d'un coffre existant sont conservés. |
| C4 | Sauvegarde (`backup`) : fenêtre sans coffre entre le déplacement et l'écriture. | Lien dur de l'ancienne version, puis remplacement atomique. |

## 2. Points ouverts — par priorité

| Id | Gravité | Constat (vérifié) | Amélioration proposée |
|----|---------|-------------------|-----------------------|
| **S11** | **Haute** | `CofferMarket` ne chiffre que le **contenu** des fichiers. Le conteneur (zstd + tar) est lisible : noms, tailles, dates visibles, et un attaquant **sans clé peut supprimer ou échanger un fichier sans erreur** (démontré). | Chiffrer et authentifier le conteneur (comme Bank/Store), ou documenter clairement « métadonnées publiques, structure non authentifiée » et ne pas l'utiliser pour des données critiques. |
| **S4** | **Haute** | `pickle`/`dill` chargé sans restriction : un objet piégé dans `.plugins/passwd` exécute du code à l'ouverture du plugin (démontré). Exige l'écriture dans le coffre (clé), mais concerne un coffre partagé ou une clé compromise. | `Unpickler` restreint (liste blanche : types builtins, `datetime`, `pycoffer.*`) ou format JSON/msgpack pour les plugins. |
| **S1** | **Haute** | Après un crash (`kill -9`, coupure), le contenu **en clair** reste dans `/tmp/.coff_*` (démontré). | Dossier temporaire sur tmpfs (`/dev/shm`, `$XDG_RUNTIME_DIR`) par défaut ; nettoyage des `.coff_*` orphelins (PID dans le nom) à l'ouverture ; gestion de `SIGTERM`/`SIGINT` + `atexit`. |
| **S2** | Haute | Store et Null gardent les fichiers **en clair** (compressés seulement) dans le répertoire temporaire. Bank/Market les y gardent chiffrés (testé). | Utiliser le chiffrement par fichier de Bank partout, ou tmpfs + effacement ; ne pas présenter Store/Null comme « sûrs » face à un autre utilisateur root/forensic. |
| **S6** | Moyenne | Le fichier de config contient les clés en clair ; `Config.check_perms()` existe mais n'est **jamais appelé** (`chkmode` ignoré). | Appeler `check_perms` à l'ouverture (refus si ≠ `600`), créer la config en `0600`. Plus sûr encore : clés dans un trousseau (keyring) / variable d'environnement / dérivées d'un mot de passe. |
| **S8** | Moyenne | `--password` passé en ligne de commande (visible par `ps`, historique shell). | `prompt=True, hide_input=True`, ou lecture sur stdin ; `clip` : effacer le presse-papiers après un délai. |
| **S12** | Moyenne | Les fichiers extraits (déchiffrés) suivent l'umask (`0644`). | Créer en `0600` (et dossiers `0700`). |
| **S9** | Moyenne | `generate` affiche les clés sur stdout. | Option `--output` créant le fichier en `0600` (`os.open(..., 0o600)`). |
| **S10** | Moyenne | Une exception dans le bloc `with` écrit quand même le coffre (changements partiels committés). | Ne pas committer sur exception (ou option explicite), annoncer clairement la sémantique. |
| **S3** | Moyenne | Noms et tailles visibles dans le répertoire temporaire pour tous les types. | Noms opaques (hash/aléatoire) avec table d'index chiffrée. |
| **S5** | Basse | Noms de fichiers dans les logs DEBUG. | Masquer/hasher les noms dans les logs ; ne jamais logger de `CofferInfo` en clair. |
| **S7** | Basse | `allow_legacy` des dépendances non exposé : un coffre ancien (sans protection contre suppression/réordonnancement de blocs) est accepté silencieusement. | Option `allow_legacy=False` (par défaut sur les nouveaux coffres) + commande de réécriture au format courant (`read_format_info`). |

## 3. Points vérifiés et sains

- Intégrité de Bank/Store : troncature, suppression, duplication, échange de blocs (même d'un autre
  coffre avec les mêmes clés), rétrogradation de version, bit-flips, en-têtes forgés : tout est refusé,
  sans fuite de répertoire clair ni de verrou.
- Conteneur hostile (clé valide, contenu malveillant) : `..`, chemins absolus, liens symboliques,
  périphériques, bits setuid sont neutralisés (filtre `data` de tarfile) ; l'API refuse les noms sortant du coffre
  (y compris via un lien symbolique placé dans le dossier clair).
- Aucune clé ni mot de passe dans `repr`, messages d'erreur ou logs ; mauvaise clé / clé de mauvaise taille refusées sans jamais écrire en clair.
- Dossier temporaire `0700`, supprimé après `close`, exception, `KeyboardInterrupt`, mauvaise clé.
- Verrou : un second écrivain est bloqué ; le verrou d'un processus mort ne bloque rien.

## 4. Limites connues (hors correctif simple)

- **Retour arrière (rollback)** : un attaquant peut remplacer le coffre par une ancienne version valide ; non détectable sans compteur/horodatage authentifié externe.
- Les clés restent en mémoire Python (pas de `mlock`, pas de mise à zéro garantie) ; swap et core dumps peuvent les exposer.
- Pas de limite sur la taille décompressée (bombe de compression) à l'ouverture d'un coffre.
- L'effacement de fichiers (`shred`) n'est pas fiable sur SSD/journalisé : préférer tmpfs (S1).
- Le fichier `.lock` est supprimé à la fermeture : sous POSIX, un processus en attente peut alors verrouiller un autre inode. À remplacer par un verrou persistant.
