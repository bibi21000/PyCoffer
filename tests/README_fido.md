# FIDO2 test kit — pycoffer

Évalue les capacités d'un **émulateur logiciel** et de **clés FIDO2 réelles**
(YubiKey, ExcelSecu, ePass, ...) avec la même série de tests, orientée hmac-secret
(extension utilisée par le plugin `pycoffer.plugins.fido`).

## Installation

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## 1. Sonde de capacités (aucun touch nécessaire)

```bash
python probe_capabilities.py                # matrice d'infos CTAP2 de toutes les clés
python probe_capabilities.py --hmac-test    # + round-trip hmac-secret (touch requis)
python probe_capabilities.py --json matrix.json
```

Champs testés : versions CTAP, extensions (`hmac-secret`, `credProtect`, ...),
options (`rk`, `uv`, `clientPin`, `credentialMgmt`), protocoles PIN, limites
(max_creds_in_list, max_cred_id_length), AAGUID, firmware. `--hmac-test` fait une
vraie inscription hmacCreateSecret : utile pour détecter les clés qui annoncent
l'extension mais la refusent à l'usage.

## 2. Suite de tests

```bash
pytest -v                                   # émulateur logiciel (aucun matériel)
pytest -v --backend=device                  # clés réelles (touch à chaque dérivation)
pytest -v --backend=device --fido-origin=mon-rp-id
```

| Fichier | Rôle |
|---|---|
| `test_emulator.py` | Valide l'émulateur lui-même (sémantique HMAC-SHA256 exacte, unicité des cred IDs, refus sans extension, user presence) |
| `test_capabilities.py` | Sémantique identique attendue émulateur **et** clés réelles : inscription, dérivation déterministe, double salt, isolation RP, credential inconnu, exclusion |
| `test_pycoffer_plugin.py` | Intégration du plugin `pycoffer` : `generate_config` / `register` / `derive` / `authorize` / `check` |

## 3. Émulateur

`soft_authenticator.py` est un authentificateur CTAP2 logiciel **en mémoire** :
`make_credential` (hmacCreateSecret), `get_assertion` (hmacGetSecret salt1/salt2),
exclusion de credentials, isolation par RP, PIN simulé, échec de user presence
injectionnable. Sémantique conforme à la spec : `output = HMAC-SHA256(credRandom, salt)`.

Limites assumées : pas de crypto ES256 réelle, pas d'attestation, pas de transport
HID/USB — il émule l'API consommée par pycoffer (`Fido2Client`), pas le bus USB.
Pour un émulateur au niveau bus (visible par Chrome/libfido2), voir
`swpasskey` (UHID Linux/macOS) ou les virtual authenticators Chrome (CDP),
qui ne supportent toutefois pas tous hmac-secret.

## 4. Compatibilité python-fido2 — ⚠️ finding important

Le plugin fido de pycoffer est **incompatible avec toutes les versions publiées**
de `python-fido2` (testé 0.8.1 → 2.3.0, voir `test_fido2_compat.py`) :

1. `Fido2Client(..., extensions=[...])` : le kwarg s'appelle `extension_types=`
   en 0.9/1.x, et 2.x supprime `origin=` (remplacé par `client_data_collector`).
2. `HmacSecretExtension(allow_hmac_secret=True)` : aucune version publiée n'accepte
   ce kwarg (`HmacSecretExtension()` sans argument).
3. `derive_from_device` passe `rp_id=rp_id.encode()` (bytes) à
   `PublicKeyCredentialRequestOptions` : fido2 ≤ 1.1.x convertit silencieusement
   en chaîne littérale `"b'...'"` → le hash RP ne correspond jamais →
   `ValueError: Can't find valid credential` même avec une vraie clé compatible.

Correctifs à porter dans `pycoffer/plugins/fido.py` :

```python
client = Fido2Client(device, origin, user_interaction=interaction,
                     extension_types=[HmacSecretExtension])   # et pas extensions=
...
client.get_assertion(options=PublicKeyCredentialRequestOptions(
    rp_id=rp_id, ...))                                        # et pas rp_id.encode()
```

L'émulateur (`soft_authenticator.py`) compense le point 3 via `_rp_str()` afin de
pouvoir valider la logique pycoffer indépendamment de ce bug.

## 5. Notes sécurité pour les tests réels

- `--hmac-test` et les tests de dérivation créent de **vrais credentials** sur vos
  clés (non-résidents : ils n'occupent pas les slots passkeys, mais ils
  s'accumulent). Utilisez la credential management de la clé pour purger
  (`list_rps` de pycoffer ou `ykman fido credentials`).
- Un PIN configuré sur la clé déclenchera des `skip` : les tests n'utilisent pas
  de PIN par défaut.
- Ne branchez jamais une clé contenant des credentials de production pendant les
  tests d'inscription (risque d'écraser/ajouter des credentials).
