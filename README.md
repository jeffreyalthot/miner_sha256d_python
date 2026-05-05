# miner_sha256d_python

Mineur Bitcoin SHA256d asynchrone (Python) orienté Stratum V2.

## Installation

```bash
python -m venv .venv
source .venv/bin/activate
pip install aiohttp
```

## Exécution

```bash
python miner_sv2.py --host pool.example.com --port 3336 --user wallet.worker01 --password x --worker rig01 --workers 4 --api-port 8080
```

## API HTTP

- `GET /metrics` : hashrate, shares soumises/acceptées/rejetées
- `GET /state` : état interne complet
- `POST /stop` : arrêt propre du mineur

## Notes

- La sécurité de transport (Noise/TLS selon déploiement Stratum V2) dépend du pool ciblé.
- Le script implémente l’architecture protocolaire SV2 (Common/Mining/JD/TD) côté client et la boucle de minage SHA256d avec `asyncio` + supervision `aiohttp`.
