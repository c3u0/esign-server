# esign-server

Backend ESign (Node.js + plumesign 2.7.3 + esign-export), empaqueté pour Docker / Render.com.

## Contenu
- `bin/plumesign`, `bin/esign-export` : binaires Linux x86-64 (nécessitent glibc >= 2.38)
- `run.sh` : génère `out/cert.p12` et `out/profile.mobileprovision`
- `web/` : serveur Node (`server.js`) et interface web

## Variables d'environnement
| Variable | Défaut | Rôle |
|---|---|---|
| `HOST` | `0.0.0.0` | interface d'écoute |
| `PORT` | `8787` (image : `10000`) | port d'écoute |
| `PUBLIC_ACCESS` | `1` | `0` pour réactiver la page de code d'accès |
| `PUBLIC_URL` | `https://esign-proxy.sarhan85.workers.dev` | URL publique utilisée dans les liens / profils UDID |
| `PYTHON` | venv local s'il existe, sinon `python3` | interpréteur pour `ipatool.py` (doit avoir `lief`) |

Santé : `GET /api/status` ou `HEAD /`.

## Docker
```
docker build -t esign-server .
docker run -p 10000:10000 -v esign-data:/app/data esign-server
```

## Render
New > Blueprint > choisir ce dépôt (`render.yaml`), ou New > Web Service > Docker.
Puis pointer la variable `ORIGIN_URL` du worker `esign-proxy` vers l'URL `https://esign-server-xxxx.onrender.com`.

Note : le disque de Render (offre gratuite) est éphémère ; `data/` (sessions Apple, certificats, IPA) est remis à zéro à chaque redéploiement.
