# Outil ESign perso (Nacer)

Petite app Node sans dépendance qui orchestre ../run.sh (plumesign) pour regénérer
cert.p12 (sans mot de passe, 3DES/SHA1) + profile.mobileprovision, avec le compte Apple de ton choix.

## Lancer / relancer
    /workspace/applecert/web/start.sh
Affiche le lien complet (URL du tunnel + ?k=CODE). Le tunnel trycloudflare change d'URL à chaque relance.

## Fonctionnement
1. Apple ID + mot de passe + UDID + Bundle ID -> « Se connecter ».
   Si l'Apple ID n'a pas de session enregistrée dans ../data (ou « Forcer une nouvelle connexion »), ../data est effacé avant.
2. Code 2FA (6 chiffres) ou « Recevoir par SMS » : écrit dans ../2fa.txt puis supprimé.
3. Bouton de téléchargement : esign-certificat.zip (cert.p12 sans mot de passe + profile.mobileprovision) + date d'expiration (7 jours).

## Sécurité
- Écoute uniquement sur 127.0.0.1:8787 ; accès public seulement via le tunnel.
- Code d'accès : token.txt (aléatoire, 192 bits). ?k=CODE ou page de login -> cookie HttpOnly. Sinon 401.
- Le mot de passe Apple n'est passé qu'en variable d'environnement au process run.sh, jamais en argument,
  jamais écrit sur disque ni journalisé (masqué dans la sortie au cas où).
- Pour changer le code d'accès : supprimer token.txt puis relancer start.sh.

## Fichiers
server.js, index.html, login.html, start.sh, token.txt (secret), bin/cloudflared, logs/ (server.log, tunnel.log, url.txt).

## UDID automatique
Bouton « Récupérer mon UDID automatiquement » : sert /udid/profile.mobileconfig (profil « Profile Service », non signé -> iOS affiche « Non signé », normal).
L'iPhone renvoie un plist (clair ou PKCS7) à /udid/callback?n=NONCE (nonce à usage unique, 15 min) ; l'UDID est gardé en mémoire et rempli par /api/status.
URL publique : variable PUBLIC_URL, sinon en-tête X-Forwarded-Host/Host (toujours en https).
