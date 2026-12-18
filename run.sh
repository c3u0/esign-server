#!/usr/bin/env bash
# run.sh — génère out/cert.p12 (+ out/p12-password.txt) et out/profile.mobileprovision
# avec plumesign (connexion Apple ID, 2FA lue dans ./2fa.txt) puis bin/esign-export.
# Entrées (variables d'environnement fournies par web/server.js) :
#   APPLE_ID, APPLE_PASSWORD, UDID, BUNDLE_ID, ALLOW_REVOKE=1 (optionnel)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN="$ROOT/bin/plumesign"
EXPORT="$ROOT/bin/esign-export"
DATA="$ROOT/data"
OUT="$ROOT/out"
TFA="$ROOT/2fa.txt"
export XDG_CONFIG_HOME="$DATA"
export RUST_LOG="${RUST_LOG:-info}"
export LANG="${LANG:-C.UTF-8}"
mkdir -p "$DATA" "$OUT"
chmod 700 "$DATA" 2>/dev/null || true

: "${APPLE_ID:?APPLE_ID manquant}"; : "${UDID:?UDID manquant}"; : "${BUNDLE_ID:?BUNDLE_ID manquant}"

rm -f "$OUT/cert.p12" "$OUT/cert-final.p12" "$OUT/profile.mobileprovision"

known=0
if "$BIN" account list 2>/dev/null | grep -qiF -- "$APPLE_ID"; then known=1; fi

login() {
  : "${APPLE_PASSWORD:?APPLE_PASSWORD manquant}"
  rm -f "$TFA"
  local logf fifo pid announced=0 last=""
  logf="$(mktemp "$DATA/.login-log.XXXXXX")"
  fifo="$(mktemp -u "$DATA/.login-fifo.XXXXXX")"
  mkfifo -m 600 "$fifo"
  # stdout+stderr vers le journal ET vers notre sortie (le serveur lit les deux)
  "$BIN" account login -u "$APPLE_ID" < "$fifo" > >(tee -a "$logf") 2>&1 &
  pid=$!
  exec 3> "$fifo"          # garde le tube ouvert (pas d'EOF côté plumesign)
  printf '%s\n' "$APPLE_PASSWORD" >&3
  unset APPLE_PASSWORD
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$announced" = 0 ] && grep -qiE 'Enter .*2FA code|code sent' "$logf"; then
      echo "Waiting for 2FA code"; announced=1
    fi
    if [ -s "$TFA" ]; then
      local code; code="$(head -n1 "$TFA" | tr -d '\r\n' | tr 'A-Z' 'a-z')"
      rm -f "$TFA"
      if [ -n "$code" ]; then printf '%s\n' "$code" >&3; announced=0; fi
    fi
    sleep 0.5
  done
  wait "$pid"; local rc=$?
  exec 3>&-
  rm -f "$fifo" "$logf" "$TFA"
  return $rc
}

if [ "$known" = 1 ]; then
  echo "Session déjà enregistrée pour ce compte Apple."
else
  echo "Connexion au compte Apple..."
  if ! login; then echo "Login failed"; exit 1; fi
fi

if "$EXPORT" "$UDID" "$BUNDLE_ID" "$OUT"; then
  :
else
  rc=$?
  if [ "$known" = 1 ]; then
    # session expirée ? on retente une connexion complète une fois
    echo "Session enregistrée inutilisable, nouvelle connexion..."
    rm -rf "$DATA/PlumeImpactor"
    if ! login; then echo "Login failed"; exit 1; fi
    "$EXPORT" "$UDID" "$BUNDLE_ID" "$OUT" || { echo "Export failed"; exit 1; }
  else
    echo "Export failed (code $rc)"; exit 1
  fi
fi

[ -s "$OUT/cert.p12" ] && [ -s "$OUT/profile.mobileprovision" ] || { echo "Fichiers de sortie manquants"; exit 1; }
echo "Done."
