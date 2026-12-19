#!/usr/bin/env bash
# run.sh — génère cert.p12 (+ p12-password.txt) et profile.mobileprovision
# dans un répertoire isolé par session (DATA_DIR, OUT_DIR, TFA_FILE).
# Entrées (env fournies par web/server.js) :
#   APPLE_ID, APPLE_PASSWORD, UDID, BUNDLE_ID, ALLOW_REVOKE=1 (optionnel)
#   DATA_DIR, OUT_DIR, TFA_FILE (isolation multi-utilisateurs)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN="$ROOT/bin/plumesign"
EXPORT="$ROOT/bin/esign-export"
DATA="${DATA_DIR:-$ROOT/data}"
OUT="${OUT_DIR:-$ROOT/out}"
TFA="${TFA_FILE:-$ROOT/2fa.txt}"
export XDG_CONFIG_HOME="$DATA"
export RUST_LOG="${RUST_LOG:-info}"
export LANG="${LANG:-C.UTF-8}"
mkdir -p "$DATA" "$OUT"
chmod 700 "$DATA" "$OUT" 2>/dev/null || true

: "${APPLE_ID:?APPLE_ID manquant}"
: "${UDID:?UDID manquant}"
: "${BUNDLE_ID:?BUNDLE_ID manquant}"

rm -f "$OUT/cert.p12" "$OUT/cert-nopass.p12" "$OUT/cert-final.p12" "$OUT/profile.mobileprovision" "$OUT/esign-certificat.zip"

known=0
if "$BIN" account list </dev/null 2>/dev/null | grep -qiF -- "$APPLE_ID"; then
  known=1
fi

login() {
  : "${APPLE_PASSWORD:?APPLE_PASSWORD manquant}"
  rm -f "$TFA"
  local logf fifo pid seen_lines=0 waiting_2fa=0 cur_lines=0 new_chunk=""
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
    # Inspecte uniquement les NOUVELLES lignes du journal (évite tout double prompt 2FA)
    cur_lines="$(wc -l < "$logf" 2>/dev/null | tr -d ' ')"
    cur_lines="${cur_lines:-0}"
    if [ "$cur_lines" -gt "$seen_lines" ]; then
      new_chunk="$(tail -n +"$((seen_lines + 1))" "$logf" 2>/dev/null || true)"
      seen_lines="$cur_lines"
      if [ "$waiting_2fa" = 0 ] && printf '%s\n' "$new_chunk" | grep -qiE 'Enter .*2FA code|code sent|Enter the code'; then
        echo "Waiting for 2FA code"
        waiting_2fa=1
      fi
    fi

    if [ -s "$TFA" ]; then
      local code
      code="$(head -n1 "$TFA" | tr -d '\r\n' | tr 'A-Z' 'a-z')"
      rm -f "$TFA"
      if [ -n "$code" ]; then
        # Avance seen_lines avant l'envoi du code pour ne jamais relire l'ancien prompt
        cur_lines="$(wc -l < "$logf" 2>/dev/null | tr -d ' ')"
        seen_lines="${cur_lines:-$seen_lines}"
        printf '%s\n' "$code" >&3
        waiting_2fa=0
      fi
    fi
    sleep 0.35
  done

  wait "$pid"
  local rc=$?
  exec 3>&-
  rm -f "$fifo" "$logf" "$TFA"
  return $rc
}

if [ "$known" = 1 ]; then
  echo "Session déjà enregistrée pour ce compte Apple."
else
  echo "Connexion au compte Apple..."
  if ! login; then
    echo "Login failed"
    exit 1
  fi
fi

echo "Génération du certificat et du profil..."
if "$EXPORT" "$UDID" "$BUNDLE_ID" "$OUT" </dev/null; then
  :
else
  rc=$?
  if [ "$known" = 1 ]; then
    echo "Session enregistrée inutilisable, nouvelle connexion..."
    rm -rf "$DATA/PlumeImpactor"
    if ! login; then
      echo "Login failed"
      exit 1
    fi
    "$EXPORT" "$UDID" "$BUNDLE_ID" "$OUT" </dev/null || { echo "Export failed"; exit 1; }
  else
    echo "Export failed (code $rc)"
    exit 1
  fi
fi

[ -s "$OUT/cert.p12" ] && [ -s "$OUT/profile.mobileprovision" ] || { echo "Fichiers de sortie manquants"; exit 1; }
echo "Done."
