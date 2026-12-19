#!/usr/bin/env bash
# run.sh — génère cert.p12 (+ p12-password.txt) et profile.mobileprovision
# dans un répertoire isolé par session (DATA_DIR, OUT_DIR, TFA_FILE).
# Entrées (env fournies par web/server.js) :
#   APPLE_ID, APPLE_PASSWORD, UDID, BUNDLE_ID, ALLOW_REVOKE=1 (optionnel)
#   DATA_DIR, OUT_DIR, TFA_FILE (isolation multi-utilisateurs)
#   ANISETTE_SERVERS, ANISETTE_CACHE_DIR (pool Anisette v3 + cache state.plist sans compte)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
BIN="$ROOT/bin/plumesign"
EXPORT="$ROOT/bin/esign-export"
DATA="${DATA_DIR:-$ROOT/data}"
OUT="${OUT_DIR:-$ROOT/out}"
TFA="${TFA_FILE:-$ROOT/2fa.txt}"
CACHE="${ANISETTE_CACHE_DIR:-$ROOT/cache/anisette}"
DEFAULT_SERVERS="https://anisette.lillq.me,https://ani.xu30.top,https://ani.idevicehacked.com,https://anisette.wedotstud.io,https://ani.sidestore.io,https://mac-ani.jkcoxson.com"
SERVERS_CSV="${ANISETTE_SERVERS:-$DEFAULT_SERVERS}"

export XDG_CONFIG_HOME="$DATA"
export RUST_LOG="${RUST_LOG:-info}"
export LANG="${LANG:-C.UTF-8}"
mkdir -p "$DATA/PlumeImpactor" "$OUT" "$CACHE"
chmod 700 "$DATA" "$DATA/PlumeImpactor" "$OUT" 2>/dev/null || true

: "${APPLE_ID:?APPLE_ID manquant}"
: "${UDID:?UDID manquant}"
: "${BUNDLE_ID:?BUNDLE_ID manquant}"

rm -f "$OUT/cert.p12" "$OUT/cert-nopass.p12" "$OUT/cert-final.p12" "$OUT/p12-password.txt" "$OUT/mot-de-passe.txt" "$OUT/profile.mobileprovision" "$OUT/esign-certificat.zip"

server_hash() {
  printf '%s' "$1" | sed 's:/*$::' | sha256sum | cut -c1-12
}

# Copie UNIQUEMENT state.plist (données techniques machine Anisette, zéro compte Apple)
seed_anisette_state() {
  local srv="$1"
  local h src
  h="$(server_hash "$srv")"
  src="$CACHE/$h/state.plist"
  if [ -s "$src" ] && grep -q '<key>adi_pb</key>' "$src" 2>/dev/null; then
    cp "$src" "$DATA/PlumeImpactor/state.plist"
    chmod 600 "$DATA/PlumeImpactor/state.plist" 2>/dev/null || true
  fi
}

# Sauvegarde atomiquement UNIQUEMENT state.plist dans le cache partagé
cache_anisette_state() {
  local srv="$1"
  local h dst_dir dst tmp src
  src="$DATA/PlumeImpactor/state.plist"
  [ -s "$src" ] || return 0
  grep -q '<key>adi_pb</key>' "$src" 2>/dev/null || return 0
  h="$(server_hash "$srv")"
  dst_dir="$CACHE/$h"
  dst="$dst_dir/state.plist"
  [ -s "$dst" ] && return 0
  mkdir -p "$dst_dir" 2>/dev/null || return 0
  tmp="$dst.tmp.$$"
  cp "$src" "$tmp" 2>/dev/null && chmod 600 "$tmp" 2>/dev/null && mv -f "$tmp" "$dst" 2>/dev/null || rm -f "$tmp"
}

IFS=',' read -r -a SERVER_LIST <<< "$SERVERS_CSV"
ACTIVE_ANISETTE=""
if [ -s "$DATA/PlumeImpactor/.anisette_url" ]; then
  ACTIVE_ANISETTE="$(head -n1 "$DATA/PlumeImpactor/.anisette_url" | tr -d '\r\n')"
fi
if [ -z "$ACTIVE_ANISETTE" ] && [ "${#SERVER_LIST[@]}" -gt 0 ]; then
  ACTIVE_ANISETTE="${SERVER_LIST[0]}"
fi

known=0
if "$BIN" account list </dev/null 2>/dev/null | grep -qiF -- "$APPLE_ID"; then
  known=1
fi

login_once() {
  local srv="$1"
  local pw="$2"
  rm -f "$TFA"
  local logf fifo pid seen_lines=0 waiting_2fa=0 cur_lines=0 new_chunk=""
  logf="$(mktemp "$DATA/.login-log.XXXXXX")"
  fifo="$(mktemp -u "$DATA/.login-fifo.XXXXXX")"
  mkfifo -m 600 "$fifo"

  seed_anisette_state "$srv"
  export ANISETTE_URL="$srv"

  # stdout+stderr vers le journal ET vers notre sortie (le serveur lit les deux)
  "$BIN" account login -u "$APPLE_ID" < "$fifo" > >(tee -a "$logf") 2>&1 &
  pid=$!
  exec 3> "$fifo"          # garde le tube ouvert (pas d'EOF côté plumesign)
  printf '%s\n' "$pw" >&3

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
  local is_anisette_err=0
  if [ "$rc" -ne 0 ] && grep -qiE 'Anisette error|Provisioning socket|Anisette server error|502 Bad Gateway|503 Service|504 Gateway|timed out|Request Error|panicked|Aborted|Option::unwrap|missing ptm|missing spim' "$logf" 2>/dev/null; then
    is_anisette_err=1
  fi
  rm -f "$fifo" "$logf" "$TFA"

  if [ "$rc" -eq 0 ]; then
    ACTIVE_ANISETTE="$srv"
    printf '%s\n' "$srv" > "$DATA/PlumeImpactor/.anisette_url"
    cache_anisette_state "$srv"
    return 0
  fi
  if [ "$is_anisette_err" = 1 ]; then
    return 86
  fi
  return "$rc"
}

login() {
  if [ -z "${APPLE_PASSWORD:-}" ]; then
    echo "SESSION_EXPIRED_NO_PASSWORD: Ta session Apple enregistrée a expiré côté Apple. Entre ton mot de passe une fois pour la renouveler."
    return 2
  fi
  local pw="$APPLE_PASSWORD"
  local tried=0 max_tries=6 srv rc=1

  for srv in "${SERVER_LIST[@]}"; do
    srv="$(printf '%s' "$srv" | tr -d ' \r\n' | sed 's:/*$::')"
    [ -n "$srv" ] || continue
    tried=$((tried + 1))
    [ "$tried" -le "$max_tries" ] || break

    if [ "$tried" -gt 1 ]; then
      echo "Bascule automatique vers un autre serveur Anisette..."
      rm -f "$DATA/PlumeImpactor/state.plist"
    fi

    login_once "$srv" "$pw"
    rc=$?
    if [ "$rc" -eq 0 ]; then
      unset APPLE_PASSWORD
      return 0
    fi
    if [ "$rc" -ne 86 ]; then
      # Erreur réelle d'authentification Apple (mot de passe, 2FA, compte) : inutile de réessayer
      unset APPLE_PASSWORD
      return "$rc"
    fi
  done

  unset APPLE_PASSWORD
  return 1
}

if [ "$known" = 1 ]; then
  echo "Session déjà enregistrée pour ce compte Apple (reconnexion automatique)."
  if [ -n "$ACTIVE_ANISETTE" ]; then
    export ANISETTE_URL="$ACTIVE_ANISETTE"
    [ -s "$DATA/PlumeImpactor/state.plist" ] || seed_anisette_state "$ACTIVE_ANISETTE"
  fi
else
  if [ -z "${APPLE_PASSWORD:-}" ]; then
    echo "SESSION_EXPIRED_NO_PASSWORD: Aucune session Apple active trouvée. Entre ton mot de passe Apple pour te connecter."
    exit 2
  fi
  echo "Connexion au compte Apple..."
  if ! login; then
    echo "Login failed"
    exit 1
  fi
fi

export ANISETTE_URL="${ACTIVE_ANISETTE:-${SERVER_LIST[0]}}"
echo "Génération du certificat et du profil..."
if "$EXPORT" "$UDID" "$BUNDLE_ID" "$OUT" </dev/null; then
  :
else
  rc=$?
  if [ "$known" = 1 ]; then
    rm -rf "$DATA/PlumeImpactor"
    mkdir -p "$DATA/PlumeImpactor"
    if [ -z "${APPLE_PASSWORD:-}" ]; then
      echo "SESSION_EXPIRED_NO_PASSWORD: Ta session Apple enregistrée a expiré côté Apple. Entre ton mot de passe une fois pour la renouveler."
      exit 2
    fi
    echo "Session enregistrée inutilisable, nouvelle connexion..."
    if ! login; then
      echo "Login failed"
      exit 1
    fi
    export ANISETTE_URL="${ACTIVE_ANISETTE:-${SERVER_LIST[0]}}"
    "$EXPORT" "$UDID" "$BUNDLE_ID" "$OUT" </dev/null || { echo "Export failed"; exit 1; }
  else
    echo "Export failed (code $rc)"
    exit 1
  fi
fi

[ -s "$OUT/cert.p12" ] && [ -s "$OUT/profile.mobileprovision" ] || { echo "Fichiers de sortie manquants"; exit 1; }
echo "Done."
