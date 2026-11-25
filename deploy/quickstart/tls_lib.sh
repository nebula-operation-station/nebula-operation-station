#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# TLS helpers for deploy/quickstart/setup-nebula.sh: an operator-provided
# certificate (--tls-cert, --tls-key) in place of Caddy's internal CA.
# Sourced (not executed) by setup-nebula.sh and by quickstart_test.sh.
#
# Key material is never printed, logged or copied anywhere but the Caddy
# directory (TLS_DIR, key mode 0640). Messages name files and reasons only.

# Where the operator's files live; Caddy reads them from here.
TLS_DIR=/etc/caddy/tls
# Owner and group of the copies (Caddy runs in group caddy). Tests override
# them, because they run without root.
TLS_OWNER=root
TLS_GROUP=caddy
# A certificate that expires sooner than this is refused.
TLS_MIN_DAYS=7
# Caddyfile lines the script writes (the marker says the site is ours).
NEBULA_CADDY_MARKER="# nebula-operation-station (deploy/quickstart)"

# tls_error <message...>: one line on stderr, prefixed "error:".
tls_error() { printf 'error: %s\n' "$*" >&2; }

# tls_directive <internal|operator>: the Caddyfile tls line for the mode.
tls_directive() {
  case "$1" in
    internal) echo "tls internal" ;;
    operator) echo "tls $TLS_DIR/fullchain.pem $TLS_DIR/privkey.pem" ;;
    *) return 1 ;;
  esac
}

# tls_check_pair <fullchain.pem> <privkey.pem> <rp_id>
# Checks the pair before anything is changed. Returns 1 with a reason on
# stderr for the first failed check. Checks: both files are readable
# regular files; the certificate is a PEM certificate with a DNS subjectAltName
# that covers <rp_id> (a wildcard covers one label); the key is an
# unencrypted PEM private key that matches the certificate; the certificate
# is valid for at least TLS_MIN_DAYS more days.
tls_check_pair() {
  local cert=$1 key=$2 name=$3 pub_cert pub_key out
  if [[ ! -f "$cert" || ! -r "$cert" ]]; then
    tls_error "--tls-cert: $cert is not a readable file"; return 1
  fi
  if [[ ! -f "$key" || ! -r "$key" ]]; then
    tls_error "--tls-key: $key is not a readable file"; return 1
  fi
  if ! openssl x509 -in "$cert" -noout >/dev/null 2>&1; then
    tls_error "--tls-cert: $cert is not a PEM certificate (the server certificate must come first, then its chain)"; return 1
  fi
  if ! openssl pkey -in "$key" -noout -passin pass: >/dev/null 2>&1; then
    tls_error "--tls-key: $key is not an unencrypted PEM private key (encrypted keys cannot be used: Caddy could not ask for the passphrase)"; return 1
  fi
  # Browsers ignore the Common Name, so a certificate without a DNS subjectAltName is refused.
  out=$(openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null) || out=""
  if [[ "$out" != *"DNS:"* ]]; then
    tls_error "--tls-cert: $cert has no DNS subjectAltName (browsers do not accept a certificate that only has a Common Name)"; return 1
  fi
  out=$(openssl x509 -in "$cert" -noout -checkhost "$name" 2>/dev/null) || out=""
  if [[ "$out" != *"does match certificate"* ]]; then
    tls_error "--tls-cert: $cert does not cover $name (check its subjectAltName; a wildcard covers one label only)"; return 1
  fi
  pub_cert=$(openssl x509 -in "$cert" -noout -pubkey 2>/dev/null) || pub_cert=""
  pub_key=$(openssl pkey -in "$key" -pubout -passin pass: 2>/dev/null) || pub_key=""
  if [[ -z "$pub_cert" || -z "$pub_key" || "$pub_cert" != "$pub_key" ]]; then
    tls_error "--tls-key: $key does not belong to the certificate $cert (the key and the certificate do not match)"; return 1
  fi
  if ! openssl x509 -in "$cert" -noout -checkend $((TLS_MIN_DAYS * 86400)) >/dev/null 2>&1; then
    tls_error "--tls-cert: $cert expires within $TLS_MIN_DAYS days or has already expired"; return 1
  fi
  return 0
}

# tls_install_pair <fullchain.pem> <privkey.pem>
# Copies the pair into TLS_DIR: certificate 0644, key 0640, both owned by
# TLS_OWNER:TLS_GROUP. Each file is written under a temporary name and renamed
# over the old one, so a replaced file is never half-written. A source that
# is already the destination (a renewal done in place) is left alone.
tls_install_pair() {
  local cert=$1 key=$2
  install -d -m 0750 -o "$TLS_OWNER" -g "$TLS_GROUP" "$TLS_DIR" || return 1
  tls_put "$cert" "$TLS_DIR/fullchain.pem" 0644 || return 1
  tls_put "$key" "$TLS_DIR/privkey.pem" 0640 || return 1
  return 0
}

# tls_put <src> <dst> <mode>: one file, via a temporary name in the same directory.
tls_put() {
  local src=$1 dst=$2 mode=$3 tmp
  if [[ "$src" -ef "$dst" ]]; then
    return 0
  fi
  tmp="$(dirname -- "$dst")/.$(basename -- "$dst").new"
  if ! install -m "$mode" -o "$TLS_OWNER" -g "$TLS_GROUP" "$src" "$tmp"; then
    rm -f "$tmp"
    tls_error "could not copy to $dst"; return 1
  fi
  mv -f "$tmp" "$dst" || { rm -f "$tmp"; return 1; }
  return 0
}

# tls_mode <Caddyfile>: prints one word: none (no Nebula site yet),
# internal, operator, or unknown (the Nebula site has a tls line this script
# does not recognise, so it must not guess).
tls_mode() {
  local f=$1 n
  if ! grep -qF -- "$NEBULA_CADDY_MARKER" "$f" 2>/dev/null; then
    echo none; return 0
  fi
  n=$(grep -cE '^[[:space:]]*tls([[:space:]]|$)' "$f" 2>/dev/null) || n=0
  if [[ "$n" != 1 ]]; then
    echo unknown; return 0
  fi
  if grep -qFx -- "	$(tls_directive internal)" "$f"; then
    echo internal
  elif grep -qFx -- "	$(tls_directive operator)" "$f"; then
    echo operator
  else
    echo unknown
  fi
}

# tls_caddy_site <rp_id> <internal|operator>: the complete Nebula site for a
# new Caddyfile (printed; the caller writes it).
tls_caddy_site() {
  printf '%s\n%s {\n\t%s\n\treverse_proxy 127.0.0.1:8080\n}\n' \
    "$NEBULA_CADDY_MARKER" "$1" "$(tls_directive "$2")"
}

# tls_caddy_switch <Caddyfile> <internal|operator>: replaces the one tls line
# of the Nebula site; every other line stays as it is. The file keeps its
# owner and mode (it is written in place).
tls_caddy_switch() {
  local f=$1 new tmp rc
  new="	$(tls_directive "$2")" || return 1
  tmp=$(mktemp "$(dirname -- "$f")/.Caddyfile.XXXXXX") || return 1
  awk -v new="$new" '/^[[:space:]]*tls([[:space:]]|$)/ { print new; next } { print }' "$f" > "$tmp" \
    && cat "$tmp" > "$f"
  rc=$?
  rm -f "$tmp"
  return $rc
}
