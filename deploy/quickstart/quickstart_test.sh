#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Tests for the shared binary list (deploy/quickstart/binaries.txt) that
# deploy/install.sh, deploy/uninstall.sh and
# deploy/quickstart/setup-nebula.sh all use (one parser,
# deploy/quickstart/binaries_lib.sh), so the scripts cannot drift
# (WA-03: a quickstart run stopped at step 5 because setup-nebula.sh
# copied four binaries but install.sh required five).
#
# No root needed. Run it from anywhere:
#
#   bash deploy/quickstart/quickstart_test.sh
#
# Exit status: 0 if all cases pass, 1 otherwise.

set -u

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "${script_dir}/../.." && pwd)
# Cases below reuse `repo` for their sandbox; keep the real one.
real_repo="$repo"
libtmp=""
list_file="${script_dir}/binaries.txt"
install_sh="${repo}/deploy/install.sh"
uninstall_sh="${repo}/deploy/uninstall.sh"
setup_sh="${script_dir}/setup-nebula.sh"

pass=0
fail=0
ok()  { echo "ok   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }

# WA-07: all installer paths share bundle provisioning and package policy.
if python3 "${script_dir}/release_bundle_test.py"; then
  ok "release bundle provisioning and packaging"
else
  bad "release bundle provisioning and packaging"
fi

expected=(nebula nebula-server nebula-executor nebula-discovery nebula-pve-collector nebula-netdev-collector)

# The same parser the scripts use (one copy, sourced here and there).
# shellcheck source=binaries_lib.sh
. "$script_dir/binaries_lib.sh"

# --- 1. The list file names exactly the six binaries ----------------------
if [[ -f "$list_file" ]]; then
  mapfile -t got < <(read_binaries "$list_file")
  if [[ "${got[*]}" == "${expected[*]}" ]]; then
    ok "binaries.txt lists exactly the six binaries"
  else
    bad "binaries.txt lists exactly the six binaries (got: ${got[*]})"
  fi
else
  bad "binaries.txt exists"
fi

# --- 2. All three scripts load the list from that one file -------------------
# The reference must be in working code, not a comment: a script that only
# mentions binaries.txt in a comment loads nothing.
for s in "$setup_sh" "$install_sh" "$uninstall_sh"; do
  if grep -vE '^[[:space:]]*#' "$s" | grep -q 'binaries\.txt' \
     && grep -vE '^[[:space:]]*#' "$s" | grep -q 'binaries_lib\.sh'; then
    ok "$(basename -- "$s") loads the list from binaries.txt"
  else
    bad "$(basename -- "$s") loads the list from binaries.txt"
  fi
done

# --- 3. No hardcoded second copy of the list remains ------------------------
# A for-loop over literal binary names, or a literal array of them, is the
# drift this guards against: the scripts must iterate the loaded array.
#
# count_names prints how many of the expected binary names appear as whole
# tokens in the given text. Names are extracted as runs of [A-Za-z0-9.-], so
# quoted names, names at the start or end of an array, and backslash-
# continued word lists all match; keeping the dot inside the token means a
# unit file like nebula-server.service does not match the binary nebula-server.
count_names() {
  local text="$1" name tok found
  local -a toks=()
  mapfile -t toks < <(printf '%s' "$text" | grep -oE '[A-Za-z0-9.-]+' || true)
  local n=0
  for name in "${expected[@]}"; do
    found=0
    for tok in "${toks[@]}"; do
      if [[ "$tok" == "$name" ]]; then found=1; break; fi
    done
    (( found )) && n=$((n + 1))
  done
  printf '%s' "$n"
}
# find_hardcoded prints one line per hardcoded list it finds:
#   - a for-loop (quoted or unquoted, backslash-continued) whose word list
#     names at least one binary,
#   - an array literal (plain name=(, name+=(, or declare/local/readonly
#     with flags such as -a, -A or -ar, single- or multi-line) holding two
#     or more names.
# Message lines may name binaries in prose; only loops and arrays count.
find_hardcoded() {
  local s="$1" line rest n
  local -a lines=() block=()
  mapfile -t lines < <(grep -vE '^[[:space:]]*#' "$s")
  local i=0
  while (( i < ${#lines[@]} )); do
    line="${lines[i]}"
    i=$((i + 1))
    # array literal: name=(, name+=(, or declare/local/readonly with flags
    if [[ "$line" =~ ^[[:space:]]*((declare|local|readonly)[[:space:]]+(-[a-zA-Z]+[[:space:]]*)*)?[A-Za-z_][A-Za-z0-9_]*[+]?=\( ]]; then
      block=("$line")
      if [[ "$line" != *")"* ]]; then
        while (( i < ${#lines[@]} )); do
          line="${lines[i]}"
          i=$((i + 1))
          block+=("$line")
          [[ "$line" == *")"* ]] && break
        done
      fi
      n=$(count_names "$(printf '%s\n' "${block[@]}")")
      if (( n >= 2 )); then
        printf '%s: %s\n' "$(basename -- "$s")" "${block[0]}"
      fi
      continue
    fi
    # for-loop over literal names (possibly backslash-continued)
    if [[ "$line" =~ ^[[:space:]]*for[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]+in[[:space:]]+(.*)$ ]]; then
      rest="${BASH_REMATCH[1]}"
      while [[ "$rest" == *"\\" ]] && (( i < ${#lines[@]} )); do
        rest="$rest ${lines[i]}"
        i=$((i + 1))
      done
      n=$(count_names "$rest")
      if (( n >= 1 )); then
        printf '%s: %s\n' "$(basename -- "$s")" "$line"
      fi
    fi
  done
}
hardcoded=()
for s in "$setup_sh" "$install_sh" "$uninstall_sh"; do
  while IFS= read -r hit; do
    [[ -n "$hit" ]] && hardcoded+=("$hit")
  done < <(find_hardcoded "$s")
done
if [[ ${#hardcoded[@]} -eq 0 ]]; then
  ok "no hardcoded binary list loop remains in the scripts"
else
  bad "no hardcoded binary list loop remains in the scripts (${hardcoded[*]})"
fi
# The guard must catch the variants it exists for: unquoted and quoted
# loops (including a backslash-continued one and a single-name loop, which
# pins the "at least one binary" threshold), single-line and multi-line
# array literals (plain, fully-quoted, declare -a, declare -ar, local -a,
# readonly, and += forms).
fixture=$(mktemp)
cat > "$fixture" <<'FIX'
for bin in nebula nebula-server nebula-executor nebula-discovery nebula-pve-collector; do
  rm -f /usr/bin/$bin
done
for bin in "nebula" "nebula-server" "nebula-executor" "nebula-discovery" "nebula-pve-collector"; do
  rm -f /usr/bin/$bin
done
for bin in \
  nebula \
  nebula-server; do
  rm -f /usr/bin/$bin
done
for bin in nebula; do
  rm -f /usr/bin/$bin
done
binaries=(nebula nebula-server nebula-executor nebula-discovery nebula-pve-collector)
binaries=("nebula" "nebula-server" "nebula-executor" "nebula-discovery" "nebula-pve-collector")
units=(
  nebula
  nebula-server
)
declare -a units2=(nebula nebula-server)
declare -ar units6=(nebula nebula-server)
local -a units4=(nebula nebula-server)
readonly units5=(nebula nebula-server)
units3=()
units3+=(nebula nebula-server)
FIX
hits=$(find_hardcoded "$fixture")
rm -f "$fixture"
if [[ $(printf '%s\n' "$hits" | grep -c .) -eq 12 ]]; then
  ok "case 3 guard catches all twelve hardcoded variants"
else
  bad "case 3 guard catches all twelve hardcoded variants (got: ${hits@Q})"
fi

# --- 4. Functional: the copy block of setup-nebula.sh copies all six -------
# Extract the real copy block from the script (between the begin/end
# markers) and run it against a sandbox checkout: bin/ holds the six
# built binaries, and the block must copy all of them next to deploy/.
sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox" "$libtmp"' EXIT
mkdir -p "$sandbox/bin" "$sandbox/deploy/quickstart"
cp "$list_file" "$sandbox/deploy/quickstart/binaries.txt"
cp "$script_dir/binaries_lib.sh" "$sandbox/deploy/quickstart/binaries_lib.sh"
for b in "${expected[@]}"; do
  printf '#!/bin/sh\n' > "$sandbox/bin/$b"
done
die()  { echo "sandbox die: $*" >&2; exit 1; }
repo="$sandbox"
mapfile -t copy_block < <(sed -n '/^# begin: copy binaries/,/^# end: copy binaries/p' "$setup_sh" | grep -v '^# \(begin\|end\): copy binaries$')
if [[ ${#copy_block[@]} -gt 0 ]] && eval "$(printf '%s\n' "${copy_block[@]}")"; then
  missing=()
  for b in "${expected[@]}"; do
    [[ -f "$sandbox/$b" ]] || missing+=("$b")
  done
  if [[ ${#missing[@]} -eq 0 ]]; then
    ok "setup-nebula.sh copy block copies all six binaries next to deploy/"
  else
    bad "setup-nebula.sh copy block copies all six binaries next to deploy/ (missing: ${missing[*]})"
  fi
else
  bad "setup-nebula.sh copy block copies all six binaries next to deploy/ (block missing or failed)"
fi
# A comments-only list is not a list: the block must stop instead of
# copying nothing (install.sh would then fail on a list it cannot see).
printf '# only comments\n\n' > "$sandbox/deploy/quickstart/binaries.txt"
if ( eval "$(printf '%s\n' "${copy_block[@]}")" ); then
  bad "setup-nebula.sh copy block fails on a comments-only list"
else
  ok "setup-nebula.sh copy block fails on a comments-only list"
fi
# An invalid line must stop the block too (the parser rejects it).
printf 'bad/name\n' > "$sandbox/deploy/quickstart/binaries.txt"
if ( eval "$(printf '%s\n' "${copy_block[@]}")" ); then
  bad "setup-nebula.sh copy block fails on an invalid line"
else
  ok "setup-nebula.sh copy block fails on an invalid line"
fi
cp "$list_file" "$sandbox/deploy/quickstart/binaries.txt"

# --- 5. Functional: the load block of install.sh yields the six names ------
# Same idea for install.sh: run its real load block with a sandbox
# script_dir and check the array it produces.
mkdir -p "$sandbox/deploy/quickstart"
script_dir="$sandbox/deploy"
mapfile -t load_block < <(sed -n '/^# begin: load binary list/,/^# end: load binary list/p' "$install_sh" | grep -v '^# \(begin\|end\): load binary list$')
if [[ ${#load_block[@]} -gt 0 ]]; then
  eval "$(printf '%s\n' "${load_block[@]}")"
  # shellcheck disable=SC2154 # assigned inside the eval'd block
  if [[ "${binaries[*]}" == "${expected[*]}" ]]; then
    ok "install.sh load block yields exactly the six binaries"
  else
    bad "install.sh load block yields exactly the six binaries (got: ${binaries[*]})"
  fi
else
  bad "install.sh load block yields exactly the six binaries (block missing)"
fi

# --- 6. Functional: the remove block of uninstall.sh removes all six -------
# The remove block must remove every binary from the array the CHECK block
# produces (not a list the test fills itself): the check block is the real
# code path from the list file to the remove loop, so a truncation inside it
# (binaries=("${binaries[@]:0:4}")) or an omission (the block no longer
# setting binaries) must leave a binary behind here.
mkdir -p "$sandbox/usrbin"
for b in "${expected[@]}"; do
  printf '#!/bin/sh\n' > "$sandbox/usrbin/$b"
done
script_dir="$sandbox/deploy"
bin_dir="$sandbox/usrbin"
# the check block of uninstall.sh, without its begin/end markers
mapfile -t ucheck_block < <(sed -n '/^# begin: check binary list/,/^# end: check binary list/p' "$uninstall_sh" | grep -v '^# \(begin\|end\): check binary list$')
# run the check block in a subshell (binaries unset) and print the array it
# sets: the end-to-end link from the list file to the remove loop
ucheck_yield() { ( unset binaries; eval "$(printf '%s\n' "${ucheck_block[@]}")"; if [[ ${#binaries[@]} -gt 0 ]]; then printf '%s\n' "${binaries[@]}"; fi ); }
mapfile -t binaries < <(ucheck_yield)
mapfile -t remove_block < <(sed -n '/^# begin: remove binaries/,/^# end: remove binaries/p' "$uninstall_sh" | grep -v '^# \(begin\|end\): remove binaries$')
if [[ ${#remove_block[@]} -gt 0 ]] && ( eval "$(printf '%s\n' "${remove_block[@]}")" ); then
  left=()
  for b in "${expected[@]}"; do
    [[ -e "$sandbox/usrbin/$b" ]] && left+=("$b")
  done
  if [[ ${#left[@]} -eq 0 ]]; then
    ok "uninstall.sh remove block removes all six binaries"
  else
    bad "uninstall.sh remove block removes all six binaries (left: ${left[*]})"
  fi
else
  bad "uninstall.sh remove block removes all six binaries (block missing or failed)"
fi

# --- 6b. Functional: the list check of uninstall.sh runs before removal -----
# The check must yield exactly the six names on the valid list (the
# end-to-end link from the list file to the remove block), fail on a
# missing, comments-only or invalid list, and it must be placed before the
# first removal in the script: a missing list must not leave the system half
# uninstalled (units stopped, binaries still to go).
mapfile -t ucheck_block < <(sed -n '/^# begin: check binary list/,/^# end: check binary list/p' "$uninstall_sh" | grep -v '^# \(begin\|end\): check binary list$')
script_dir="$sandbox/deploy"
ucheck_out=$(ucheck_yield 2>/dev/null)
if [[ "$ucheck_out" == "$(printf '%s\n' "${expected[@]}")" ]]; then
  ok "uninstall.sh list check yields exactly the six binaries"
else
  bad "uninstall.sh list check yields exactly the six binaries (got: ${ucheck_out@Q})"
fi
mv "$sandbox/deploy/quickstart/binaries.txt" "$sandbox/blist.bak"
if ( eval "$(printf '%s\n' "${ucheck_block[@]}")" ); then
  bad "uninstall.sh list check fails when the list is missing"
else
  ok "uninstall.sh list check fails when the list is missing"
fi
mv "$sandbox/blist.bak" "$sandbox/deploy/quickstart/binaries.txt"
printf '# only comments\n\n' > "$sandbox/deploy/quickstart/binaries.txt"
if ( eval "$(printf '%s\n' "${ucheck_block[@]}")" ); then
  bad "uninstall.sh list check fails on a comments-only list"
else
  ok "uninstall.sh list check fails on a comments-only list"
fi
printf 'bad/name\n' > "$sandbox/deploy/quickstart/binaries.txt"
if ( eval "$(printf '%s\n' "${ucheck_block[@]}")" ); then
  bad "uninstall.sh list check fails on an invalid line"
else
  ok "uninstall.sh list check fails on an invalid line"
fi
cp "$list_file" "$sandbox/deploy/quickstart/binaries.txt"
# The check must run before the first removal. Run a sandboxed copy of
# uninstall.sh with stub systemctl/rm/rmdir that record their calls; the
# sandbox holds every unit and drop-in the script removes, so each removal
# executes and lands in the call log. A marker line is inserted after the
# check block (not when binaries_lib.sh is sourced, which fires before the
# list is validated); the marker must appear before the first removal in
# the call log. A removal placed above the check block (rm -rf, rm -f
# without --, or [[ -e x ]] && systemctl stop y) or a check moved below
# the removals must break the order.
order_sandbox=$(mktemp -d)
mkdir -p "$order_sandbox/deploy/quickstart" "$order_sandbox/deploy/systemd" \
         "$order_sandbox/bin" "$order_sandbox/etc/systemd/system" "$order_sandbox/usr/bin"
cp "$list_file" "$order_sandbox/deploy/quickstart/binaries.txt"
cp "$(dirname "$list_file")/binaries_lib.sh" "$order_sandbox/deploy/quickstart/binaries_lib.sh"
# Every unit the real release ships, so a [[ -e unit ]] && systemctl stop
# placed above the check executes and is logged.
for u in "$real_repo"/deploy/systemd/*.service "$real_repo"/deploy/systemd/*.path "$real_repo"/deploy/systemd/*.timer; do
  : > "$order_sandbox/deploy/systemd/$(basename -- "$u")"
  : > "$order_sandbox/etc/systemd/system/$(basename -- "$u")"
done
# The drop-ins install.sh writes, so the drop-in removal executes too.
mkdir -p "$order_sandbox/etc/systemd/system/nebula-executor.service.d" \
         "$order_sandbox/etc/systemd/system/nebula-server.service.d"
: > "$order_sandbox/etc/systemd/system/nebula-executor.service.d/10-local.conf"
: > "$order_sandbox/etc/systemd/system/nebula-server.service.d/20-discovery.conf"
for b in "${expected[@]}"; do : > "$order_sandbox/usr/bin/$b"; done
for stub in systemctl rm rmdir; do
  printf '#!/bin/sh\necho "%s $*" >> "${NEBULA_CALL_LOG}"\nexit 0\n' "$stub" > "$order_sandbox/bin/$stub"
  chmod +x "$order_sandbox/bin/$stub"
done
sed -e 's|^systemd_dir=/etc/systemd/system$|systemd_dir="${NEBULA_SYSTEMD_DIR:-/etc/systemd/system}"|' \
    -e 's|^bin_dir=/usr/bin$|bin_dir="${NEBULA_BIN_DIR:-/usr/bin}"|' \
    -e 's|\[\[ ${EUID} -ne 0 \]\]|false|' \
    -e '/^# end: check binary list$/a echo "check" >> "${NEBULA_CALL_LOG}"' \
    "$uninstall_sh" > "$order_sandbox/deploy/uninstall.sh"
chmod +x "$order_sandbox/deploy/uninstall.sh"
NEBULA_CALL_LOG="$order_sandbox/call.log" \
NEBULA_SYSTEMD_DIR="$order_sandbox/etc/systemd/system" \
NEBULA_BIN_DIR="$order_sandbox/usr/bin" \
PATH="$order_sandbox/bin:$PATH" bash "$order_sandbox/deploy/uninstall.sh" >/dev/null 2>&1 || true
check_idx=$(grep -n '^check$' "$order_sandbox/call.log" | head -1 | cut -d: -f1)
first_rm_idx=$(grep -nE '^(systemctl|rm|rmdir) ' "$order_sandbox/call.log" | head -1 | cut -d: -f1)
if [[ -n "${check_idx:-}" && -n "${first_rm_idx:-}" && $check_idx -lt $first_rm_idx ]]; then
  ok "uninstall.sh checks the list before the first removal"
else
  bad "uninstall.sh checks the list before the first removal (check at ${check_idx:-?}, first removal at ${first_rm_idx:-?})"
fi
# A missing, comments-only or invalid list must stop the whole script
# before any removal. The marker above cannot catch a check block that
# only sources the lib above the removals and validates below them (the
# marker would still fire first), so run the script on each bad list and
# assert the removal log stays empty instead of a half-uninstalled system.
for bad_list in missing comments invalid; do
  case $bad_list in
    missing) mv "$order_sandbox/deploy/quickstart/binaries.txt" "$order_sandbox/blist.bak" ;;
    comments) printf '# only comments\n\n' > "$order_sandbox/deploy/quickstart/binaries.txt" ;;
    invalid) printf 'bad/name\n' > "$order_sandbox/deploy/quickstart/binaries.txt" ;;
  esac
  rm -f "$order_sandbox/call.log"
  if NEBULA_CALL_LOG="$order_sandbox/call.log" \
     NEBULA_SYSTEMD_DIR="$order_sandbox/etc/systemd/system" \
     NEBULA_BIN_DIR="$order_sandbox/usr/bin" \
     PATH="$order_sandbox/bin:$PATH" bash "$order_sandbox/deploy/uninstall.sh" >/dev/null 2>&1; then
    bad "uninstall.sh exits non-zero on a $bad_list list"
  else
    ok "uninstall.sh exits non-zero on a $bad_list list"
  fi
  removals=$(grep -cE '^(systemctl|rm|rmdir) ' "$order_sandbox/call.log" 2>/dev/null) || true
  if [[ -z "${removals:-}" || $removals -eq 0 ]]; then
    ok "uninstall.sh removes nothing on a $bad_list list"
  else
    bad "uninstall.sh removes nothing on a $bad_list list ($removals removals logged)"
  fi
  case $bad_list in
    missing) mv "$order_sandbox/blist.bak" "$order_sandbox/deploy/quickstart/binaries.txt" ;;
    *) cp "$list_file" "$order_sandbox/deploy/quickstart/binaries.txt" ;;
  esac
done
rm -rf "$order_sandbox"

# --- 7. Functional: the layout check of install.sh (both paths) -------------
# from-package: the six binaries must exist in bin_dir; a missing one must
# stop the script. tarball: the six binaries must exist at tarball_root.
mkdir -p "$sandbox/pkgbin" "$sandbox/deploy/systemd" "$sandbox/tarball"
for b in "${expected[@]}"; do
  printf '#!/bin/sh\n' > "$sandbox/pkgbin/$b"
  chmod +x "$sandbox/pkgbin/$b"
  printf '#!/bin/sh\n' > "$sandbox/tarball/$b"
done
mapfile -t binaries < <(read_binaries "$sandbox/deploy/quickstart/binaries.txt")
from_package=1
bin_dir="$sandbox/pkgbin"
systemd_dir="$sandbox/etc/systemd/system"
script_dir="$sandbox/deploy"
mapfile -t check_block < <(sed -n '/^# begin: check layout/,/^# end: check layout/p' "$install_sh" | grep -v '^# \(begin\|end\): check layout$')
if [[ ${#check_block[@]} -gt 0 ]] && ( eval "$(printf '%s\n' "${check_block[@]}")" ); then
  ok "install.sh layout check passes with all six binaries (from-package)"
else
  bad "install.sh layout check passes with all six binaries (from-package)"
fi
mv "$sandbox/pkgbin/nebula-pve-collector" "$sandbox/gone"
if ( eval "$(printf '%s\n' "${check_block[@]}")" ); then
  bad "install.sh layout check fails when a binary is missing (from-package)"
else
  ok "install.sh layout check fails when a binary is missing (from-package)"
fi
mv "$sandbox/gone" "$sandbox/pkgbin/nebula-pve-collector"
from_package=0
tarball_root="$sandbox/tarball"
if ( eval "$(printf '%s\n' "${check_block[@]}")" ); then
  ok "install.sh layout check passes with all six binaries (tarball)"
else
  bad "install.sh layout check passes with all six binaries (tarball)"
fi
# Negative: a tarball missing one binary must fail the layout check. This is
# the case a truncated list (the original four-of-five bug) or a disabled
# check would pass and stay green: the check must see all six, not a subset.
mv "$sandbox/tarball/nebula-pve-collector" "$sandbox/gone-tarball"
if ( eval "$(printf '%s\n' "${check_block[@]}")" ); then
  bad "install.sh layout check fails when a binary is missing (tarball)"
else
  ok "install.sh layout check fails when a binary is missing (tarball)"
fi
mv "$sandbox/gone-tarball" "$sandbox/tarball/nebula-pve-collector"
# The netdev collector (ND-15) is part of the list as well: a tarball or a
# package without it fails the layout check too.
mv "$sandbox/tarball/nebula-netdev-collector" "$sandbox/gone-tarball"
if ( eval "$(printf '%s\n' "${check_block[@]}")" ); then
  bad "install.sh layout check fails without nebula-netdev-collector (tarball)"
else
  ok "install.sh layout check fails without nebula-netdev-collector (tarball)"
fi
mv "$sandbox/gone-tarball" "$sandbox/tarball/nebula-netdev-collector"
from_package=1
mv "$sandbox/pkgbin/nebula-netdev-collector" "$sandbox/gone"
if ( eval "$(printf '%s\n' "${check_block[@]}")" ); then
  bad "install.sh layout check fails without nebula-netdev-collector (from-package)"
else
  ok "install.sh layout check fails without nebula-netdev-collector (from-package)"
fi
mv "$sandbox/gone" "$sandbox/pkgbin/nebula-netdev-collector"
from_package=0

# --- 8. Functional: the binary install loop of install.sh -------------------
# Runs the real loop with a fake `install` (no root): all six binaries
# must land in bin_dir and the change must be detected.
mkdir -p "$sandbox/fakebin" "$sandbox/usrbin"
cat > "$sandbox/fakebin/install" <<'FAKE'
#!/bin/sh
# fake install(1): skip -m/-o/-g pairs, copy the last two arguments
while [ $# -gt 0 ]; do
  case $1 in
    -m|-o|-g) shift 2 ;;
    *) break ;;
  esac
done
cp -f "$1" "$2"
FAKE
chmod +x "$sandbox/fakebin/install"
from_package=0
bin_dir="$sandbox/usrbin"
tarball_root="$sandbox/tarball"
mapfile -t install_block < <(sed -n '/^# begin: install binaries/,/^# end: install binaries/p' "$install_sh" | grep -v '^# \(begin\|end\): install binaries$')
out=$( (
  PATH="$sandbox/fakebin:$PATH"
  eval "$(printf '%s\n' "${install_block[@]}")"
  missing=()
  for b in "${expected[@]}"; do
    [[ -f "$sandbox/usrbin/$b" ]] || missing+=("$b")
  done
  if [[ ${#missing[@]} -eq 0 && ${bin_changed} -eq 1 ]]; then
    echo ok
  else
    echo "missing: ${missing[*]:-none}; bin_changed=${bin_changed}"
    exit 1
  fi
) 2>&1 )
if [[ "$out" == ok ]]; then
  ok "install.sh install loop installs all six binaries"
else
  bad "install.sh install loop installs all six binaries ($out)"
fi

# --- 9. The .deb and the image ship exactly the list ------------------------
# binaries.txt is the single source of truth (its own header says so), so
# every consumer must agree with it exactly; a drift breaks the packaged or
# container install while the tarball install still works:
#   9a  every file install.sh reads under ${script_dir} is in the nfpm
#       contents, with the src paired to the dst (a commented-out entry or a
#       dst with the wrong src must not count as shipped);
#   9b  the nfpm ids (the binaries the .deb puts in bindir) match the list;
#   9c  the Dockerfile COPY list (the binaries the image ships) matches it.
goreleaser="${real_repo}/.goreleaser.yaml"
dockerfile="${real_repo}/deploy/container/Dockerfile"
if [[ -f "$goreleaser" && -f "$dockerfile" ]]; then
  # The nfpms block: from 'nfpms:' to the next top-level key.
  nfpms_block=$(awk '/^nfpms:/{f=1;next} f&&/^[a-z]/{f=0} f' "$goreleaser")
  # The agents' own packages (vulnerability agent: ADR 0011 Amendment 1;
  # ops agent: ADR 0016 D13) are not NOS binary sets: each must carry
  # exactly its own binary, and they are left out of 9a/9b. Every other
  # entry is still checked against the list.
  for agent_pkg in nebula-vuln-agent nebula-ops-agent; do
    agent_nfpm_block=$(awk -v id="$agent_pkg" '/^  - id: /{f=($3==id)} f' <<< "$nfpms_block")
    nfpms_block=$(awk -v id="$agent_pkg" '/^  - id: /{f=($3!=id)} !/^  - id: /&&f==""{f=1} f' <<< "$nfpms_block")
    mapfile -t agent_ids_lines < <(grep -E '^[[:space:]]*ids:' <<< "$agent_nfpm_block")
    if [[ -z "$agent_nfpm_block" ]] \
      || [[ ${#agent_ids_lines[@]} -eq 1 && "${agent_ids_lines[0]}" =~ ^[[:space:]]*ids:[[:space:]]*\[${agent_pkg}\][[:space:]]*$ ]]; then
      ok ".deb nfpm ${agent_pkg} carries only its own binary"
    else
      bad ".deb nfpm ${agent_pkg} carries only its own binary (ids: ${agent_ids_lines[*]:-<none>})"
    fi
  done
  # 9a: every file install.sh reads is in the nfpm contents (src/dst paired).
  install_dst=$(grep -oE 'dst: [^ ]+/install\.sh$' <<< "$nfpms_block" | head -1 | awk '{print $2}')
  mapfile -t install_reads < <(grep -oE '\$\{script_dir\}/[A-Za-z0-9_./-]+' "$install_sh" | sed 's|.*script_dir}/||' | sort -u)
  contents_block=$(awk '/^[[:space:]]*contents:/{f=1;next} f&&/^[[:space:]]*scripts:/{f=0} f' <<< "$nfpms_block")
  if [[ -n "$install_dst" && ${#install_reads[@]} -gt 0 ]]; then
    base="${install_dst%/*}"
    missing=()
    for rel in "${install_reads[@]}"; do
      rel_n="${rel%/}"
      cur_src=""
      hit=0
      while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        if [[ "$line" =~ -[[:space:]]*src:[[:space:]]*(.*)$ ]]; then
          cur_src="${BASH_REMATCH[1]%%[[:space:]]*}"
        elif [[ "$line" =~ dst:[[:space:]]*(.*)$ ]]; then
          dst="${BASH_REMATCH[1]%%[[:space:]]*}"
          if [[ "$dst" == "${base}/${rel_n}" && "$cur_src" == "deploy/${rel_n}" ]]; then
            hit=1; break
          elif [[ "$dst" == "${base}/${rel_n}/" && "$cur_src" == "deploy/${rel_n}/*" ]]; then
            hit=1; break
          elif [[ "$dst" == */ && "$cur_src" == deploy/* ]]; then
            cdir="${cur_src#deploy/}"; cdir="${cdir%/*}"
            if [[ "$rel_n" == "${cdir}"/* && "$dst" == "${base}/${cdir}/" ]]; then
              hit=1; break
            fi
          fi
        fi
      done <<< "$contents_block"
      [[ $hit -eq 1 ]] || missing+=("$rel")
    done
    if [[ ${#missing[@]} -eq 0 ]]; then
      ok ".deb nfpm contents include every file install.sh reads (src/dst paired)"
    else
      bad ".deb nfpm contents include every file install.sh reads (missing under ${base}: ${missing[*]})"
    fi
  else
    bad ".deb nfpm contents include every file install.sh reads (could not derive the install.sh dst or the read paths)"
  fi
  # 9b: the nfpm ids (binaries the .deb puts in bindir) match the list.
  # Every ids line in the block must match: a second nfpm entry with an
  # incomplete list must not slip past the first one.
  list_sorted=$(printf '%s\n' "${expected[@]}" | sort)
  mapfile -t nfpm_ids_lines < <(grep -E '^[[:space:]]*ids:' <<< "$nfpms_block")
  nfpm_bad=()
  for ids_line in "${nfpm_ids_lines[@]}"; do
    ids=$(sed -E 's/^[[:space:]]*ids:[[:space:]]*\[//; s/\][[:space:]]*$//' <<< "$ids_line" | tr ',' '\n' | tr -d ' \t' | grep -v '^$' | sort)
    [[ -n "$ids" && "$ids" == "$list_sorted" ]] || nfpm_bad+=("$ids_line")
  done
  if [[ ${#nfpm_ids_lines[@]} -gt 0 && ${#nfpm_bad[@]} -eq 0 ]]; then
    ok ".deb nfpm ids match binaries.txt exactly"
  else
    bad ".deb nfpm ids match binaries.txt exactly (bad: ${nfpm_bad[*]:-<none>}; list: ${expected[*]})"
  fi
  # 9c: the Dockerfile COPY list (binaries the image ships) matches the list.
  copy_line=$(grep -E '^[[:space:]]*COPY[[:space:]]' "$dockerfile" | head -1)
  read -r -a copy_words <<< "$copy_line"
  copy_files=()
  if [[ ${#copy_words[@]} -ge 3 ]]; then
    for ((i = 1; i < ${#copy_words[@]} - 1; i++)); do
      copy_files+=("${copy_words[i]}")
    done
  fi
  copy_sorted=$(printf '%s\n' "${copy_files[@]}" | sort)
  if [[ ${#copy_files[@]} -gt 0 && "$copy_sorted" == "$list_sorted" ]]; then
    ok "Dockerfile COPY list matches binaries.txt exactly"
  else
    bad "Dockerfile COPY list matches binaries.txt exactly (copy: ${copy_files[*]:-<none>}; list: ${expected[*]})"
  fi
  # 9d: the dockers ids (binaries the image build expects) match the list;
  # a binary added to the list, nfpm ids and COPY but not the dockers ids
  # breaks the image build at release, so it must be checked here too.
  # Every ids line in the block must match: a second docker entry with an
  # incomplete list must not slip past the first one.
  dockers_block=$(awk '/^dockers:/{f=1;next} f&&/^[a-z]/{f=0} f' "$goreleaser")
  mapfile -t dockers_ids_lines < <(grep -E '^[[:space:]]*ids:' <<< "$dockers_block")
  dockers_bad=()
  for ids_line in "${dockers_ids_lines[@]}"; do
    ids=$(sed -E 's/^[[:space:]]*ids:[[:space:]]*\[//; s/\][[:space:]]*$//' <<< "$ids_line" | tr ',' '\n' | tr -d ' \t' | grep -v '^$' | sort)
    [[ -n "$ids" && "$ids" == "$list_sorted" ]] || dockers_bad+=("$ids_line")
  done
  if [[ ${#dockers_ids_lines[@]} -gt 0 && ${#dockers_bad[@]} -eq 0 ]]; then
    ok ".goreleaser.yaml dockers ids match binaries.txt exactly"
  else
    bad ".goreleaser.yaml dockers ids match binaries.txt exactly (bad: ${dockers_bad[*]:-<none>}; list: ${expected[*]})"
  fi
else
  bad ".goreleaser.yaml and the Dockerfile exist"
fi

# --- 10. Syntax of the scripts ------------------------------------------------
for s in "$setup_sh" "$install_sh" "$uninstall_sh" "$real_repo/deploy/quickstart/binaries_lib.sh"; do
  if bash -n "$s" 2>/dev/null; then
    ok "bash -n $(basename -- "$s")"
  else
    bad "bash -n $(basename -- "$s")"
  fi
done

# --- 11. read_binaries: the format edge cases --------------------------------
# The parser is the only gate between the list file and root install(1) and
# rm -f, so every malformed line must be handled deterministically: a valid
# name is [A-Za-z0-9][A-Za-z0-9._-]*, anything else is an error, not a guess.
libtmp=$(mktemp -d)
# A last line without a trailing newline must not be dropped (read returns
# non-zero before the loop body runs without the guard).
printf 'nebula\nnebula-server' > "$libtmp/no-trailing-nl.txt"
out=$(read_binaries "$libtmp/no-trailing-nl.txt")
if [[ "$out" == $'nebula\nnebula-server' ]]; then
  ok "read_binaries keeps a last line without a trailing newline"
else
  bad "read_binaries keeps a last line without a trailing newline (got: ${out@Q})"
fi
# CRLF endings: the CR must not survive into the name.
printf 'nebula\r\nnebula-server\r\n' > "$libtmp/crlf.txt"
out=$(read_binaries "$libtmp/crlf.txt")
if [[ "$out" == $'nebula\nnebula-server' ]]; then
  ok "read_binaries strips CR from CRLF lines"
else
  bad "read_binaries strips CR from CRLF lines (got: ${out@Q})"
fi
# Inline comments are not part of the format: the line is invalid and the
# parser must stop, not silently truncate it to the name.
printf 'nebula # inline\n' > "$libtmp/inline.txt"
if out=$(read_binaries "$libtmp/inline.txt" 2>/dev/null); then
  bad "read_binaries rejects an inline comment (got: ${out@Q})"
else
  ok "read_binaries rejects an inline comment"
fi
# Path separators and whitespace are not binary names (they would reach
# root install and rm -f).
printf 'bad/name\n' > "$libtmp/path.txt"
if read_binaries "$libtmp/path.txt" >/dev/null 2>&1; then
  bad "read_binaries rejects a path separator in a name"
else
  ok "read_binaries rejects a path separator in a name"
fi
printf 'nebula \n' > "$libtmp/trail.txt"
if read_binaries "$libtmp/trail.txt" >/dev/null 2>&1; then
  bad "read_binaries rejects trailing whitespace in a name"
else
  ok "read_binaries rejects trailing whitespace in a name"
fi
# A leading dash or dot is not a name: -rf would reach rm as a flag and ..
# as a path, so the first-character rule [A-Za-z0-9] must reject them.
printf -- '-rf\n' > "$libtmp/lead-dash.txt"
if read_binaries "$libtmp/lead-dash.txt" >/dev/null 2>&1; then
  bad "read_binaries rejects a name with a leading dash"
else
  ok "read_binaries rejects a name with a leading dash"
fi
printf -- '..\n' > "$libtmp/lead-dot.txt"
if read_binaries "$libtmp/lead-dot.txt" >/dev/null 2>&1; then
  bad "read_binaries rejects a name with a leading dot"
else
  ok "read_binaries rejects a name with a leading dot"
fi
# Blank, whitespace-only and comment lines are ignored; the result may be
# empty (the callers then fail the zero-entries check).
printf '   \n\n# only comments\n' > "$libtmp/empty.txt"
out=$(read_binaries "$libtmp/empty.txt")
if [[ -z "$out" ]]; then
  ok "read_binaries ignores blank, whitespace-only and comment lines"
else
  bad "read_binaries ignores blank, whitespace-only and comment lines (got: ${out@Q})"
fi
# A valid list still parses, with or without a trailing newline.
printf 'nebula\nnebula-server\nnebula-executor\nnebula-discovery\nnebula-pve-collector\nnebula-netdev-collector' > "$libtmp/valid.txt"
out=$(read_binaries "$libtmp/valid.txt")
if [[ "$out" == "$(printf '%s\n' "${expected[@]}")" ]]; then
  ok "read_binaries parses a valid six-name list"
else
  bad "read_binaries parses a valid six-name list (got: ${out@Q})"
fi

# --- 7. TLS: operator certificate helpers (tls_lib.sh) ---------------------
# No root needed: the copies are owned by the test user (TLS_OWNER and
# TLS_GROUP are overridden). Certificates are made per case with openssl.
tlsbox="$sandbox/tls"
mkdir -p "$tlsbox"
# script_dir points into the sandbox since section 2; the library is read
# from the checkout.
# shellcheck source=deploy/quickstart/tls_lib.sh disable=SC1091
. "$real_repo/deploy/quickstart/tls_lib.sh"
TLS_OWNER=$(id -un)
TLS_GROUP=$(id -gn)
TLS_DIR="$tlsbox/caddy"

# make_pair <name> <days> <san or -> [passphrase]: writes <name>.crt and
# <name>.key in $tlsbox. "-" makes a certificate without subjectAltName.
make_pair() {
  local name=$1 days=$2 san=$3 pass=${4:-}
  local -a extra=() keyopt=(-nodes)
  [[ "$san" != "-" ]] && extra=(-addext "subjectAltName=$san")
  [[ -n "$pass" ]] && keyopt=(-aes256 -passout "pass:$pass")
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 "${keyopt[@]}" \
    -keyout "$tlsbox/$name.key" -out "$tlsbox/$name.crt" -days "$days" \
    -subj "/CN=nebula.lab.example.org" "${extra[@]}" >/dev/null 2>&1
}
RP=nebula.lab.example.org
make_pair good 365 "DNS:nebula.lab.example.org"
make_pair wild 365 "DNS:*.lab.example.org"
make_pair other 365 "DNS:other.example.org"
make_pair deep 365 "DNS:*.example.org"
make_pair nosan 365 "-"
make_pair short 3 "DNS:nebula.lab.example.org"
make_pair encr 365 "DNS:nebula.lab.example.org" secretpass
make_pair good2 365 "DNS:nebula.lab.example.org"

# expect_ok <label> <cmd...> / expect_fail <label> <cmd...>
expect_ok() { local l=$1; shift; if "$@" 2>/dev/null; then ok "$l"; else bad "$l"; fi; }
expect_fail() { local l=$1; shift; if "$@" 2>/dev/null; then bad "$l"; else ok "$l"; fi; }

expect_ok "TLS: a matching certificate and key for the RP name pass" \
  tls_check_pair "$tlsbox/good.crt" "$tlsbox/good.key" "$RP"
expect_ok "TLS: a wildcard SAN covers one label of the RP name" \
  tls_check_pair "$tlsbox/wild.crt" "$tlsbox/wild.key" "$RP"
expect_fail "TLS: a wildcard does not cover a name two labels deeper" \
  tls_check_pair "$tlsbox/deep.crt" "$tlsbox/deep.key" "$RP"
expect_fail "TLS: a certificate for another name is refused" \
  tls_check_pair "$tlsbox/other.crt" "$tlsbox/other.key" "$RP"
expect_fail "TLS: a certificate without a DNS subjectAltName is refused" \
  tls_check_pair "$tlsbox/nosan.crt" "$tlsbox/nosan.key" "$RP"
expect_fail "TLS: a key that does not match the certificate is refused" \
  tls_check_pair "$tlsbox/good.crt" "$tlsbox/good2.key" "$RP"
expect_fail "TLS: a missing certificate file is refused" \
  tls_check_pair "$tlsbox/absent.crt" "$tlsbox/good.key" "$RP"
expect_fail "TLS: a missing key file is refused" \
  tls_check_pair "$tlsbox/good.crt" "$tlsbox/absent.key" "$RP"
expect_fail "TLS: a directory given as certificate is refused" \
  tls_check_pair "$tlsbox" "$tlsbox/good.key" "$RP"
expect_fail "TLS: a key file given as certificate is refused" \
  tls_check_pair "$tlsbox/good.key" "$tlsbox/good.key" "$RP"
expect_fail "TLS: an encrypted key is refused" \
  tls_check_pair "$tlsbox/encr.crt" "$tlsbox/encr.key" "$RP"
expect_fail "TLS: a certificate valid for less than 7 days is refused" \
  tls_check_pair "$tlsbox/short.crt" "$tlsbox/short.key" "$RP"

# The certificate file becomes fullchain.pem (0644): only CERTIFICATE blocks.
cat "$tlsbox/good.crt" "$tlsbox/wild.crt" > "$tlsbox/chain.crt"
expect_ok "TLS: a certificate followed by its chain passes" \
  tls_check_pair "$tlsbox/chain.crt" "$tlsbox/good.key" "$RP"
{ echo "subject=CN = nebula.lab.example.org"; cat "$tlsbox/good.crt"; echo; \
  echo "issuer=CN = lab CA"; cat "$tlsbox/wild.crt"; } > "$tlsbox/chaintext.crt"
expect_ok "TLS: text between CERTIFICATE blocks is allowed" \
  tls_certs_only "$tlsbox/chaintext.crt"
cat "$tlsbox/good.crt" "$tlsbox/wild.crt" "$tlsbox/good.key" > "$tlsbox/bundle-pkcs8.crt"
# Same key body under other labels: the label alone must decide.
for label in "RSA PRIVATE KEY" "EC PRIVATE KEY" "ENCRYPTED PRIVATE KEY" "NEBULA SECRET"; do
  { cat "$tlsbox/good.crt" "$tlsbox/wild.crt"
    sed -e "s/^-----BEGIN .*-----\$/-----BEGIN $label-----/" \
        -e "s/^-----END .*-----\$/-----END $label-----/" "$tlsbox/good.key"
  } > "$tlsbox/bundle-${label// /_}.crt"
done
for f in "$tlsbox"/bundle-*.crt; do
  expect_fail "TLS: a certificate file with a ${f##*/bundle-} block is refused" \
    tls_check_pair "$f" "$tlsbox/good.key" "$RP"
done
printf -- '-----BEGIN CERTIFICATE-----\nMIIB\n' > "$tlsbox/open.crt"
expect_fail "TLS: a certificate file that ends inside a block is refused" \
  tls_certs_only "$tlsbox/open.crt"
printf 'no pem here\n' > "$tlsbox/nopem.crt"
expect_fail "TLS: a certificate file without CERTIFICATE blocks is refused" \
  tls_certs_only "$tlsbox/nopem.crt"
{ printf -- '-----BEGIN CERTIFICATE-----\n'; cat "$tlsbox/good.crt"; } > "$tlsbox/nested.crt"
expect_fail "TLS: nested BEGIN lines are refused" tls_certs_only "$tlsbox/nested.crt"
{ printf -- ' -----BEGIN PRIVATE KEY-----\n'; cat "$tlsbox/good.crt"; } > "$tlsbox/indent.crt"
expect_fail "TLS: an indented private key header is refused" tls_certs_only "$tlsbox/indent.crt"
err=$(tls_check_pair "$tlsbox/bundle-pkcs8.crt" "$tlsbox/good.key" "$RP" 2>&1 >/dev/null)
if [[ "$err" == *"contains a private key"* && "$err" != *"$(sed -n 2p "$tlsbox/good.key")"* ]]; then
  ok "TLS: a key in the certificate file is named as the reason, without key material"
else
  bad "TLS: a key in the certificate file is named as the reason, without key material (got: ${err@Q})"
fi
# Install refuses the bundle before anything is created or copied: a fresh
# TLS_DIR is not even created, an existing one keeps its files.
saved_tls_dir=$TLS_DIR
TLS_DIR="$tlsbox/caddy-refuse"
if ! tls_install_pair "$tlsbox/bundle-pkcs8.crt" "$tlsbox/good.key" 2>/dev/null \
   && [[ ! -e "$TLS_DIR" ]]; then
  ok "TLS: install refuses a bundle with a key and creates nothing"
else
  bad "TLS: install refuses a bundle with a key and creates nothing"
fi
mkdir -p "$TLS_DIR"
cp "$tlsbox/good2.crt" "$TLS_DIR/fullchain.pem"
cp "$tlsbox/good2.key" "$TLS_DIR/privkey.pem"
if ! tls_install_pair "$tlsbox/bundle-pkcs8.crt" "$tlsbox/good.key" 2>/dev/null \
   && cmp -s "$tlsbox/good2.crt" "$TLS_DIR/fullchain.pem" \
   && cmp -s "$tlsbox/good2.key" "$TLS_DIR/privkey.pem" \
   && [[ -z "$(find "$TLS_DIR" -mindepth 1 -not -name fullchain.pem -not -name privkey.pem)" ]] \
   && ! grep -q "PRIVATE KEY" "$TLS_DIR/fullchain.pem"; then
  ok "TLS: install of a bundle with a key leaves an existing TLS_DIR unchanged"
else
  bad "TLS: install of a bundle with a key leaves an existing TLS_DIR unchanged"
fi
TLS_DIR=$saved_tls_dir

# The error text names files and reasons, never key material.
err=$(tls_check_pair "$tlsbox/good.crt" "$tlsbox/good2.key" "$RP" 2>&1 >/dev/null)
if [[ "$err" == *"does not belong"* && "$err" != *"PRIVATE KEY"* ]]; then
  ok "TLS: a key mismatch reports the reason without key material"
else
  bad "TLS: a key mismatch reports the reason without key material"
fi

# Install: TLS_DIR 0750, certificate 0644, key 0640, all TLS_OWNER:TLS_GROUP,
# contents as given.
# perm <path>: "<mode> <owner> <group>"
perm() { stat -c '%a %U %G' -- "$1"; }
if tls_install_pair "$tlsbox/good.crt" "$tlsbox/good.key" \
   && [[ "$(perm "$TLS_DIR")" == "750 $TLS_OWNER $TLS_GROUP" ]] \
   && [[ "$(perm "$TLS_DIR/fullchain.pem")" == "644 $TLS_OWNER $TLS_GROUP" ]] \
   && [[ "$(perm "$TLS_DIR/privkey.pem")" == "640 $TLS_OWNER $TLS_GROUP" ]] \
   && cmp -s "$tlsbox/good.crt" "$TLS_DIR/fullchain.pem" \
   && cmp -s "$tlsbox/good.key" "$TLS_DIR/privkey.pem"; then
  ok "TLS: install creates TLS_DIR 0750 and copies the certificate 0644 and the key 0640 with owner and group"
else
  bad "TLS: install creates TLS_DIR 0750 and copies the certificate 0644 and the key 0640 with owner and group"
fi
# A renewal replaces the files (repeat run with new files); a TLS_DIR whose
# mode drifted is set back to 0750.
chmod 0755 "$TLS_DIR"
if tls_install_pair "$tlsbox/good2.crt" "$tlsbox/good2.key" \
   && cmp -s "$tlsbox/good2.crt" "$TLS_DIR/fullchain.pem" \
   && cmp -s "$tlsbox/good2.key" "$TLS_DIR/privkey.pem" \
   && [[ "$(perm "$TLS_DIR")" == "750 $TLS_OWNER $TLS_GROUP" ]] \
   && [[ "$(perm "$TLS_DIR/fullchain.pem")" == "644 $TLS_OWNER $TLS_GROUP" ]] \
   && [[ "$(perm "$TLS_DIR/privkey.pem")" == "640 $TLS_OWNER $TLS_GROUP" ]] \
   && [[ -z "$(find "$TLS_DIR" -name '.*.new')" ]]; then
  ok "TLS: a renewal replaces the copies and keeps modes, owner and group"
else
  bad "TLS: a renewal replaces the copies and keeps modes, owner and group"
fi
# Installing from the files already in place is a no-op, not an error.
if tls_install_pair "$TLS_DIR/fullchain.pem" "$TLS_DIR/privkey.pem" \
   && cmp -s "$tlsbox/good2.key" "$TLS_DIR/privkey.pem"; then
  ok "TLS: install from the files already in place is a no-op"
else
  bad "TLS: install from the files already in place is a no-op"
fi

# Caddyfile modes. The marker decides whether the site is ours.
cf="$tlsbox/Caddyfile"
printf 'example.org {\n\tfile_server\n}\n' > "$cf"
if [[ "$(tls_mode "$cf")" == none ]]; then
  ok "TLS: a Caddyfile without a Nebula site reads as none"
else
  bad "TLS: a Caddyfile without a Nebula site reads as none"
fi
tls_caddy_site "$RP" internal > "$cf"
if [[ "$(tls_mode "$cf")" == internal ]]; then
  ok "TLS: a new internal site reads as internal"
else
  bad "TLS: a new internal site reads as internal"
fi
tls_caddy_switch "$cf" operator
if [[ "$(tls_mode "$cf")" == operator ]] && grep -qF "reverse_proxy 127.0.0.1:8080" "$cf" \
   && grep -qF "	tls $TLS_DIR/fullchain.pem $TLS_DIR/privkey.pem" "$cf"; then
  ok "TLS: switching internal to operator changes only the tls line"
else
  bad "TLS: switching internal to operator changes only the tls line"
fi
tls_caddy_switch "$cf" internal
if [[ "$(tls_mode "$cf")" == internal ]] && grep -qF "reverse_proxy 127.0.0.1:8080" "$cf"; then
  ok "TLS: switching back to internal restores tls internal"
else
  bad "TLS: switching back to internal restores tls internal"
fi
# The switch is atomic: a new file (new inode) renamed over the old one,
# with the old owner, group and mode, and no temporary file left behind.
chmod 0640 "$cf"
before_perm=$(perm "$cf")
before_ino=$(stat -c %i "$cf")
if tls_caddy_switch "$cf" operator \
   && [[ "$(tls_mode "$cf")" == operator ]] \
   && [[ "$(perm "$cf")" == "$before_perm" ]] \
   && [[ "$(stat -c %i "$cf")" != "$before_ino" ]] \
   && [[ -z "$(find "$tlsbox" -maxdepth 1 -name '.Caddyfile.*')" ]]; then
  ok "TLS: the switch renames a new file over the Caddyfile and keeps owner, group and mode"
else
  bad "TLS: the switch renames a new file over the Caddyfile and keeps owner, group and mode"
fi
# A failed switch (unknown mode) leaves the Caddyfile and the directory as they were.
cp -p "$cf" "$tlsbox/Caddyfile.saved"
if ! tls_caddy_switch "$cf" bogus \
   && cmp -s "$cf" "$tlsbox/Caddyfile.saved" \
   && [[ -z "$(find "$tlsbox" -maxdepth 1 -name '.Caddyfile.*')" ]]; then
  ok "TLS: a failed switch leaves the Caddyfile unchanged"
else
  bad "TLS: a failed switch leaves the Caddyfile unchanged"
fi
# A symlinked Caddyfile is switched at its target; the link stays a link.
ln -sf Caddyfile "$tlsbox/Caddyfile.link"
if tls_caddy_switch "$tlsbox/Caddyfile.link" internal \
   && [[ -L "$tlsbox/Caddyfile.link" ]] \
   && [[ "$(tls_mode "$cf")" == internal ]]; then
  ok "TLS: a symlinked Caddyfile is switched at its target"
else
  bad "TLS: a symlinked Caddyfile is switched at its target"
fi

# First run (new site): written through tls_caddy_write, for both modes.
# no_temp <dir>: no .Caddyfile.* temporary file is left in <dir>.
no_temp() { [[ -z "$(find "$1" -maxdepth 1 -name '.Caddyfile.*')" ]]; }
for mode in internal operator; do
  fr="$tlsbox/first-$mode"
  mkdir -p "$fr"
  # No Caddyfile yet: created with TLS_OWNER:TLS_GROUP and CADDYFILE_MODE.
  if tls_caddy_write "$fr/Caddyfile" tls_caddy_site "$RP" "$mode" \
     && [[ "$(tls_mode "$fr/Caddyfile")" == "$mode" ]] \
     && cmp -s "$fr/Caddyfile" <(tls_caddy_site "$RP" "$mode") \
     && [[ "$(perm "$fr/Caddyfile")" == "644 $TLS_OWNER $TLS_GROUP" ]] \
     && no_temp "$fr"; then
    ok "TLS: first run ($mode) creates the Caddyfile 0644 via a temporary file"
  else
    bad "TLS: first run ($mode) creates the Caddyfile 0644 via a temporary file"
  fi
  # The package's demo Caddyfile is replaced by rename (new inode), keeping
  # its owner, group and mode.
  printf ':80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n' > "$fr/Caddyfile"
  chmod 0640 "$fr/Caddyfile"
  before_perm=$(perm "$fr/Caddyfile")
  before_ino=$(stat -c %i "$fr/Caddyfile")
  if tls_caddy_write "$fr/Caddyfile" tls_caddy_site "$RP" "$mode" \
     && [[ "$(tls_mode "$fr/Caddyfile")" == "$mode" ]] \
     && [[ "$(perm "$fr/Caddyfile")" == "$before_perm" ]] \
     && [[ "$(stat -c %i "$fr/Caddyfile")" != "$before_ino" ]] \
     && no_temp "$fr"; then
    ok "TLS: first run ($mode) renames the new site over the demo Caddyfile and keeps owner, group and mode"
  else
    bad "TLS: first run ($mode) renames the new site over the demo Caddyfile and keeps owner, group and mode"
  fi
  # Abort before the rename (mv fails): the old file stays as it was, no temp file.
  printf ':80 {\n\tfile_server\n}\n' > "$fr/Caddyfile"
  cp -p "$fr/Caddyfile" "$fr/Caddyfile.saved"
  # mv is overridden in a subshell and called from tls_caddy_write.
  # shellcheck disable=SC2317,SC2329
  if ! ( mv() { return 1; }; tls_caddy_write "$fr/Caddyfile" tls_caddy_site "$RP" "$mode" ) \
     && cmp -s "$fr/Caddyfile" "$fr/Caddyfile.saved" \
     && no_temp "$fr"; then
    ok "TLS: first run ($mode) aborted before the rename leaves the Caddyfile unchanged"
  else
    bad "TLS: first run ($mode) aborted before the rename leaves the Caddyfile unchanged"
  fi
  # A writer that dies halfway: no half file reaches the Caddyfile.
  # half_site is called by name from tls_caddy_write.
  # shellcheck disable=SC2317,SC2329
  half_site() { tls_caddy_site "$RP" "$mode" | head -n 2; return 1; }
  if ! tls_caddy_write "$fr/Caddyfile" half_site \
     && cmp -s "$fr/Caddyfile" "$fr/Caddyfile.saved" \
     && no_temp "$fr"; then
    ok "TLS: first run ($mode) with a writer that fails halfway leaves the Caddyfile unchanged"
  else
    bad "TLS: first run ($mode) with a writer that fails halfway leaves the Caddyfile unchanged"
  fi
  # Abort before the rename with no Caddyfile yet: nothing is created.
  rm -f "$fr/Caddyfile"
  # shellcheck disable=SC2317,SC2329
  if ! ( mv() { return 1; }; tls_caddy_write "$fr/Caddyfile" tls_caddy_site "$RP" "$mode" ) \
     && [[ ! -e "$fr/Caddyfile" ]] && no_temp "$fr"; then
    ok "TLS: first run ($mode) aborted before the rename creates no Caddyfile"
  else
    bad "TLS: first run ($mode) aborted before the rename creates no Caddyfile"
  fi
done
# An unknown mode writes nothing.
fr="$tlsbox/first-bogus"
mkdir -p "$fr"
printf ':80 {\n\tfile_server\n}\n' > "$fr/Caddyfile"
cp -p "$fr/Caddyfile" "$fr/Caddyfile.saved"
if ! tls_caddy_write "$fr/Caddyfile" tls_caddy_site "$RP" bogus \
   && cmp -s "$fr/Caddyfile" "$fr/Caddyfile.saved" && no_temp "$fr"; then
  ok "TLS: first run with an unknown mode leaves the Caddyfile unchanged"
else
  bad "TLS: first run with an unknown mode leaves the Caddyfile unchanged"
fi
# setup-nebula.sh writes the Caddyfile only through tls_caddy_write (no
# plain redirection, which truncates the file before writing).
setup_sh_tls="$real_repo/deploy/quickstart/setup-nebula.sh"
if grep -qE '^[[:space:]]*tls_caddy_write "\$caddyfile" tls_caddy_site ' "$setup_sh_tls" \
   && ! grep -qE '>>?[[:space:]]*"?\$caddyfile"?([[:space:]]|$)' "$setup_sh_tls"; then
  ok "TLS: setup-nebula.sh writes the first-run Caddyfile through tls_caddy_write"
else
  bad "TLS: setup-nebula.sh writes the first-run Caddyfile through tls_caddy_write"
fi

# Mode decision (tls_want_mode): {no site, internal site, operator site} x
# {no option, --tls-internal, --tls-cert/--tls-key}.
#   now       cert internal  want
matrix=(
  "none      0 0  internal"
  "none      0 1  internal"
  "none      1 0  operator"
  "internal  0 0  internal"
  "internal  0 1  internal"
  "internal  1 0  operator"
  "operator  0 0  operator"
  "operator  0 1  internal"
  "operator  1 0  operator"
)
for row in "${matrix[@]}"; do
  read -r now c i want <<< "$row"
  got=$(tls_want_mode "$now" "$c" "$i") || got="(error)"
  if [[ "$got" == "$want" ]]; then
    ok "TLS: mode decision now=$now cert=$c internal=$i -> $want"
  else
    bad "TLS: mode decision now=$now cert=$c internal=$i -> $want (got: $got)"
  fi
done
expect_fail "TLS: mode decision refuses --tls-cert together with --tls-internal" \
  tls_want_mode none 1 1
expect_fail "TLS: mode decision refuses an unknown current mode" \
  tls_want_mode unknown 0 0
expect_fail "TLS: mode decision refuses a non-0/1 option value" \
  tls_want_mode none yes 0
# setup-nebula.sh takes its mode from tls_want_mode, not from its own copy.
setup_sh="$real_repo/deploy/quickstart/setup-nebula.sh"
if grep -qE '^[[:space:]]*tls_want=\$\(tls_want_mode ' "$setup_sh" \
   && ! grep -qE '^[[:space:]]*tls_want=(operator|internal)' "$setup_sh"; then
  ok "TLS: setup-nebula.sh decides the mode with tls_want_mode only"
else
  bad "TLS: setup-nebula.sh decides the mode with tls_want_mode only"
fi
# A site with two tls lines, or a line the script did not write, is not guessed at.
printf '%s\n%s {\n\ttls internal\n\ttls internal\n}\n' "$NEBULA_CADDY_MARKER" "$RP" > "$cf"
if [[ "$(tls_mode "$cf")" == unknown ]]; then
  ok "TLS: a Nebula site with two tls lines reads as unknown"
else
  bad "TLS: a Nebula site with two tls lines reads as unknown"
fi
printf '%s\n%s {\n\ttls me@example.org\n}\n' "$NEBULA_CADDY_MARKER" "$RP" > "$cf"
if [[ "$(tls_mode "$cf")" == unknown ]]; then
  ok "TLS: an unrecognised tls line reads as unknown"
else
  bad "TLS: an unrecognised tls line reads as unknown"
fi

# --- 8. Executor keys: nebula-default and nos-automation (pi15) -------------
# The real "executor keys" block of setup-nebula.sh runs in a sandbox with
# stubs for install, sudo and ssh-keygen (no root, no real key): it must
# create nebula-default.key (enrollment, ADR 0013) and nos-automation.key
# (the automation key of guest provisioning, ADR 0008) with the same
# command, as the executor user, and keep every existing file.
keybox="$sandbox/keys"
mkdir -p "$keybox"
mapfile -t keys_block < <(sed -n '/^# begin: executor keys$/,/^# end: executor keys$/p' "$setup_sh" | grep -v '^# \(begin\|end\): executor keys$')
# run_keys_block <keydir>: runs the block, prints its output; the stubs
# log to $keybox/calls (one line per call).
run_keys_block() (
  keydir=$1
  install() { echo "install $*" >> "$keybox/calls"; mkdir -p -- "${@: -1}"; }
  sudo() {
    local user=root
    if [[ "${1:-}" == -u ]]; then user=$2; shift 2; fi
    echo "sudo-user $user" >> "$keybox/calls"
    "$@"
  }
  ssh-keygen() {
    local f="" c="" a=("$@") i
    for ((i = 0; i < ${#a[@]}; i++)); do
      case "${a[i]}" in
        -f) f=${a[i + 1]} ;;
        -C) c=${a[i + 1]} ;;
      esac
    done
    echo "ssh-keygen ${*//$keydir/KEYDIR}" >> "$keybox/calls"
    printf 'stub key %s\n' "$c" > "$f"
    chmod 0600 "$f"
  }
  eval "$(printf '%s\n' "${keys_block[@]}")"
)
if [[ ${#keys_block[@]} -eq 0 ]]; then
  bad "keys: setup-nebula.sh has an executor keys block"
else
  ok "keys: setup-nebula.sh has an executor keys block"
  # (a) A new installation gets both keys, created the same way.
  kd="$keybox/new"
  : > "$keybox/calls"
  out=$(run_keys_block "$kd" 2>&1)
  if [[ -f "$kd/nebula-default.key" && -f "$kd/nos-automation.key" ]]; then
    ok "keys: a new installation creates nebula-default.key and nos-automation.key"
  else
    bad "keys: a new installation creates nebula-default.key and nos-automation.key (got: $(ls "$kd" 2>&1))"
  fi
  mapfile -t gens < <(grep '^ssh-keygen ' "$keybox/calls")
  if [[ ${#gens[@]} -eq 2 \
        && "${gens[0]}" == "ssh-keygen -q -t ed25519 -C nebula-default -f KEYDIR/nebula-default.key" \
        && "${gens[1]}" == "ssh-keygen -q -t ed25519 -C nos-automation -f KEYDIR/nos-automation.key" ]]; then
    ok "keys: both keys use the same ssh-keygen command (ed25519, OpenSSH format, passphrase prompt)"
  else
    bad "keys: both keys use the same ssh-keygen command (got: ${gens[*]})"
  fi
  if [[ "$(grep -c '^sudo-user nebula-executor$' "$keybox/calls")" -eq 2 ]] && ! grep -q '^sudo-user root$' "$keybox/calls"; then
    ok "keys: both keys are created as the executor user"
  else
    bad "keys: both keys are created as the executor user ($(grep '^sudo-user' "$keybox/calls" | tr '\n' ' '))"
  fi
  if grep -qx "install -d -m 0700 -o nebula-executor -g nebula-executor $kd" "$keybox/calls"; then
    ok "keys: the key directory is 0700 and owned by the executor user"
  else
    bad "keys: the key directory is 0700 and owned by the executor user"
  fi
  if [[ "$out" == *"same passphrase for every key"* ]]; then
    ok "keys: a new installation asks for one passphrase for both keys"
  else
    bad "keys: a new installation asks for one passphrase for both keys (output: $out)"
  fi
  # (b) A second run keeps both files and creates nothing.
  before=$(cat "$kd/nebula-default.key" "$kd/nos-automation.key")
  : > "$keybox/calls"
  out=$(run_keys_block "$kd" 2>&1)
  if ! grep -q '^ssh-keygen ' "$keybox/calls" && [[ "$(cat "$kd/nebula-default.key" "$kd/nos-automation.key")" == "$before" ]] \
     && [[ "$out" == *"nebula-default.key exists; keeping it"* && "$out" == *"nos-automation.key exists; keeping it"* ]]; then
    ok "keys: a second run keeps both keys and creates nothing"
  else
    bad "keys: a second run keeps both keys and creates nothing (calls: $(tr '\n' ' ' < "$keybox/calls"))"
  fi
  # (c) An upgrade with only nebula-default.key adds nos-automation.key
  # and leaves the existing key untouched.
  kd="$keybox/upgrade"
  mkdir -p "$kd"
  printf 'existing key\n' > "$kd/nebula-default.key"
  : > "$keybox/calls"
  out=$(run_keys_block "$kd" 2>&1)
  mapfile -t gens < <(grep '^ssh-keygen ' "$keybox/calls")
  if [[ ${#gens[@]} -eq 1 && "${gens[0]}" == *"-C nos-automation -f KEYDIR/nos-automation.key" \
        && "$(cat "$kd/nebula-default.key")" == "existing key" && -f "$kd/nos-automation.key" ]]; then
    ok "keys: an upgrade adds nos-automation.key and keeps nebula-default.key"
  else
    bad "keys: an upgrade adds nos-automation.key and keeps nebula-default.key (calls: ${gens[*]})"
  fi
  if [[ "$out" == *"passphrase of the existing keys"* ]]; then
    ok "keys: an upgrade asks for the passphrase of the existing keys"
  else
    bad "keys: an upgrade asks for the passphrase of the existing keys (output: $out)"
  fi
fi
# The ref the block creates is the executor's designated automation ref
# (executor.PveAutomationCredentialRef), not a second, drifting value.
if grep -qx 'const PveAutomationCredentialRef = "nos-automation"' "$real_repo/internal/executor/pve_rpc.go" \
   && printf '%s\n' "${keys_block[@]}" | grep -qx 'for keyref in nebula-default nos-automation; do'; then
  ok "keys: setup-nebula.sh creates the executor's automation ref nos-automation"
else
  bad "keys: setup-nebula.sh creates the executor's automation ref nos-automation"
fi

echo
echo "quickstart_test: ${pass} passed, ${fail} failed"
[[ $fail -eq 0 ]]
