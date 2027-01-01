#!/usr/bin/env bash
# Fetches the engine bases (sing-box-lx, sing-quic, and sing-vmess) at pinned revisions
# into engine/third_party/ (git-ignored) and applies engine/patches/*.patch.
# engine/go.mod replaces github.com/sagernet/sing-box, lx's four local
# submodules, github.com/sagernet/sing-quic, and github.com/sagernet/sing-vmess
# with paths under this directory (ADR-0023).
#
# Integrity: sing-box-lx and its submodules are verified with `git rev-parse`;
# sing-quic and sing-vmess are downloaded via `go mod download` (verified by engine/go.sum);
# patches are hashed into the stamp files so any patch change re-applies cleanly.
#
# Idempotent and offline after the first successful run: a stamp file with
# the pinned ids and patch hashes short-circuits the work. Network steps use
# timeouts and retries. Usage: engine/third_party/fetch.sh [-f]   (-f: refetch)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
engine_dir="$(cd "$here/.." && pwd)"
patches_dir="$engine_dir/patches"
dest="$here/sing-box-lx"
quic_dest="$here/sing-quic"
vmess_dest="$here/sing-vmess"

LX_REPO=https://github.com/Leadaxe/sing-box-lx
LX_TAG=v1.14.9-lx.54
LX_COMMIT=dc30a97840f0d3cf0887334927ad42ae5f942d10
# path | commit: the gitlinks of $LX_COMMIT, repeated here so that a moved
# tag or a rewritten submodule history fails loudly instead of building.
SUBMODULES=(
  "submodules/wireguard-go|65816f192a26321faeb71e6da95874f2184c54bc"
  "submodules/sing-tun|cab9bc0fdbe80144e8e04b5310072b98ef29f31b"
  "submodules/gvisor|117243aa02fa2915cb53d1d4549bfca3a3ebf238"
  "submodules/utls|5b1d579d14864b13e142c3567ddfd4fcd320bf57"
)

SING_QUIC_MOD="github.com/sagernet/sing-quic"
SING_QUIC_VER="v0.7.2-0.20261207120018-a512d1004402"

SING_VMESS_MOD="github.com/sagernet/sing-vmess"
SING_VMESS_VER="v0.2.9-0.20261130040717-f97239c0f17e"

patch_hashes() {
  local prefix="$1"
  shopt -s nullglob
  local files=("$patches_dir"/${prefix}-*.patch)
  shopt -u nullglob
  if (( ${#files[@]} > 0 )); then
    sha256sum "${files[@]}" | awk '{print $1}'
  fi
}

lx_stamp_text() {
  printf '%s %s\n' "$LX_TAG" "$LX_COMMIT"
  printf '%s\n' "${SUBMODULES[@]}"
  patch_hashes "sing-box-lx"
}

quic_stamp_text() {
  printf '%s@%s\n' "$SING_QUIC_MOD" "$SING_QUIC_VER"
  patch_hashes "sing-quic"
}

vmess_stamp_text() {
  printf '%s@%s\n' "$SING_VMESS_MOD" "$SING_VMESS_VER"
  patch_hashes "sing-vmess"
}

apply_patches() {
  local dir="$1" prefix="$2"
  shopt -s nullglob
  local files=("$patches_dir"/${prefix}-*.patch)
  shopt -u nullglob
  local p
  for p in "${files[@]}"; do
    patch -d "$dir" -p1 -s --batch <"$p"
  done
}

retry() { local i; for i in 1 2 3; do "$@" && return 0; echo "fetch: retry $i: $*" >&2; sleep $((i * 5)); done; return 1; }

force="${1:-}"

# 1. sing-box-lx
if [[ "$force" == "-f" || ! -f "$dest/.meshvpn-stamp" ]] || [[ "$(cat "$dest/.meshvpn-stamp")" != "$(lx_stamp_text)" ]]; then
  can_reuse_lx=0
  if [[ "$force" != "-f" && -d "$dest/.git" ]] && [[ "$(git -C "$dest" rev-parse HEAD 2>/dev/null || true)" == "$LX_COMMIT" ]]; then
    can_reuse_lx=1
    for entry in "${SUBMODULES[@]}"; do
      IFS='|' read -r sub commit <<<"$entry"
      if [[ "$(git -C "$dest/$sub" rev-parse HEAD 2>/dev/null || true)" != "$commit" ]]; then
        can_reuse_lx=0
        break
      fi
    done
  fi
  if [[ "$can_reuse_lx" -eq 1 ]]; then
    echo "fetch: reset & patch sing-box-lx" >&2
    git -C "$dest" reset -q --hard "$LX_COMMIT"
    git -C "$dest" clean -fdq -e submodules -e .meshvpn-stamp
    for entry in "${SUBMODULES[@]}"; do
      IFS='|' read -r sub commit <<<"$entry"
      git -C "$dest/$sub" reset -q --hard "$commit"
      git -C "$dest/$sub" clean -fdq
    done
    apply_patches "$dest" "sing-box-lx"
    lx_stamp_text >"$dest/.meshvpn-stamp"
  else
    tmp="$here/.sing-box-lx.tmp"
    rm -rf "$tmp"
    trap 'rm -rf "$tmp"' EXIT
    echo "fetch: sing-box-lx $LX_TAG ($LX_COMMIT)" >&2
    retry timeout 600 git -c advice.detachedHead=false clone -q --depth 1 --branch "$LX_TAG" "$LX_REPO" "$tmp"
    got="$(git -C "$tmp" rev-parse HEAD)"
    [[ "$got" == "$LX_COMMIT" ]] || { echo "fetch: $LX_TAG is $got, want $LX_COMMIT" >&2; exit 1; }
    for entry in "${SUBMODULES[@]}"; do
      IFS='|' read -r sub commit <<<"$entry"
      link="$(git -C "$tmp" rev-parse "HEAD:$sub")"
      [[ "$link" == "$commit" ]] || { echo "fetch: $sub gitlink is $link, want $commit" >&2; exit 1; }
      retry timeout 900 git -C "$tmp" submodule update -q --init --depth 1 "$sub"
      got="$(git -C "$tmp/$sub" rev-parse HEAD)"
      [[ "$got" == "$commit" ]] || { echo "fetch: $sub is $got, want $commit" >&2; exit 1; }
    done
    # Fill the module cache for lx's own dependencies so that later builds work
    # offline. The repository go.work must not capture the clone.
    (cd "$tmp" && GOWORK=off retry timeout 900 go mod download)
    apply_patches "$tmp" "sing-box-lx"
    lx_stamp_text >"$tmp/.meshvpn-stamp"
    rm -rf "$dest"
    mv "$tmp" "$dest"
    trap - EXIT
  fi
  echo "fetch: sing-box-lx ready in $dest" >&2
fi

# 2. sing-quic
if [[ "$force" == "-f" || ! -f "$quic_dest/.meshvpn-stamp" ]] || [[ "$(cat "$quic_dest/.meshvpn-stamp")" != "$(quic_stamp_text)" ]]; then
  quic_src="$(cd "$engine_dir" && GOWORK=off go mod download -json "$SING_QUIC_MOD@$SING_QUIC_VER" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')"
  [[ -d "$quic_src" ]] || { echo "fetch: missing downloaded sing-quic dir: $quic_src" >&2; exit 1; }
  qtmp="$here/.sing-quic.tmp"
  rm -rf "$qtmp"
  trap 'rm -rf "$qtmp"' EXIT
  cp -a "$quic_src" "$qtmp"
  chmod -R u+w "$qtmp"
  apply_patches "$qtmp" "sing-quic"
  quic_stamp_text >"$qtmp/.meshvpn-stamp"
  rm -rf "$quic_dest"
  mv "$qtmp" "$quic_dest"
  trap - EXIT
  echo "fetch: sing-quic ready in $quic_dest" >&2
fi

# 3. sing-vmess
if [[ "$force" == "-f" || ! -f "$vmess_dest/.meshvpn-stamp" ]] || [[ "$(cat "$vmess_dest/.meshvpn-stamp")" != "$(vmess_stamp_text)" ]]; then
  vmess_src="$(cd "$engine_dir" && GOWORK=off go mod download -json "$SING_VMESS_MOD@$SING_VMESS_VER" | python3 -c 'import json,sys; print(json.load(sys.stdin)["Dir"])')"
  [[ -d "$vmess_src" ]] || { echo "fetch: missing downloaded sing-vmess dir: $vmess_src" >&2; exit 1; }
  vtmp="$here/.sing-vmess.tmp"
  rm -rf "$vtmp"
  trap 'rm -rf "$vtmp"' EXIT
  cp -a "$vmess_src" "$vtmp"
  chmod -R u+w "$vtmp"
  apply_patches "$vtmp" "sing-vmess"
  vmess_stamp_text >"$vtmp/.meshvpn-stamp"
  rm -rf "$vmess_dest"
  mv "$vtmp" "$vmess_dest"
  trap - EXIT
  echo "fetch: sing-vmess ready in $vmess_dest" >&2
fi
