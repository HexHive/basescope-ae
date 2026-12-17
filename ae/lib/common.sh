#!/usr/bin/env bash
set -uo pipefail

AE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO_DIR="$(cd "$AE_DIR/.." && pwd)"
RESULTS_DIR="$AE_DIR/results"

. "$AE_DIR/config.env"

C_RED=$'\e[1;31m'; C_GRN=$'\e[1;32m'; C_BLU=$'\e[1;34m'; C_BLD=$'\e[1m'; C_RST=$'\e[0m'
log()  { echo "${C_BLU}[ae]${C_RST} $*"; }
ok()   { echo "${C_GRN}[ok]${C_RST} $*"; }
err()  { echo "${C_RED}[--]${C_RST} $*"; }
die()  { echo "${C_RED}[--]${C_RST} $*" >&2; exit 1; }
ae_banner() { echo; echo "${C_BLD}== $* ==${C_RST}"; }

AE_BUILDS=(
    "$AE_TOOLS_IMAGE:docker/tools.Dockerfile:"
    "$AE_QEMU_IMAGE:docker/qemu.Dockerfile:"
    "basescope-ueransim-fuzz:docker/ue.Dockerfile:ueransim-fuzz"
    "basescope-srsue-fuzz:docker/ue.Dockerfile:srsue-fuzz"
    "basescope-oai-fuzz:docker/ue.Dockerfile:oai-fuzz"
    "$AE_EMBED_IMAGE:docker/ue.Dockerfile:ue-embed"
)

ae_have_image() { docker image inspect "$1" >/dev/null 2>&1; }

ae_require_images() {
    local missing=() b
    ae_have_image "$AE_TOOLS_IMAGE" || die "missing $AE_TOOLS_IMAGE -- run ./ae.sh setup first"
    for b in "${AE_BUILDS[@]}"; do
        ae_have_image "${b%%:*}" || missing+=("${b%%:*}")
    done
    [ ${#missing[@]} -eq 0 ] \
        || err "missing image(s): ${missing[*]} -- checks that need them will fail (./ae.sh setup)"
}

ae_build() {
    local tag=$1 file=$2 target=${3:-}
    log "building $tag ($file${target:+ --target $target}) ..."
    DOCKER_BUILDKIT=1 docker build --network host -f "$REPO_DIR/$file" \
        ${AE_BUILD_JOBS:+--build-arg BUILD_JOBS="$AE_BUILD_JOBS"} \
        ${target:+--target "$target"} -t "$tag" "$REPO_DIR" \
        > "$AE_DIR/results/build_logs/$tag.log" 2>&1 \
        || { err "build of $tag failed -- last lines of ae/results/build_logs/$tag.log:";
             tail -25 "$AE_DIR/results/build_logs/$tag.log"; return 1; }
    ok "$tag"
}
