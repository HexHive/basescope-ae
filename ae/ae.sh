#!/usr/bin/env bash
set -uo pipefail

AE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$AE_DIR/.." && pwd)"

. "$AE_DIR/lib/common.sh"

EXPERIMENTS=(
  "e1_learning:RQ1, tab:learning_results - learn the four state machines; the UDX710 model's hidden transitions"
  "e2_coverage:RQ2, fig:result + tab:crash_diversity - the fuzzing ablation: coverage and crashes per arm"
  "e3_vulns:RQ3, tab:unisoc_bugs_found + tab:bugs_found - replay every PoC: X1-X13 on the UDX710, S/O/U on the open-source UEs"
  "e4_state:RQ3, the State column of both bug tables - in how many learned states each vulnerability triggers"
)

usage() {
    cat <<EOF
BaseSCOPE artifact evaluation

  ./ae.sh setup              build the docker images and the learner jar
  ./ae.sh list               list the experiments
  ./ae.sh <experiment>       run a single experiment
  ./ae.sh all                run every experiment, then ./ae.sh report
  ./ae.sh report             summarise ae/results/*/result.json against the paper
  ./ae.sh shell              interactive shell in the controller container
  ./ae.sh clean              delete everything the experiments produced

Experiments:
EOF
    for e in "${EXPERIMENTS[@]}"; do
        printf "  %-14s %s\n" "${e%%:*}" "${e#*:}"
    done
    cat <<EOF

Scale: AE_SCALE=$AE_SCALE  (quick | ae | paper -- see ae/config.env)
  AE_JOBS=$AE_JOBS parallel campaigns ($AE_JOBS_REASON), AE_QEMU_JOBS=$AE_QEMU_JOBS QEMU boots
  learning:  UEs '$AE_LEARN_UES' to convergence, UDX710 for $AE_QEMU_LEARN_SECS s (paper: 8 h)
  fuzzing:   $AE_FUZZ_REPS x $AE_FUZZ_SECS s per arm on '$AE_FUZZ_TARGETS' (paper: 5 x 24 h)
  state:     UDX710 states '$AE_QEMU_STATES', open-source states '$AE_FOSS_STATES'
EOF
}

in_controller() { [ -f /.ae_controller ]; }

run_in_controller() {
    local tty=()
    [ -t 0 ] && [ -t 1 ] && tty=(-it)
    local envs=() v
    for v in $(compgen -v | grep -E '^AE_'); do envs+=(-e "$v=${!v}"); done
    docker run --rm "${tty[@]}" \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v "$REPO_DIR:$REPO_DIR" -w "$REPO_DIR" \
        --network host \
        "${envs[@]}" \
        -e "PYTHONPATH=$AE_DIR/lib:$REPO_DIR/scripts/analysis" \
        -e "AE_HOST_UID=$(id -u)" -e "AE_HOST_GID=$(id -g)" \
        "$AE_TOOLS_IMAGE" bash -c "touch /.ae_controller; $*; rc=\$?; \
            chown -R \$AE_HOST_UID:\$AE_HOST_GID '$AE_DIR/results' '$REPO_DIR/learner' 2>/dev/null; \
            exit \$rc"
}

cmd_setup() {
    ae_banner "Setup"
    command -v docker >/dev/null || die "docker is required"
    docker info >/dev/null 2>&1 || die "cannot talk to the docker daemon (are you in the docker group?)"
    mkdir -p "$AE_DIR/results/build_logs"
    local b rest tag file target
    for b in "${AE_BUILDS[@]}"; do
        tag=${b%%:*}; rest=${b#*:}; file=${rest%%:*}; target=${rest#*:}
        ae_build "$tag" "$file" "$target" || die "setup failed"
    done
    log "building the learner jar (gradle, in $AE_TOOLS_IMAGE) ..."
    docker run --rm -v "$REPO_DIR/learner:/impl/0_qemu_learner" -w /impl/0_qemu_learner \
        -e "GRADLE_USER_HOME=/impl/0_qemu_learner/.gradle" \
        "$AE_TOOLS_IMAGE" bash -c "./gradlew --no-daemon --console=plain build -x test \
            && chown -R $(id -u):$(id -g) app/build .gradle" \
        > "$AE_DIR/results/build_logs/learner-jar.log" 2>&1 \
        || { tail -25 "$AE_DIR/results/build_logs/learner-jar.log"; die "learner jar build failed"; }
    ok "learner/app/build/libs/app.jar"
    ok "ready - ./ae.sh list shows the experiments"
}

main() {
    local cmd="${1:-}"
    shift || true
    case "$cmd" in
        ""|-h|--help|help|list) usage ;;
        setup) cmd_setup ;;
        shell) ae_require_images; run_in_controller "bash" ;;
        all)
            ae_require_images
            for e in "${EXPERIMENTS[@]}"; do
                ae_banner "${e#*:}"
                run_in_controller "python3 '$AE_DIR/experiments/${e%%:*}.py'" \
                    || err "${e%%:*} reported failures (see ae/results/${e%%:*})"
            done
            run_in_controller "python3 '$AE_DIR/experiments/report.py'"
            ;;
        report) run_in_controller "python3 '$AE_DIR/experiments/report.py'" ;;
        e*)
            local script="$AE_DIR/experiments/${cmd}.py"
            [ -f "$script" ] || die "unknown experiment '$cmd' (try ./ae.sh list)"
            ae_require_images
            ae_banner "$cmd"
            run_in_controller "python3 '$script' $*"
            ;;
        clean)
            docker ps -aq --filter "label=basescope-ae" | xargs -r docker rm -f >/dev/null 2>&1
            ae_have_image "$AE_TOOLS_IMAGE" \
                && run_in_controller "rm -rf '$AE_DIR/results' '$REPO_DIR/learner/app/build' \
                       '$REPO_DIR/learner/.gradle'; find '$REPO_DIR' -name __pycache__ -type d -prune -exec rm -rf {} +" \
                || rm -rf "$AE_DIR/results"
            ok "cleaned"
            ;;
        *) die "unknown command '$cmd' (try ./ae.sh --help)" ;;
    esac
}

main "$@"
