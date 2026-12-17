# syntax=docker/dockerfile:1
# =============================================================================
# basescope-qemu: the UNISOC UDX710 baseband, rehosted in QEMU.  Build context = repo root.
#
# The rehost (QEMU 10 + the cortexr8-test machine + the harness2 drivers + the peers that
# play the network) ships as udx710/qemu-quectel-rehost.tar.gz, a snapshot of
# qemu-quectel-rehost @ 472971b7ad (2026-08-19) -- see udx710/README.md.  It is unpacked
# to /rehost and built there with its own build.sh.
#
# This one image is the SUL of active learning, the fuzzing target, the PoC runner and the
# state-triggerability runner.  The LearnLib side of learning runs in basescope-tools.
# =============================================================================
FROM python:3.14-slim
ENV DEBIAN_FRONTEND=noninteractive PIP_BREAK_SYSTEM_PACKAGES=1 PYTHONUNBUFFERED=1

# QEMU's build deps, plus clang/llvm-dev for AFL++'s compiler wrappers: afl's
# `make source-only` ends in a test build of afl-cc, and without an LLVM backend that
# target fails.  The harness never uses the wrappers -- coverage comes from a TCG plugin.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ninja-build meson pkg-config gcc g++ make flex bison bzip2 git ca-certificates \
      libglib2.0-dev libpixman-1-dev libslirp-dev libgnutls28-dev libjson-glib-dev \
      zlib1g-dev libzstd-dev libssl-dev cargo clang llvm llvm-dev procps util-linux bash \
    && rm -rf /var/lib/apt/lists/*

# Python the peers import inside the emulator (embedded CPython = this image's 3.14),
# plus what the state-triggerability driver needs.  BEFORE the QEMU build: build.sh
# preflights pycrate.
ENV CRYPTOMOBILE_VERSION=b13e59be586a31819f6c37207e69f9eb0ac9bef6
RUN pip install --no-cache-dir cryptography pycrate pycryptodome pyyaml scapy jsonpath_ng pydot \
    && git clone https://github.com/mitshell/CryptoMobile.git /tmp/cm \
    && (cd /tmp/cm && git checkout ${CRYPTOMOBILE_VERSION} && pip install --no-cache-dir .) \
    && rm -rf /tmp/cm

# AFL++ ++5.03a: the stable-branch commit the campaigns were calibrated against.  build.sh
# would otherwise clone the moving `stable` branch; with this installed it skips that step.
ENV AFLPP_COMMIT=737998f8fa5d7a6e1294662c365c0472b9ffb6ca
RUN git clone https://github.com/AFLplusplus/AFLplusplus.git /opt/AFLplusplus \
    && cd /opt/AFLplusplus && git checkout ${AFLPP_COMMIT} \
    && make -j"$(nproc)" source-only NO_NYX=1 && make install && rm -rf .git

# The rehost.  ADD unpacks a local tar.gz.
ADD udx710/qemu-quectel-rehost.tar.gz /
RUN mv /qemu-quectel-rehost /rehost && cd /rehost && ./build.sh -j "$(nproc)" --no-afl \
    && test -x build/qemu-system-arm && test -f build/contrib/plugins/libafl_edge.so \
    && find build \( -name '*.o' -o -name '*.a' \) -delete \
    && P=peers/pocs/basescope && rm -f $P/probe.so \
    && gcc -O2 -shared -fPIC -o $P/probe.so $P/probe.c -I include/plugins $(pkg-config --cflags glib-2.0)

# BaseSCOPE: the message codecs the drive builds with, the mutator, the campaign
# entrypoint, the state-triggerability driver and its inputs.
COPY trace-replayer/src                 /impl/basescope-src
COPY fuzzer/src/mutator                 /impl/mutator
COPY peers/basescope_content.py         /impl/mutator/basescope_content.py
COPY run_quectel_fuzz.sh                /impl/run_quectel_fuzz.sh
COPY scripts/quectel_state_trigger.py   /impl/quectel_state_trigger.py
COPY evaluation/1_active_learning_results/QUECTEL/EVAL/final/model-007.dot /impl/model.dot
COPY data/3_crashes/QUECTEL/vuln_ids.json /impl/vuln_ids.json
COPY learner/sul                        /impl/0_qemu_learner/sul
COPY learner/config                     /impl/0_qemu_learner/config
ENV BASESCOPE_SRC=/impl/basescope-src
WORKDIR /rehost
