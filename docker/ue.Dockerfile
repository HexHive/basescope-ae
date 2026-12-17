# syntax=docker/dockerfile:1
# BUILD_JOBS (build arg) caps the UE compiles' parallelism; default: every core.
# =============================================================================
# The three open-source UE stacks, built in docker.  Build context = repo root.
#
#   ue-base          ubuntu 24.04 toolchain (clang-18), AFL++, asn1c, peer python deps
#   ueransim-fuzz    \
#   srsue-fuzz        > one image per UE: the AFL+ASan build that fuzzing, PoC replay and
#   oai-fuzz         /  state-triggerability run against   (tags: basescope-<ue>-fuzz)
#   ue-embed         all three uninstrumented embed builds, the learning SUL
#                    (tag: basescope-ue-embed)
#
# Every UE is cloned at a pinned commit, patched with patches/<ue>/*.patch and built
# once per variant.  Object files, static libraries and .git are deleted in the SAME
# layer that produced them, so an image holds binaries and shared objects only.
# =============================================================================

# The BaseSCOPE runtime every UE image carries, at the paths the scripts expect.  It is
# its own stage and every final image copies it LAST, after the UE compile: none of it is
# read at build time, and as a layer of ue-base any edit to the mutator, the peers or the
# data recompiled all three UEs (~1 h of CPU).
FROM scratch AS ue-runtime
COPY peers                                  /impl/basescope-peers
COPY trace-replayer/src                     /impl/basescope-controller
COPY fuzzer/src/mutator                     /impl/mutator
COPY seed-generator/src                     /impl/seed-generator
COPY data/96_trace_replayer_configs         /impl/configs
COPY data/98_ue_configs                     /impl/ue_configs
COPY data/94_seed_words                     /impl/seed_words
COPY data/3_crashes/0_no_crash.json /impl/default_word.json
COPY run_ue_fuzz.sh                         /impl/run_ue_fuzz.sh

FROM ubuntu:24.04 AS ue-base
ENV DEBIAN_FRONTEND=noninteractive PIP_BREAK_SYSTEM_PACKAGES=1
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates git curl xxd patch pkg-config autoconf automake libtool \
      cmake ninja-build bison flex gcc-9 g++-9 \
      clang-18 llvm-18 llvm-18-dev llvm-18-runtime lld-18 libclang-18-dev libclang-rt-18-dev \
      python3 python3-dev python3-pip libpython3-dev \
      libboost-all-dev libsctp-dev lksctp-tools libfftw3-dev libblas-dev liblapack-dev liblapacke-dev \
      libconfig-dev libconfig++-dev libyaml-cpp-dev libssl-dev libmbedtls-dev zlib1g-dev \
      libsimde-dev libzmq3-dev libczmq-dev libreadline-dev \
      iproute2 net-tools gdb \
    && rm -rf /var/lib/apt/lists/* \
    && git config --system user.name "BaseSCOPE build" \
    && git config --system user.email "build@basescope.invalid"

# AFL++ at the commit the campaigns were run with.
ENV AFLPP_VERSION=f590973387ee04d6c7ef016d5111313f9f4945b8
RUN git clone https://github.com/AFLplusplus/AFLplusplus.git /opt/AFLplusplus \
    && cd /opt/AFLplusplus && git checkout ${AFLPP_VERSION} \
    && LLVM_CONFIG=llvm-config-18 make -j"$(nproc)" source-only NO_NYX=1 NO_UNICORN_ARM64=1 \
    && make install && rm -rf .git
ENV PATH="/opt/AFLplusplus:/opt/AFLplusplus/utils:${PATH}" AFL_PATH=/opt/AFLplusplus

# asn1c (mouse07410 fork) -- OAI generates its RRC/NAS codecs with it.
ENV ASN1C_VERSION=940dd5fa9f3917913fd487b13dfddfacd0ded06e
RUN git clone https://github.com/mouse07410/asn1c /tmp/asn1c && cd /tmp/asn1c \
    && git checkout ${ASN1C_VERSION} && autoreconf -iv && ./configure --prefix=/opt/asn1c \
    && make -j"$(nproc)" && make install && rm -rf /tmp/asn1c

# Python the in-process peers (ue_drive / ue_peers / basescope_content) need.
ENV CRYPTOMOBILE_VERSION=b13e59be586a31819f6c37207e69f9eb0ac9bef6
RUN pip install --no-cache-dir pycrate pycryptodome pyyaml scapy cryptography networkx pydot \
    && git clone https://github.com/mitshell/CryptoMobile.git /tmp/cm \
    && (cd /tmp/cm && git checkout ${CRYPTOMOBILE_VERSION} && pip install --no-cache-dir .) \
    && rm -rf /tmp/cm

# Delete everything but binaries and shared objects from a build tree.
RUN printf '#!/bin/sh\nfor d in "$@"; do\n  find "$d" \\( -name "*.o" -o -name "*.a" -o -name "*.obj" \\) -delete\n  find "$d" -name CMakeFiles -type d -prune -exec rm -rf {} +\n  rm -rf "$d/.git"\ndone\n' \
      > /usr/local/bin/strip-tree && chmod +x /usr/local/bin/strip-tree

WORKDIR /targets

ENV UERANSIM_VERSION=01e3785420ff7db34fa8723ff34189b8372cf02e \
    SRSUE_VERSION=ec29b0c1ff79cebcbe66caa6d6b90778261c42b8 \
    OAI_VERSION=e0549de9eab8bfb8ed4c9f24fb9842606fec1221

# ---------------------------------------------------------------------------
# AFL + ASan builds (fuzzing, PoC replay, state triggerability)
# ---------------------------------------------------------------------------
FROM ue-base AS ueransim-fuzz
ARG BUILD_JOBS
COPY patches/ueransim /targets/patches
COPY data/97_ue_instrumentation/ueransim_allowlist.txt /targets/allowlist.txt
# Patch 0007 bounds OctetView reads: it exists so the LEARNER does not build states out of
# crashes, and it makes every NAS-IE heap overflow (U9, U11, U12, ...) unreproducible.
# The fuzz/PoC build therefore stops at 0006; only ueransim-embed applies it.
RUN export AFL_USE_ASAN=1 \
    && git clone https://github.com/aligungr/UERANSIM.git && cd UERANSIM && git checkout ${UERANSIM_VERSION} \
    && git am $(ls /targets/patches/0*.patch | grep -v '/0007-') && mkdir build && cd build \
    && cmake -DUE_FUZZ_AFL=ON \
             -DCMAKE_CXX_COMPILER=/opt/AFLplusplus/afl-clang-fast++ \
             -DCMAKE_C_COMPILER=/opt/AFLplusplus/afl-clang-fast \
             -DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld" -GNinja .. \
    && AFL_LLVM_ALLOWLIST=/targets/allowlist.txt ninja -j"${BUILD_JOBS:-$(nproc)}" nr-ue \
    && cp nr-ue /usr/local/bin/ueransim-fuzz && cd /targets && rm -rf UERANSIM
COPY --from=ue-runtime /impl /impl
ENV UE_BIN=/usr/local/bin/ueransim-fuzz UE_ARGS="-c /impl/ue_configs/ueransim.yaml" \
    UE_PEERS=/impl/basescope-peers UE_TRACE_CFG=/impl/configs/UERANSIM.yaml UE_ASAN=1 \
    PYCRYPTODOME_DISABLE_DEEPBIND=1 \
    ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:verify_asan_link_order=0:symbolize=0
WORKDIR /impl

FROM ue-base AS srsue-fuzz
ARG BUILD_JOBS
COPY patches/srsue /targets/patches
COPY data/97_ue_instrumentation/srs_allowlist.txt /targets/allowlist.txt
RUN export AFL_USE_ASAN=1 \
    && git clone https://github.com/srsran/srsRAN_4G && cd srsRAN_4G && git checkout ${SRSUE_VERSION} \
    && git am /targets/patches/0*.patch && mkdir build && cd build \
    && cmake -DUE_FUZZ_AFL=ON -DENABLE_ASAN=OFF -DENABLE_WERROR=OFF -DCMAKE_BUILD_TYPE=RelWithDebInfo \
             -DCMAKE_CXX_COMPILER=/opt/AFLplusplus/afl-clang-fast++ \
             -DCMAKE_C_COMPILER=/opt/AFLplusplus/afl-clang-fast \
             -DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld" -GNinja .. \
    && AFL_LLVM_ALLOWLIST=/targets/allowlist.txt ninja -j"${BUILD_JOBS:-$(nproc)}" srsue \
    && cp srsue/src/srsue /usr/local/bin/srsue-fuzz && strip-tree /targets/srsRAN_4G
COPY --from=ue-runtime /impl /impl
ENV UE_BIN=/usr/local/bin/srsue-fuzz UE_ARGS="/impl/ue_configs/srsue.conf" \
    UE_PEERS=/impl/basescope-peers UE_TRACE_CFG=/impl/configs/SRS.yaml UE_ASAN=1 \
    PYCRYPTODOME_DISABLE_DEEPBIND=1 \
    ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:verify_asan_link_order=0:symbolize=0
WORKDIR /impl

FROM ue-base AS oai-fuzz
ARG BUILD_JOBS
COPY patches/oai /targets/patches
COPY data/97_ue_instrumentation/oai_allowlist.txt /targets/allowlist.txt
RUN export AFL_USE_ASAN=1 \
    && git clone https://github.com/OPENAIRINTERFACE/openairinterface5g.git && cd openairinterface5g \
    && git checkout ${OAI_VERSION} && git am /targets/patches/0*.patch && mkdir build && cd build \
    && cmake -DUE_FUZZ_AFL=ON -DSANITIZE_ADDRESS=False -DASN1C_EXEC=/opt/asn1c/bin/asn1c \
             -DCMAKE_C_COMPILER=/opt/AFLplusplus/afl-clang-fast \
             -DCMAKE_CXX_COMPILER=/opt/AFLplusplus/afl-clang-fast++ -GNinja .. \
    && AFL_LLVM_ALLOWLIST=/targets/allowlist.txt ninja -j"${BUILD_JOBS:-$(nproc)}" nr-uesoftmodem params_libconfig coding params_yaml \
    && cp nr-uesoftmodem /usr/local/bin/oaiue-fuzz \
    && cp libparams_libconfig.so libparams_yaml.so /usr/local/lib/ \
    && test -x /usr/local/bin/oaiue-fuzz && strip-tree /targets/openairinterface5g
COPY --from=ue-runtime /impl /impl
ENV UE_BIN=/usr/local/bin/oaiue-fuzz UE_ARGS="--emulate-l1 -O /impl/ue_configs/oai.conf" \
    UE_PEERS=/impl/basescope-peers UE_TRACE_CFG=/impl/configs/OAI.yaml \
    UE_LDPATH=/usr/local/lib UE_AFL_TIMEOUT=60000 UE_ASAN=1 \
    PYCRYPTODOME_DISABLE_DEEPBIND=1 \
    ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:verify_asan_link_order=0:symbolize=0
WORKDIR /impl

# ---------------------------------------------------------------------------
# Embed builds (active learning SUL).  Uninstrumented, no ASan.
# ---------------------------------------------------------------------------
FROM ue-base AS ueransim-embed
ARG BUILD_JOBS
COPY patches/ueransim /targets/patches
RUN git clone https://github.com/aligungr/UERANSIM.git && cd UERANSIM && git checkout ${UERANSIM_VERSION} \
    && git am /targets/patches/0*.patch && mkdir build && cd build \
    && cmake -DCMAKE_CXX_COMPILER=clang++-18 -DCMAKE_C_COMPILER=clang-18 -GNinja .. \
    && ninja -j"${BUILD_JOBS:-$(nproc)}" nr-ue && cp nr-ue /usr/local/bin/ueransim-embed && cd /targets && rm -rf UERANSIM

FROM ue-base AS srsue-embed
ARG BUILD_JOBS
COPY patches/srsue /targets/patches
RUN git clone https://github.com/srsran/srsRAN_4G && cd srsRAN_4G && git checkout ${SRSUE_VERSION} \
    && git am /targets/patches/0*.patch && mkdir build && cd build \
    && cmake -DENABLE_ASAN=OFF -DENABLE_WERROR=OFF -DCMAKE_BUILD_TYPE=RelWithDebInfo \
             -DCMAKE_CXX_COMPILER=clang++-18 -DCMAKE_C_COMPILER=clang-18 -GNinja .. \
    && ninja -j"${BUILD_JOBS:-$(nproc)}" srsue && cp srsue/src/srsue /usr/local/bin/srsue-embed && cd /targets && rm -rf srsRAN_4G

FROM ue-base AS oai-embed
ARG BUILD_JOBS
COPY patches/oai /targets/patches
RUN git clone https://github.com/OPENAIRINTERFACE/openairinterface5g.git && cd openairinterface5g \
    && git checkout ${OAI_VERSION} && git am /targets/patches/0*.patch && mkdir build && cd build \
    && cmake -DSANITIZE_ADDRESS=False -DASN1C_EXEC=/opt/asn1c/bin/asn1c -GNinja .. \
    && ninja -j"${BUILD_JOBS:-$(nproc)}" nr-uesoftmodem params_libconfig coding params_yaml \
    && mkdir -p /out/lib /out/etc && cp nr-uesoftmodem /out/oaiue-embed \
    && cp libparams_libconfig.so libparams_yaml.so libcoding.so /out/lib/ \
    && { cp libldpc*.so libdfts.so /out/lib/ 2>/dev/null || true; } \
    && cp ../ci-scripts/conf_files/nrue.band78.106prb.l2sim.conf /out/etc/l2sim.conf \
    && cd /targets && rm -rf openairinterface5g

FROM ue-base AS ue-embed
COPY --from=ue-runtime /impl /impl
COPY --from=ueransim-embed /usr/local/bin/ueransim-embed /usr/local/bin/ueransim-embed
COPY --from=srsue-embed    /usr/local/bin/srsue-embed    /usr/local/bin/srsue-embed
COPY --from=oai-embed      /out/oaiue-embed              /usr/local/bin/oaiue-embed
COPY --from=oai-embed      /out/lib/                     /usr/local/lib/
COPY --from=oai-embed      /out/etc/l2sim.conf           /etc/oai/l2sim.conf
RUN ldconfig
WORKDIR /impl
