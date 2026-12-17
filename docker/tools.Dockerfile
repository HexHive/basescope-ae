# syntax=docker/dockerfile:1
# =============================================================================
# basescope-tools: everything that is not a target.  Build context = repo root.
#
#   * LearnLib + AutomataLib at the pinned SNAPSHOT commits, in /impl/dependencies.
#     learner/ (the LearnLib client, qemulearner.App) is built against them by
#     `ae.sh setup`, which runs gradle in this image with learner/ bind-mounted at
#     /impl/0_qemu_learner: learner/sul/run_campaign.py and docker-compose.yml both
#     mount that directory, so the jar has to live in the tree, not in an image.
#   * the seed generator and the trace re-player it encodes messages with
#   * coverage analysis and plotting
#   * the docker client: ae/ae.sh runs every experiment from inside this image and
#     starts the target containers (UE / QEMU) as siblings through the host's socket.
# =============================================================================
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive PIP_BREAK_SYSTEM_PACKAGES=1 \
    PYTHONUNBUFFERED=1 MPLBACKEND=Agg

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg git build-essential \
      python3 python3-dev python3-pip python3-setuptools \
      openjdk-21-jdk-headless maven \
      jq bc procps \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc \
    && chmod a+r /etc/apt/keyrings/docker.asc \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable" \
       > /etc/apt/sources.list.d/docker.list \
    && apt-get update && apt-get install -y --no-install-recommends docker-ce-cli docker-compose-plugin \
    && rm -rf /var/lib/apt/lists/*

# --- LearnLib / AutomataLib at the commits the models were learned with ---------
ENV LEARNLIB_VERSION=1a22c1dd1b6ccc123ecc4d4003a50f1717b9e8c5 \
    AUTOMATALIB_VERSION=0bc43c609fe5df8c5133789bd5523b1cdc0a0afd \
    CRYPTOMOBILE_VERSION=b13e59be586a31819f6c37207e69f9eb0ac9bef6
WORKDIR /impl/dependencies
RUN git clone https://github.com/LearnLib/automatalib.git \
    && (cd automatalib && git checkout ${AUTOMATALIB_VERSION} \
        && mvn -q -B -DskipTests -Dmaven.javadoc.skip=true install) \
    && git clone https://github.com/LearnLib/learnlib.git \
    && (cd learnlib && git checkout ${LEARNLIB_VERSION} \
        && mvn -q -B -DskipTests -Dmaven.javadoc.skip=true install) \
    && rm -rf automatalib/.git learnlib/.git

# --- python: the trace re-player, seed generation, analysis and plots -------------
COPY fuzzer/requirements.txt          /tmp/req-fuzzer.txt
COPY trace-replayer/requirements.txt  /tmp/req-replayer.txt
RUN pip install --no-cache-dir -r /tmp/req-fuzzer.txt -r /tmp/req-replayer.txt \
       pyyaml matplotlib tqdm \
    && git clone https://github.com/mitshell/CryptoMobile.git /tmp/cm \
    && (cd /tmp/cm && git checkout ${CRYPTOMOBILE_VERSION} && pip install --no-cache-dir .) \
    && rm -rf /tmp/cm /tmp/req-*.txt

COPY trace-replayer /impl/99_trace_replayer
RUN cd /impl/99_trace_replayer && pip install --no-cache-dir .
COPY seed-generator /impl/1_seed_generator
COPY peers          /impl/basescope-peers
ENV PYTHONPATH=/impl/basescope-peers

WORKDIR /impl
