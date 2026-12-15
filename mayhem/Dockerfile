# syntax=docker/dockerfile:1.7
#
# Vita3K commit image. Builds the fuzz harnesses for Vita3K's file/string parsers (param.sfo,
# trophy TRP, text and XML patch lists, zRIF licences, HTTP responses/URLs) and the
# known-answer oracle in mayhem/test.sh.
#
#   DOCKER_BUILDKIT=1 docker build -f mayhem/Dockerfile --build-arg COMMIT=$(git rev-parse HEAD) -t vita3k .
FROM ghcr.io/savantenvs/base:20261023

ARG COMMIT
ARG REPO_URL
ARG SOURCE_DATE_EPOCH
ARG SANITIZER_FLAGS
ARG COVERAGE_FLAGS=
ARG MAYHEM_JOBS=

# System libraries the harnessed code links: boost headers (algorithm/describe), SDL3 (fs_utils
# reads files through SDL_IOStream), libcurl (net_utils), zlib (zRIF inflate), gtest (upstream suite).
USER root
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN [ -n "$SOURCE_DATE_EPOCH" ] && repro-sources-list.sh || true ; \
    apt-get update && apt-get install -yq --no-install-recommends \
        libboost-dev libsdl3-dev libcurl4-openssl-dev zlib1g-dev libgtest-dev \
 && rm -rf /var/lib/apt/lists/*

# Vita3K's git submodules the harnessed code needs, pinned to the exact commits upstream's
# .gitmodules gitlinks record (fmt and spdlog are used header-only; pugixml is built once here,
# uninstrumented). libb64, libzrif and psvpfsparser's zrif2rif are only fetched here: they ARE
# the zRIF decoder the `zrif` target fuzzes, so mayhem/build.sh compiles their sources with
# $SANITIZER_FLAGS (validate_zrif's base64 write happens inside libb64's cdecode.c).
# SPEC §6.2 item 19: sources stay in $d/src, built with -g -gdwarf-3.
ARG FMT_SHA=1be298e1bd68957e4cd352e1f676f00e07dcfb57
ARG SPDLOG_SHA=d6c93f38a08b4ea0f8ffcfd7f7857307d5d5c3fa
ARG PUGIXML_SHA=c8033ce9d039e7f9d134877c363397b3cfe20816
ARG LIBB64_SHA=3896b7a74c70baed0e2f6039a1dbd723e5d5cc8f
ARG LIBZRIF_SHA=7d1e69bee7d2f08ea5754eff4463c041aacd49af
ARG PSVPFSPARSER_SHA=05d43a06a6189302d31091c65e4fc8707476eef3
RUN set -eux; D=/opt/toolchains/deps; mkdir -p $D; \
    fetch() { name=$1 repo=$2 sha=$3 sum=$4; d=$D/$name-${sha:0:12}; mkdir -p $d/src $d/lib $d/include; \
      curl -fsSL -o /tmp/$name.tgz https://github.com/$repo/archive/$sha.tar.gz; \
      echo "$sum  /tmp/$name.tgz" | sha256sum -c -; \
      tar -xzf /tmp/$name.tgz --strip-components=1 -C $d/src; rm /tmp/$name.tgz; }; \
    fetch fmt fmtlib/fmt $FMT_SHA d041f836d9b2a3c1c0fe3cce81ffe6a4a257028faa2f4af0dd20d7e58b493766; \
    fetch spdlog gabime/spdlog $SPDLOG_SHA 88368897008c2e946163fa2324bb9ff7a9e79dcbad32651ce743ccf97616111e; \
    fetch pugixml zeux/pugixml $PUGIXML_SHA 4ae8941bc2c19e176c13153e5f53cefa8498aacab0063823b1efdebc719797d9; \
    fetch libb64 korewawatchful/libb64 $LIBB64_SHA 5e8610e320a21b9af183645cb2ab91a5f955c5cf510c410557509512b4d8237f; \
    fetch libzrif KorewaWatchful/libzrif $LIBZRIF_SHA 9f39c88b97d57eb57c63dbac4f80ca12c000c7ea861e6407d1668dd0d3a0c6d8; \
    fetch psvpfsparser Vita3K/psvpfsparser $PSVPFSPARSER_SHA 0378d4c51ac2440a368e8453504ed1f40c6127cccecb1b877c7f51000824e84d; \
    F="-O2 -g -gdwarf-3 -fPIC"; B=/tmp/depbuild; mkdir -p $B; \
    p=$D/pugixml-${PUGIXML_SHA:0:12}; clang++ $F -c $p/src/src/pugixml.cpp -o $B/pugixml.o; llvm-ar rcs $p/lib/libpugixml.a $B/pugixml.o; cp $p/src/src/*.hpp $p/include/; \
    cp -r $D/libb64-${LIBB64_SHA:0:12}/src/include/b64 $D/libb64-${LIBB64_SHA:0:12}/include/; \
    cp -r $D/libzrif-${LIBZRIF_SHA:0:12}/src/include/zRIF $D/libzrif-${LIBZRIF_SHA:0:12}/include/; \
    cp $D/psvpfsparser-${PSVPFSPARSER_SHA:0:12}/src/zrif2rif.h $D/psvpfsparser-${PSVPFSPARSER_SHA:0:12}/include/; \
    cp -r $D/fmt-${FMT_SHA:0:12}/src/include/fmt $D/fmt-${FMT_SHA:0:12}/include/; \
    cp -r $D/spdlog-${SPDLOG_SHA:0:12}/src/include/spdlog $D/spdlog-${SPDLOG_SHA:0:12}/include/; \
    rm -rf $B; chmod -R a+rX,go-w $D

USER mayhem
WORKDIR /mayhem
COPY --chown=2000:2000 . /mayhem

RUN if [ -x /opt/mayhem/ccache/prefill ]; then /opt/mayhem/ccache/prefill bash mayhem/build.sh; \
    else bash mayhem/build.sh; fi

RUN if [ -f mayhem/test.sh ]; then bash mayhem/test.sh; else echo "no mayhem/test.sh"; fi

LABEL org.opencontainers.image.source="${REPO_URL}" \
      org.opencontainers.image.revision="${COMMIT}" \
      rlenv.tier="commit" \
      rlenv.source_date_epoch="${SOURCE_DATE_EPOCH}" \
      rlenv.user="mayhem"

USER mayhem
WORKDIR /mayhem
