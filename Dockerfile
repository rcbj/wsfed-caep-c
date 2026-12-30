# `docker build --target test` runs the suite in this image, then the same
# suite built with ThreadSanitizer (tests/tsan.sh). TSAN=required (CI) fails
# the build where TSan cannot run; the default skips it out loud.
# The demo image below does not run it.
FROM debian:trixie AS deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config libssl-dev libxml2-dev libjansson-dev ca-certificates curl xz-utils \
 && rm -rf /var/lib/apt/lists/*
# The two standard cryptography libraries (src/crypto_table.cpp), libjwt 3.8.0
# and xmlsec1 1.3.14, built from their release archives checked against pinned
# SHA-256 sums (trixie packages libjwt 1.17 and xmlsec1 1.2.41). The script is
# the one a consumer without such packages runs too.
COPY scripts/build-crypto-deps.sh /tmp/build-crypto-deps.sh
RUN sh /tmp/build-crypto-deps.sh /usr/local && rm /tmp/build-crypto-deps.sh

FROM deps AS test
ARG TSAN=auto
RUN apt-get update && apt-get install -y --no-install-recommends python3 git \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cmake -S . -B build -DIYA_WSFED_PEP=ON -DIYA_WSFED_TEST_HOOKS=ON && cmake --build build && ctest --test-dir build --output-on-failure
# The install script's Iya-Transaction-ID handling, against a stubbed HTTP layer.
RUN python3 scripts/test_configure_transactions.py
RUN cmake -S . -B build-tsan -DIYA_WSFED_PEP=ON -DIYA_WSFED_TEST_HOOKS=ON -DCMAKE_BUILD_TYPE=Debug \
      "-DCMAKE_C_FLAGS=-fsanitize=thread -g -O1" "-DCMAKE_CXX_FLAGS=-fsanitize=thread -g -O1" \
      -DCMAKE_EXE_LINKER_FLAGS=-fsanitize=thread -DCMAKE_SHARED_LINKER_FLAGS=-fsanitize=thread \
    && cmake --build build-tsan \
    && TSAN=$TSAN sh tests/tsan.sh build-tsan
# The installed package, static and shared, consumed through find_package.
RUN sh tests/package/check.sh iya_wsfed iya_wsfed IYA_WSFED
# The same library without the embedded PEP (-DIYA_WSFED_PEP=OFF): it builds
# without iya-pep-c, its suite runs (a pep section is refused at load), and its
# installed package names no iya_pep.
RUN cmake -S . -B build-nopep -DIYA_WSFED_PEP=OFF -DIYA_WSFED_TEST_HOOKS=ON && cmake --build build-nopep \
 && ctest --test-dir build-nopep --output-on-failure \
 && CHECK_CMAKE_ARGS=-DIYA_WSFED_PEP=OFF sh tests/package/check.sh iya_wsfed iya_wsfed IYA_WSFED build-nopep \
 && ! find /tmp/pkg-static /tmp/pkg-shared -name 'libiya_pep*' | grep -q . \
 && ! grep -rq iya_pep /tmp/pkg-shared/lib/cmake/iya_wsfed/iya_wsfedTargets.cmake \
 && grep -q 'define IYA_WSFED_PEP 0' /tmp/pkg-shared/include/iya/wsfed_build.h \
 && ! ldd /tmp/consumer-shared/consumer | grep -q libiya_pep

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake pkg-config libssl-dev libxml2-dev libjansson-dev wget git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# libjwt and xmlsec1, as the deps stage built them.
COPY --from=deps /usr/local /usr/local
RUN ldconfig
WORKDIR /src
# Only what the build reads, so a new trust chain in demo/ does not rebuild the binaries.
COPY CMakeLists.txt VERSION ./
COPY cmake cmake
COPY include include
COPY src src
COPY tests tests
RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DIYA_WSFED_PEP=ON -DIYA_WSFED_BUILD_TESTS=OFF \
 && cmake --build build --target wsfed-caep wsfed-demo \
 && cmake --install build \
 && apt-get purge -y build-essential cmake pkg-config libssl-dev libxml2-dev libjansson-dev \
 && apt-get install -y --no-install-recommends libssl3 libxml2 libjansson4 wget ca-certificates \
 && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* /src
WORKDIR /app
# demo/ comes after the build. .dockerignore admits one file of demo/generated:
# idp-ca.pem, the iya-sts listener CA trust chain scripts/configure_iya_sts.py
# writes where idpCa names it. When it exists, this COPY puts it at
# /app/demo/generated/idp-ca.pem; when it does not (a fresh clone, CI), the
# directory carries nothing from demo/generated and the build still succeeds.
# Keys and metadata never enter the image.
COPY demo /app/demo
COPY scripts /app/scripts
ENV PORT=3000
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s \
  CMD wget -qO- "http://127.0.0.1:${PORT}/healthz" || exit 1
CMD ["wsfed-demo"]
