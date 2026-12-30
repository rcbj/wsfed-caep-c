# wsfed-caep

Server-side WS-Federation 1.2 passive relying party for C and C++. One implementation, in C++17, lives in this repository. C++ classes are that implementation. `include/iya_wsfed.h` declares the same operations as `extern "C"`. Those functions are defined in this library and call the C++ classes. C callers and C++ callers link one library binary.

The library accepts SAML 2.0 bearer assertions, reads identity-provider federation metadata, writes relying-party metadata, verifies XML signatures, decrypts encrypted assertions, and remembers assertion ids so a bearer token cannot be replayed. A Shared Signals poll receiver for CAEP and RISC is included. The relying party does not start that receiver.

Version 0.4.0. License: MIT. `develop` and `main` are the same commit when this tree is published.

## Call surfaces

C++:

```cpp
#include "iya/wsfed.hpp"

auto party = iya::wsfed::RelyingParty::FromFile("wsfed.json", "");
iya::wsfed::RelyingParty::LoginOptions options;
options.relay_state = std::string("/");
auto request = party.Login(options);
auto who = party.HandleReply("POST", "/wsfed", body, {request.id});
```

C, the same library:

```c
#include "iya_wsfed.h"

iya_wsfed_error err = {0};
iya_wsfed_party *party = iya_wsfed_party_create(json, "", &err);
iya_wsfed_login_request *request = iya_wsfed_begin_login(party, NULL, &err);
```

A C function logs once with `fprintf(stderr, ...)` and returns an error. The C++ method throws `std::runtime_error` with that message and does not log a second time.

## Configuration

JSON keys: `realm`, `replyUrl`, `idpMetadata`, `privateKey`, `certificate`, `allowCbcEncryption`, `idpCa`, `idpEntityId`, `clockSkewSeconds`, `wantAssertionsEncrypted`, `allowUnsolicited`, `requestTokenType`, `signals`, `ssf`, `pep`. `file:` and `env:` prefixes are accepted. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`. A `pep` section turns on the embedded iya-sts remote PEP ([docs/remote-pep.md](docs/remote-pep.md)); without it every decision is unavailable.

**The PEP is optional (`-DIYA_WSFED_PEP`, default `ON`).** With it on, CMake fetches [iya-pep-c](https://github.com/rcbj/iya-pep-c) pinned at commit `31cf567c38acb220a7768c2dda0df8b81fb196f7` (never a branch) and links `iya::pep`. `-DIYA_WSFED_PEP=OFF` builds the library without iya-pep-c, and a configuration with a `pep` section is then refused at load with `pep is configured, and this build has no embedded PEP (build with -DIYA_WSFED_PEP=ON)`. The installed header `iya/wsfed_build.h` defines `IYA_WSFED_PEP` as 1 or 0, so a consumer sees the C++ PEP members (`RelyingParty::pep()`, `Decide`, `DecideSession`, `SignalsReceiver::Options::pep`) only when the library has them; `iya_wsfed_has_pep()` answers the same in C. The Conan option is `pep` (default `True`). The test and demo images build with it on, and the test image also builds and tests it off.

`ssf.clientCertificate` and `ssf.clientKey` are the receiver's own TLS client identity. A blank string is absent, the two go together, and they must be a certificate and its key (any key type); otherwise the load fails with `ssf.clientCertificate and ssf.clientKey are not a TLS client identity: ...`.

Sign-in uses `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`.

`signals` omitted or `true` is on. The resolved configuration omits the key in that case (`signals_set` stays false) and the receiver runs when a transmitter is configured. `false` is stored, does not start a receiver, and does not require transmitter metadata. Any other value is refused with `signals must be true or false`.

What the library verifies and what it signs are under [Signature algorithms](docs/algorithms.md#signature-algorithms); what it decrypts is under [Encryption algorithms](docs/algorithms.md#encryption-algorithms). Success status is `urn:oasis:names:tc:SAML:2.0:status:Success`. The cryptography goes through one algorithm table (`src/crypto_table.cpp`, listed in [Signature and encryption algorithms](docs/algorithms.md#which-library-carries-each-algorithm)): [xmlsec1](https://www.aleksey.com/xmlsec/) 1.3.14 (MIT) with its OpenSSL backend verifies, signs and decrypts XML, [libjwt](https://github.com/benmcollins/libjwt) 3.8.0 (MPL-2.0) verifies JWS, and this library's own code on OpenSSL 3.5 carries the post-quantum rows those releases do not have yet. Both are found through pkg-config; where the system does not package those versions, `scripts/build-crypto-deps.sh <prefix>` builds them from their release archives, pinned and checksummed, as the Docker image does. libxml2 parses XML. The JSON parser and the HTTP/1.1 client are in this repository.

**Plain http (#14).** Federation metadata from a URL and every Shared Signals transmitter call (configuration, JWKS, stream and poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`); a URL with userinfo is never loopback, and a URL with whitespace or a control character is refused. The error keeps the fetch's code (`metadata`, `ssf`) and names the scheme and host only. There is no opt-out. The relying party's own realm and reply URL may stay http; they are never fetched.

## Signature and encryption algorithms

What this library verifies, what it signs, and what it encrypts or decrypts is in [Signature and encryption algorithms](docs/algorithms.md).

## Tests

```bash
docker build --target test .
```

The suite runs in the `test` stage. It does not run on `docker build .`. The stage then builds the suite again with ThreadSanitizer and runs it through `tests/tsan.sh`, which skips TSan out loud where the kernel's ASLR entropy (`vm.mmap_rnd_bits` 32) stops a TSan binary starting; CI lowers it to 28 and passes `--build-arg TSAN=required`, so CI never skips. Locally, `docker run --rm --security-opt seccomp=unconfined <test image> sh -c 'TSAN=required sh tests/tsan.sh build-tsan'` runs it. The `concurrency_*` tests (`tests/concurrency.cpp`) are the concurrency suite: several users at once, one-time values, the shared session index, the Shared Signals receiver's lifetime, and the demo.

## Thread safety

A web application serves many request threads; this is what each object allows.

- **`RelyingParty` (C: `iya_wsfed_party`)**: one per application, shared by every request thread after it is made. `Login`, `HandleReply`, `Logout`, `IsSignOutCleanup`, `Metadata`, `Decide` and `DecideSession` may run at once. The assertion-id replay cache is checked and recorded in one step: the same response posted twice at once signs in exactly once.
- **A sign-in in progress is bound to the browser that started it.** `Login`'s request id goes in that browser's own cookie (the demo signs it), and `HandleReply` accepts a response only for the ids that browser presents. Keep it per browser, never in a process-wide "current request".
- **`SignalsReceiver` (C: `iya_wsfed_receiver`)**: one per application, shared. `Track`, `Untrack`, `IsTracked`, `SessionsByPerson`, `StreamId`, `GetSubjectsHealth`, `On` and `PollOnce` may be called from any thread at once. Track and Untrack of one person are serialized, so the Add and Remove Subject calls reach the transmitter in the order the sessions changed.
- **Handlers and `onEndSessions` run on the receiver's poll thread** (or the thread calling `PollOnce`). They must not block, and must not wait for a lock the application holds while it calls `Untrack` or `Stop`: that is a deadlock. `Stop` joins the poll thread, so once it returns no handler runs; a handler that calls `Stop` (or destroys the receiver) returns at once and the thread ends when the handler does.
- **C getters.** `iya_wsfed_receiver_person_id` and `iya_wsfed_receiver_stream_id` return a copy the caller frees with `iya_wsfed_string_free`; nothing they return points into the receiver. `iya_wsfed_receiver_person_count` and `person_id` each look afresh, so between the two a session can come or go (`person_id` is then NULL past the end) but the answer is never another person's session. The other `const char *` getters point into an object that does not change after it is made (`iya_wsfed_party`, `iya_wsfed_login`, `iya_wsfed_keypair`, an HTTP response) and live as long as it; strings returned as `char *` are freed with `iya_wsfed_string_free`.
- **`iya_wsfed_login`, `LoginResult`**: one browser's sign-in. Keep it in that browser's session; it is not shared.
- **`HttpServer`**: the two-argument constructor serves one connection at a time; `HttpServer(handler, &port, max_concurrent)` serves up to that many at once, each with receive and send timeouts, and then the handler must be thread-safe.
- **What the receiver and the replay cache hold is sealed.** Each tracked session is an AES-256-GCM row under a random in-memory key, found by HMAC; one tracked 30 days ago (or idle for an opt-in idle timeout) is no longer tracked; `Options::also_end_on` (`iya_wsfed_receiver_end_on`) adds ending events such as `credential-change`. The replay cache keeps HMACs of assertion ids. [What the library caches](docs/token-cache.md) lists every default and the opt-in `HardenProcess`.
- **Sessions are this application's.** WS-Federation issues no refresh token, so there is no refresh to single-flight; a shared session store only needs its own lock, and ending a session must remove it from that store and `Untrack` it.

The demo serves up to 32 requests at once, keeps each browser's sign-in under its own signed cookie, and ends, on a session-revoked event, only the sessions whose person (or email) the event names; it shows every accepted event on `/live-status` to every signed-in browser.

**libxml2 and the process.** xmlsec1 is initialised once, on the library's first use. On libxml2 older than 2.13 (Debian trixie's 2.12 among them), that installs xmlsec1's no-XXE external entity loader process-wide (`xmlSetExternalEntityLoader`): from then on every libxml2 parse in the process, the application's own included, refuses an external entity or DTD subset other than the initial document, and the application must not clear libxml2's loader before the library's first use. On libxml2 2.13 and later nothing process-wide is installed and xmlsec1 uses the XML_PARSE_NO_XXE parser option.

## Live iya-sts test and the nightly suite

```bash
python3 scripts/live_iya_sts.py
```

The script starts the latest `main` of iya-sts in a container (memory mode, no persistence, no clustering), registers the demo with it, signs in through the demo, emits CAEP `credential-change` and then `session-revoked`, and requires the demo's `GET /live-status` to show both, the second one with the local session ended. It prints JSON ending in `"ok": true`. `IYA_STS_URL` uses an iya-sts that is already running (and does not stop it), `IYA_STS_IMAGE` starts a fresh container from that image, and otherwise iya-sts `main` is cloned and built. `LIVE_STS_PORT` (default 18529) and `LIVE_DEMO_PORT` (default 18629) are the host ports. The library and the demo build and run only in containers; the script needs the host's `python3` (standard library) and Docker. `--pep` (or `LIVE_PEP=1`) registers a central PEP, checks `GET /orders/42` and `GET /attribute-protected`, then restarts the demo in local mode and checks the same pages, including a policy change carried by `pep-policies-changed`. The printed JSON then also has `pep.central` and `pep.local`.

`GET /live-status` answers `{"signedIn", "subject", "receiver", "events": [{"type", "jti"}]}` and, when a `pep` section is configured, a `pep` object after `events`. It never carries a token or an assertion. iya-sts `main` puts the assertion id in `SessionIndex`, so a `session-revoked` event matches no tracked session; the demo then ends its one local session and untracks it.

`.github/workflows/nightly.yml` runs the unit suite and the live script every day at 07:54 UTC (`54 7 * * *`), and on demand. Push and pull-request CI stays in `tests.yml`.

## The iya-sts trust chain (`idpCa`)

`idpCa` (demo default `file:generated/idp-ca.pem`, relative to `demo/`) is iya-sts's TLS listener CA trust chain. `scripts/configure_iya_sts.py` writes it on every run through `scripts/trust_chain.py`: the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain presented in the TLS handshake when that is missing. It prints the path, the anchor's subject and its SHA-256. `python3 scripts/trust_chain.py --idp <url>` does only that step.

The install script never prints a generated test-user password: it writes it to `demo/generated/<user>.password` (created mode 0600) and prints only that path. No line it or the live script prints carries anything derived from a password or secret.

The library loads every PEM block of `idpCa` into its OpenSSL trust store, so the path ends at the self-signed Root, and it verifies that the listener's certificate names the host in the URL: a DNS name against a DNS SAN, an IP literal (such as `127.0.0.1`) against an IP SAN. A certificate that chains to the trusted root but does not name the host is refused.

The demo image build copies `demo/` after compiling, and `.dockerignore` admits only `demo/generated/idp-ca.pem` from `demo/generated`, so the image carries the chain at `/app/demo/generated/idp-ca.pem` with no bind mount. Keys, secrets and metadata stay out of the image. A build before the install script has run still succeeds; the image then has no chain. Rebuild the image after re-running the install script against a different iya-sts.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

The demo web app is not part of the library: it is the `iya_wsfed_demo` target (`src/demo.cpp`), built for `wsfed-demo` and the tests and never installed.

`PORT` defaults to 3000. `GET /healthz` returns `200` and the body `ok` before the identity provider is dialed. Loopback realm and reply URLs follow the running port. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The page links to `/login`, which redirects with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL handles the POST and sign-out cleanup. `POST /logout` signs out. Signed in, the bar links Home, Order 42 and Attribute-protected. `GET /orders/42` and `GET /attribute-protected` are 401 without a sign-in; with a `pep` section they answer the PEP's status (200 only for a Permit, otherwise 403). `GET /live-status` reports the sign-in and accepted Shared Signals events as JSON, without tokens. `GET /pep-status` is the PEP's status as JSON, or `{"configured":false}`, for a signed-in browser; it is 401 signed out. Demo JSON uses `file:` placeholders and omits `signals`. Do not commit `demo/generated`.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-c-demo \
  wsfed-caep generate-keys --config demo/wsfed.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-c-demo \
  wsfed-caep metadata --config demo/wsfed.json
```

`wsfed-caep generate-keys` writes `CN=wsfed-caep-c demo RP` (or `--cn`), an OU of the realm cut at 64 characters, and a URI SAN of the realm; `--cn` changes only the common name. The realm is `--realm`, else the configuration's `realm` moved as the demo moves it: `--public-url` (or `PUBLIC_URL`) replaces its origin, else `PORT` replaces a loopback port. Key generation is the `wsfed-caep` command in the demo image.

`python scripts/configure_iya_sts.py` registers the demo with iya-sts and writes its listener CA trust chain where `idpCa` names it (see above); rebuild the demo image afterwards. The container `PORT` wins over the shell `PORT`. The script calls `wsfed-caep` on `PATH` for key generation and does not import a Python protocol package.

**Transaction identifiers.** In product mode iya-sts's `transactions.enforce` is `on`, and it refuses an `/admin-api` operation its index marks (`transaction: {"type":"api"}`, such as `roles/add-member` and `users/set-password`) unless the call carries an `Iya-Transaction-ID`. The install script reads `GET /admin-api` once and, before each marked call, creates a fresh identifier (`POST /admin-api/transactions` `{"operation":"<operationId>","type":"api"}`) with the same access token that makes the call, and sends it as that header; each identifier is used once and never printed. With no index, or a create iya-sts refuses (an older iya-sts answers 403 `transaction_forbidden`), the call goes without the header, which runs under `warn` or `off`. If it is then refused with `transaction_required`, the script stops and says what to do: run an iya-sts that lets a client-credentials token create an identifier (rcbj/iya-sts#2761), or set the realm's `transactions.enforce` to `warn`.

**Cookie names.** The demo's session cookie is `wsfed_caep_c_sid` and its sign-in request cookie `wsfed_caep_c_pending`, names no other demo uses: browsers do not separate cookies by port, so two demos on one host under a shared name such as `sid` would overwrite each other's sign-in.

`Dockerfile` and comment-free `docker-compose.yml` use image `wsfed-caep-c-demo`, `network_mode: host`, `ENV PORT=3000`, and a health check of `http://127.0.0.1:${PORT}/healthz`. Compose does not publish host port 3000.

## Using it from CMake

The build installs the library, its public headers and a CMake package. It builds static by
default and shared with `-DBUILD_SHARED_LIBS=ON`; `-DIYA_WSFED_BUILD_TESTS=OFF -DIYA_WSFED_BUILD_PROGRAMS=OFF`
builds the library alone (both are on only when this is the top-level project). Then:

```cmake
find_package(iya_wsfed REQUIRED)
target_link_libraries(app PRIVATE iya::wsfed)
```

The package finds the library's own dependencies, and the target carries the include
directory and C++17. The Docker test stage checks this: it installs the static and the shared
library and builds the C++ smoke test against each through `find_package` (`tests/package/`).

A pull request merged into `main` releases the library after the test workflow succeeds on that commit: `release.yml` tags `v<VERSION>` and makes a GitHub Release, whose source archive is what a package recipe (such as a ConanCenter one) builds from. A direct push does not release. A tag that already exists stays. A pull request into `main` that changes the library must raise `VERSION`, which the CMake project, the package and the tag all read: `version-check.yml` fails it otherwise, so the bump lands on `develop` first. `release.yml` then tags the merge commit on `main`, and a change to tests, the demo, or the docs releases nothing.

## Using it from Conan

`conanfile.py` at the root of this repository builds the library from the checkout and puts
the package `iya-wsfed-caep` in your local Conan cache (Conan 2, a C++17 profile). Clone a release
tag and create it:

```sh
git clone --branch v0.1.2 https://github.com/rcbj/wsfed-caep-c.git
conan create wsfed-caep-c --version=0.1.2 --build=missing
```

`--version` may be left out, since the recipe reads `VERSION`; given, it must match.
`-o "iya-wsfed-caep/*:shared=True"` builds the shared library; the recipe refuses Windows, which
the library does not support yet. A project then requires it like any other package:

```
[requires]
iya-wsfed-caep/0.1.2

[generators]
CMakeDeps
CMakeToolchain
```

and finds it with `find_package(iya_wsfed REQUIRED)` as above. The package is not on
ConanCenter: its maintainers asked for a longer history before including it. `conan/` keeps
the ConanCenter-layout recipe, which builds from the release archive instead of a checkout.
