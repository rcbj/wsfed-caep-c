# wsfed-caep

Server-side WS-Federation 1.2 passive relying party for C and C++. One implementation, in C++17, lives in this repository. C++ classes are that implementation. `include/iya_wsfed.h` declares the same operations as `extern "C"`. Those functions are defined in this library and call the C++ classes. C callers and C++ callers link one library binary.

The library accepts SAML 2.0 bearer assertions, reads identity-provider federation metadata, writes relying-party metadata, verifies XML signatures, decrypts encrypted assertions, and remembers assertion ids so a bearer token cannot be replayed. A Shared Signals poll receiver for CAEP and RISC is included. The relying party does not start that receiver.

Version 0.3.0. License: MIT. `develop` and `main` are the same commit when this tree is published.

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

What the library verifies and what it signs are under [Signature algorithms](#signature-algorithms); what it decrypts is under [Encryption algorithms](#encryption-algorithms). Success status is `urn:oasis:names:tc:SAML:2.0:status:Success`. OpenSSL performs the cryptography. libxml2 parses XML and performs exclusive canonicalization. The JSON parser and the HTTP/1.1 client are in this repository.

**Plain http (#14).** Federation metadata from a URL and every Shared Signals transmitter call (configuration, JWKS, stream and poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`); a URL with userinfo is never loopback, and a URL with whitespace or a control character is refused. The error keeps the fetch's code (`metadata`, `ssf`) and names the scheme and host only. There is no opt-out. The relying party's own realm and reply URL may stay http; they are never fetched.

## Signature algorithms

### Verified

`src/sigalg.cpp` verifies every signature an iya-sts identity provider can put on what this library receives, on OpenSSL. The verifier chooses the algorithm from its own list and the key, never from the token alone. JWS rows are Security Event Tokens on the Shared Signals stream (`VerifyCompactJws`, C `iya_wsfed_jws_verify`). XML Signature rows are the SAML 2.0 assertion inside the sign-in response's RSTR (`HandleReply`, and `VerifyEnveloped` / `iya_wsfed_signature_verifies`).

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key of 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | `RSA` key of 2048 bits or more; MGF1 SHA-256, salt = hash length |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | as `PS256`, SHA-384 |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | as `PS256`, SHA-512 |
| `ES256` | JWS, ECDSA P-256 SHA-256 | Security Event Tokens | `EC` key, `crv` `P-256`; signature raw `r \|\| s`, never DER |
| `ES384` | JWS, ECDSA P-384 SHA-384 | Security Event Tokens | `EC` key, `crv` `P-384`; raw `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 SHA-512 | Security Event Tokens | `EC` key, `crv` `P-521`; raw `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 SHA-256 (RFC 8812) | Security Event Tokens | `EC` key, `crv` `secp256k1`; refused with a clear error if the OpenSSL build lacks the curve |
| `EdDSA` | JWS, PureEdDSA (RFC 8037) | Security Event Tokens | `OKP` key; Ed25519 or Ed448, the key's `crv` decides (Ed448 with an empty context) |
| `Ed25519` | JWS, PureEdDSA on Ed25519 | Security Event Tokens | `OKP` key, `crv` `Ed25519` only. iya-sts does not emit this name in JOSE; the suite signs its own token to prove it |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens | `AKP` key; draft -07 |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens | `AKP` key; draft -03 and -07 |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens | `AKP` key; draft -03 name |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens | `AKP` key; draft -03 name; SHAKE256 pre-hash of 64 octets |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 SHA-256 (RFC 9231) | SAML assertion in the RSTR | RSA certificate key of 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA SHA-384 | SAML assertion in the RSTR | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA SHA-512 | SAML assertion in the RSTR | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA SHA-256 (RFC 9231) | SAML assertion in the RSTR | EC certificate key of 256 bits or more (P-256, P-384, P-521); SignatureValue raw `r \|\| s`, DER also read. See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA SHA-384 | SAML assertion in the RSTR | as `ecdsa-sha256` |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | SAML assertion in the RSTR | ML-DSA-44 certificate key (RFC 9881); pure, empty context, over the canonical SignedInfo |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | SAML assertion in the RSTR | ML-DSA-65 certificate key |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | SAML assertion in the RSTR | ML-DSA-87 certificate key |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | SAML assertion in the RSTR | SLH-DSA-SHA2-128s certificate key (RFC 9909); pure, empty context |

- **Composites** (draft-ietf-jose-pq-composite-sigs): the -07 and -03 encodings of the ECDSA public key (`0x04 || x || y` and `x || y`) are both accepted, and both halves must verify; the ML-DSA half takes the composite Label as its FIPS 204 context. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. `ML-DSA-44`/`-65`/`-87` are registered (RFC 9964), as are `ES256K` (RFC 8812) and `EdDSA` (RFC 8037); the `SLH-DSA-*` JWS names and the composite names are draft names.
- **XML URIs**: the RSA and ECDSA URIs are RFC 9231. The `http://www.w3.org/2026/08/xmldsig-more#` URIs come from an individual Internet-Draft (draft-eastlake-rfc9231bis-xmlsec-uris-11) and may change. There is no composite XML method.
- **Keys**: a Security Event Token's key comes from the transmitter's JWKS, chosen by `kid`, and must fit the algorithm: `kty`, the EC curve, the OKP `crv`, and an `AKP` key's `alg` (an AKP key is bound to one algorithm); a key with `use` other than `sig` is skipped. RSA under 2048 bits is refused in JWS and XML. An XML signature is checked only against the identity provider's signing certificates from its federation metadata (or the certificate given to `VerifyEnveloped`), never against the KeyInfo certificate. Accepted certificate keys: RSA of 2048 bits or more, EC of 256 bits or more (P-256, P-384, P-521; the curve is not tied to the method's hash), ML-DSA-44/65/87 and SLH-DSA-SHA2-128s, each only for its own method. DigestMethod is read from the document: SHA-256, SHA-384 or SHA-512.
- **Refused**: an `alg` outside the list (the error lists the accepted ones), `none`, `HS256`/`HS384`/`HS512`, the RFC 9864 names `Ed448` and `ESP256`/`ESP384`/`ESP512`, DER ECDSA signatures in JWS, SHA-1 XML methods and digests, and any other SignatureMethod.
- **Canonicalization**: SignedInfo may use exclusive or inclusive C14N (with or without comments). A Reference whose Transforms list no canonicalization is canonicalized with inclusive Canonical XML 1.0, the XMLDSig default (section 4.4.3.2), with the namespaces in scope at the signed element.
- **rcbj/iya-sts#2692**: iya-sts's ECDSA XML signatures list only the enveloped-signature transform and omit exclusive C14N. Until that is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested, and in WS-Federation it is always nested in the RSTR, so an iya-sts realm signing assertions with ECDSA cannot sign in to this relying party. The library follows XML Signature and does not work around it; RSA and post-quantum signatures are not affected.
- **Runtime**: OpenSSL 3.5 or later (Apache-2.0) provides every algorithm, including ML-DSA, SLH-DSA and the FIPS 204 context string. CMake asks for it (`find_package(OpenSSL 3.5)`), the Conan recipe requires `openssl/[>=3.5 <4]`, the code does not compile against older headers, and a process that loads an older `libcrypto` at run time refuses a post-quantum signature with "needs OpenSSL 3.5 or later; this process runs …". libxml2 (2.12 or later in the Conan recipe) parses and canonicalizes XML. C++17. The Docker images are Debian trixie (OpenSSL 3.5).
- **Interop**: `tests/vectors` holds vectors made by iya-sts's signer (data only). `tests/sig_vectors.cpp` runs them through `VerifyCompactJws` and `VerifyEnveloped`: every valid one verifies, every altered one is refused with the `signature` error, and `TestEveryListedAlgorithmHasAPassingVector` fails if any algorithm or SignatureMethod on the list has no vector that verifies.

### Signed by the library

The relying party itself signs nothing on the wire. A sign-in request (`Login`, `wa=wsignin1.0`) is a plain query string, with no signature parameter. The relying-party metadata (`Metadata`) is not signed. A sign-out cleanup (`IsSignOutCleanup`) is only recognised. The library offers one signing call to the application, and the embedded PEP signs its own credentials when a `pep` section is configured:

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| An enveloped XML Signature on a caller-supplied element (`SignEnveloped`, C `iya_wsfed_sign`) | SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (RSA PKCS#1 v1.5) only; DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`; CanonicalizationMethod and the Reference's second Transform `http://www.w3.org/2001/10/xml-exc-c14n#`, after `http://www.w3.org/2000/09/xmldsig#enveloped-signature`; KeyInfo carries the X.509 certificate given | the only choice | RSA private key of 2048 bits or more in unencrypted PEM; any other key is refused | Not configurable. The caller passes the element ID, key and certificate. The signature goes after the element's `saml:Issuer` |
| The embedded PEP's RFC 7523 client assertion and its RFC 9449 DPoP proofs (`iya-pep-c` at the pinned commit, `SigningKey`) | `ES256` for an EC P-256 key; `RS256` for an RSA key | follows the key | EC P-256 or RSA of 2048 bits or more; any other key is refused at load | `pep.assertionKey` ([docs/remote-pep.md](docs/remote-pep.md)). It must not be `privateKey` or the Shared Signals TLS client key |

`CreateSelfSignedKeyPair` (C `iya_wsfed_generate_keys`) makes an RSA key (3072 bits when `bits` is 0; under 2048 is refused) and a self-signed X.509 certificate signed with RSA PKCS#1 v1.5 SHA-256, key usage `digitalSignature, keyEncipherment`. `wsfed-caep generate-keys --type` also makes EC P-256/P-384/P-521 keys (self-signed ECDSA SHA-256, key usage `digitalSignature, keyAgreement`) and ML-KEM-512/768/1024 keys (keyUsage `keyEncipherment`; an ML-KEM key cannot sign, so a P-256 key made for the purpose and then discarded issues the certificate). The subject key identifier is the SHA-1 of the subjectPublicKey bit string (for RSA, the PKCS#1 public key; an identifier, not a signature).

## Encryption algorithms

The library encrypts nothing. It decrypts what the identity provider encrypts to the relying party's `certificate`, with `privateKey`: RSA of 2048 bits or more, EC P-256/P-384/P-521, or ML-KEM-512/768/1024 (`xmlenc::check_decryption_key`, applied when the configuration is read). `src/encryption.cpp` (`decrypt_element`, `content_key`) reads the XML; `src/xmlenc.cpp` does the cryptography on OpenSSL 3.5.

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion`, or a bare `xenc:EncryptedData`, in the RSTR (`HandleReply`); `saml:EncryptedID` in the Subject; `saml:EncryptedAttribute` | From the first `xenc:EncryptedKey`. **RSA**: `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`; OAEP DigestMethod SHA-1 (the default when absent), `xmlenc#sha256`, `xmldsig-more#sha384`, `xmlenc#sha512`; MGF (`xenc11#rsa-oaep` only) `mgf1sha1` (default), `mgf1sha256`, `mgf1sha384`, `mgf1sha512`, any combination. **EC**: `http://www.w3.org/2001/04/xmlenc#kw-aes256` under `xenc:AgreementMethod` `http://www.w3.org/2009/xmlenc11#ECDH-ES` with `ConcatKDF` (SHA-256/384/512) and the originator's `dsig11:ECKeyValue` (checked on the curve). **ML-KEM**: `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` with `KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf` (PRF hmac-sha256/384/512, no salt, `Info`, `KeyLength` the cipher's): the HKDF output is the content key (draft-eastlake-rfc9231bis-xmlsec-uris; OUTBOUND_SPEC section 10) | `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `#aes128-gcm` (12-octet IV, 16-octet tag); with `allowCbcEncryption: true` also `http://www.w3.org/2001/04/xmlenc#aes256-cbc`, `#aes128-cbc` (XML Encryption padding: the last octet is the count, 1 to 16; the others are not checked) | `rsa-1_5`; `kw-aes128`/`kw-aes192`; ECDH-ES without ConcatKDF; ML-KEM without HKDF or with a KeyLength that is not the cipher's; a key of another type than the `EncryptedKey` names; AES-192 and AES-CBC without the opt-in; any other content method; a missing EncryptedKey | `privateKey`, `certificate`, `allowCbcEncryption` (default `false`). `wantAssertionsEncrypted: true` refuses a plain assertion |

- **One error**: every cryptographic failure (a wrong key, an altered `CipherValue`, a bad tag, a bad key unwrap, bad CBC padding, a CBC result that is not an XML element) is the same `decryption` error, "the encrypted data could not be decrypted with this relying party's key". An RSA-OAEP failure continues with a random content key and fails where every other failure does.
- **Published in metadata** (`write_rp_metadata`): with `certificate` set, a `KeyDescriptor use="encryption"` carries it, and `EncryptionMethod` lists exactly what is accepted: the content ciphers (CBC only with `allowCbcEncryption`), then the key management of the key's type (RSA: `rsa-oaep`, `rsa-oaep-mgf1p`; EC: `ECDH-ES`, `kw-aes256`; ML-KEM: its `ml-kem-*` URI).
- **iya-sts**: as of the outbound specification, iya-sts encrypts no WS-Federation token (it encrypts SAML 2.0 assertions to SAML SPs), so these methods are for an identity provider that does; the decryption is the same code the SAML vectors test.
- **An ML-KEM `privateKey`** cannot authenticate TLS: set `ssf.clientCertificate` and `ssf.clientKey` for the Shared Signals receiver. Make one with `wsfed-caep generate-keys --type ml-kem-768`, or with OpenSSL 3.5 (any key may issue the certificate; only its public key is used):

  ```sh
  openssl genpkey -algorithm ML-KEM-768 -out rp.key
  openssl pkey -in rp.key -pubout -out rp.pub
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out issuer.key
  printf '[e]\nkeyUsage=critical,keyEncipherment\n' > kem.cnf
  openssl x509 -new -key issuer.key -force_pubkey rp.pub -subj "/CN=wsfed-caep-c RP" -days 1095 -extfile kem.cnf -extensions e -out rp.crt
  ```
- **Interop**: `tests/outbound.cpp` decrypts every assertion in `tests/vectors/outbound/xmlenc` (encrypted by iya-sts's own code: ML-KEM-512/768/1024, EC P-256, RSA `rsa-oaep` and `rsa-oaep-mgf1p`) and checks that another key of the same type or an altered byte fails with the one error; `TestEveryDecryptedAlgorithmHasAPassingCase` fails when a method this library accepts has no passing case.

There is no JWE: Security Event Tokens are signed JWS only. TLS (metadata, the Shared Signals transmitter, the PEP) is OpenSSL's, through the HTTP client.

**Other cryptography**: the sign-in request id carried in `wctx` is 20 octets from OpenSSL's CSPRNG (`RAND_bytes`, `random_hex`), as is the self-signed certificate's serial. The replay cache stores the identity provider's entityID and the assertion ID as given, not hashed. Key thumbprints that keep the PEP's key separate are RFC 7638 SHA-256 (`iya::pep::PemThumbprint`). The embedded PEP's DPoP proofs carry `ath` (SHA-256 of the access token). The library makes no session cookie; that is the application's.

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
- **Sessions are this application's.** WS-Federation issues no refresh token, so there is no refresh to single-flight; a shared session store only needs its own lock, and ending a session must remove it from that store and `Untrack` it.

The demo serves up to 32 requests at once, keeps each browser's sign-in under its own signed cookie, and ends, on a session-revoked event, only the sessions whose person (or email) the event names; it shows every accepted event on `/live-status` to every signed-in browser.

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
