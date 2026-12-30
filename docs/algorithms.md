---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Which library carries each algorithm

Every algorithm below has one row in `src/crypto_table.cpp`, the only place a provider is chosen. **standard** is a released, widely used library: [libjwt](https://github.com/benmcollins/libjwt) 3.8.0 (MPL-2.0) for JWS, and [xmlsec1](https://www.aleksey.com/xmlsec/) 1.3.14 (MIT) with its OpenSSL backend for XML Signature and XML Encryption. **iya** is this library's own code on OpenSSL 3.5, kept for what no released standard library carries yet (RSASSA-PSS JWS, post-quantum and composite JWS, ML-KEM key transport with HKDF). Moving a row is a one-line change once the release in its last column exists and the vectors in `tests/vectors` pass on it; `crypto_table_tests TestEveryIyaRowNamesWhatItWaitsFor` prints that list.

The rules are this library's whichever provider runs: the key comes from the identity provider's metadata or the transmitter's JWKS by `kid`, never from the message; RSA keys of 2048 bits or more; `none` and HMAC on a Security Event Token are refused before any provider is asked, and so is `rsa-1_5` key transport; base64url segments are decoded strictly; an XML signature has exactly one Reference, to the assertion being consumed, by a same-document ID that no other element of the document carries, with only the listed transforms, and what is read afterwards is the octets the provider digested for that Reference; post-quantum XML signatures require the empty context; and every decryption failure is the one error. PSS (`PS256`, `PS384`, `PS512`) is verified by this library's code with salt length equal to the hash length. A compact token longer than 1 MiB is refused on every row, before either provider is asked; libjwt's own JSON limits (jansson's) apply in addition on the standard rows only, and this library's JSON parser reads the header and payload on both: a member named twice is refused, and JSON nesting is limited to 64 levels. The transmitter's answers (discovery, the JWKS, polls), and a JWKS passed to `iya_wsfed_jws_verify` or `VerifyCompactJws`, are read the same way.

| Algorithm | Use | Provider | Library | Moves to the standard library with |
|---|---|---|---|---|
| `RS256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `RS512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `PS256` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS384` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `PS512` | JWS, verified | iya | OpenSSL | a libjwt release that verifies RSASSA-PSS with the salt length fixed to the hash length (RFC 7518 section 3.5) |
| `ES256` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES384` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES512` | JWS, verified | standard | libjwt 3.8.0 | — |
| `ES256K` | JWS, verified | standard | libjwt 3.8.0 | — |
| `EdDSA` | JWS, verified | standard | libjwt 3.8.0 | — |
| `Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with the RFC 9864 fully-specified name Ed25519 |
| `ML-DSA-44` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-65` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `ML-DSA-87` | JWS, verified | iya | OpenSSL | a libjwt release with ML-DSA (RFC 9964) on by default, not behind the experimental WITH_ML_DSA |
| `SLH-DSA-SHA2-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `SLH-DSA-SHAKE-128s` | JWS, verified | iya | OpenSSL | a libjwt release with SLH-DSA in JOSE (draft-ietf-cose-sphincs-plus) |
| `ML-DSA-44-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES256` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-ES384` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-44-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-65-Ed25519` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `ML-DSA-87-Ed448` | JWS, verified | iya | OpenSSL | a libjwt release with draft-ietf-jose-pq-composite-sigs |
| `rsa-sha256` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `rsa-sha384` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `rsa-sha512` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ecdsa-sha256` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ecdsa-sha384` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-44` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-65` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `ml-dsa-87` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `slh-dsa-sha2-128s` | XML Signature, verified | standard | xmlsec1 1.3.14 | — |
| `rsa-sha256` | XML Signature, signed | standard | xmlsec1 1.3.14 | — |
| `rsa-oaep` | XML Encryption, content key | standard | xmlsec1 1.3.14 | — |
| `rsa-oaep-mgf1p` | XML Encryption, content key | standard | xmlsec1 1.3.14 | — |
| `kw-aes256` | XML Encryption, content key | standard | xmlsec1 1.3.14 | — |
| `ml-kem-512` | XML Encryption, content key | iya | OpenSSL | an xmlsec1 release with ML-KEM followed by the HKDF KeyDerivationMethod (xmlsec1 1.3.14 uses the ML-KEM shared secret as the content key; iya-sts derives the content key from it with HKDF) |
| `ml-kem-768` | XML Encryption, content key | iya | OpenSSL | an xmlsec1 release with ML-KEM followed by the HKDF KeyDerivationMethod (xmlsec1 1.3.14 uses the ML-KEM shared secret as the content key; iya-sts derives the content key from it with HKDF) |
| `ml-kem-1024` | XML Encryption, content key | iya | OpenSSL | an xmlsec1 release with ML-KEM followed by the HKDF KeyDerivationMethod (xmlsec1 1.3.14 uses the ML-KEM shared secret as the content key; iya-sts derives the content key from it with HKDF) |
| `aes256-gcm` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |
| `aes128-gcm` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |
| `aes256-cbc` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |
| `aes128-cbc` | XML Encryption, content | standard | xmlsec1 1.3.14 | — |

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
