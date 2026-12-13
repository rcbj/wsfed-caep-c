// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "json.hpp"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <memory>
#include <string>
#include <vector>

namespace iya::wsfed {

struct PKey {
  EVP_PKEY *key = nullptr;
  explicit PKey(EVP_PKEY *k = nullptr) : key(k) {}
  ~PKey() {
    if (key) EVP_PKEY_free(key);
  }
  PKey(const PKey &) = delete;
  PKey &operator=(const PKey &) = delete;
};

struct Cert {
  X509 *cert = nullptr;
  explicit Cert(X509 *c = nullptr) : cert(c) {}
  ~Cert() {
    if (cert) X509_free(cert);
  }
  Cert(const Cert &) = delete;
  Cert &operator=(const Cert &) = delete;
};

std::shared_ptr<PKey> load_private_key(const std::string &pem);
std::shared_ptr<Cert> load_certificate(const std::string &pem);
bool key_matches(const PKey &key, const Cert &cert);
// Why cert_pem and key_pem are not a TLS client identity (any key type), or "".
std::string client_identity_problem(const std::string &cert_pem, const std::string &key_pem);
std::string cert_pem(X509 *cert);
std::string private_pem(EVP_PKEY *key);
std::string cert_common_name(X509 *cert);

KeyPairPem create_self_signed(const std::string &common_name, int days, int bits);
// CN, then an optional OU and a URI SAN. create_self_signed is CN only.
KeyPairPem create_named_key(const std::string &common_name, const std::string &organizational_unit,
                            const std::string &san_uri, int days, int bits);
// The key types create_typed_key makes: rsa (bits, 2048 or more), ec-p256/384/521, ml-kem-512/768/1024.
const std::vector<std::string> &key_types();
// A key of type and its certificate (an ML-KEM certificate is issued by a throwaway P-256 key,
// keyUsage keyEncipherment).
KeyPairPem create_typed_key(const std::string &type, const std::string &common_name, const std::string &organizational_unit,
                            const std::string &san_uri, int days, int bits);

std::vector<unsigned char> sha256_bytes(const std::string &data);
std::vector<unsigned char> sha384_bytes(const std::string &data);
std::vector<unsigned char> sha512_bytes(const std::string &data);
std::vector<unsigned char> digest_bytes(const std::string &name, const std::string &data);

std::vector<unsigned char> rsa_sign_pkcs1(EVP_PKEY *key, const EVP_MD *md, const unsigned char *digest, size_t len);
bool rsa_verify_pkcs1(EVP_PKEY *key, const EVP_MD *md, const unsigned char *digest, size_t dlen,
                      const unsigned char *sig, size_t slen);
bool rsa_verify_pss(EVP_PKEY *key, const EVP_MD *md, const unsigned char *digest, size_t dlen,
                    const unsigned char *sig, size_t slen);

EVP_PKEY *jwk_public(const Json &jwk);
bool jws_verify_key(EVP_PKEY *key, const std::string &alg, const std::string &data, const std::vector<unsigned char> &sig);

}  // namespace iya::wsfed
