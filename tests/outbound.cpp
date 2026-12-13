// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// What the relying party decrypts: every assertion in tests/vectors/outbound/xmlenc
// (encrypted by iya-sts's own code to ML-KEM-512/768/1024, EC P-256 and RSA
// certificates) decrypts with its key, and fails with the one error under another key
// of the same type or with an altered byte; AES-CBC needs allowCbcEncryption and uses
// XML Encryption's padding; the metadata advertises exactly what is accepted for the
// key's type; the key rules and key generation (the defects: no RSA minimum, CBC
// accepted, "node:crypto" in an error, the metadata's fixed list).

#include "b64.hpp"
#include "crypto.hpp"
#include "detail.hpp"
#include "xmlenc.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <dirent.h>

#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef OUTBOUND_VECTORS_DIR
#error "OUTBOUND_VECTORS_DIR names tests/vectors/outbound"
#endif

namespace wsfed = iya::wsfed;

namespace {

int failures = 0;

void check(bool ok, const std::string &what) {
  if (!ok) {
    failures++;
    std::cerr << "FAIL: " << what << "\n";
  }
}

std::string read_file(const std::string &path) {
  std::ifstream in(path, std::ios::binary);
  std::stringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::string json_quote(const std::string &value) {
  std::string out = "\"";
  for (char c : value) {
    if (c == '"') out += "\\\"";
    else if (c == '\\') out += "\\\\";
    else if (c == '\n') out += "\\n";
    else out.push_back(c);
  }
  return out + "\"";
}

struct Vector {
  std::string file;
  std::map<std::string, std::string> fields;
};

const std::vector<Vector> &xmlenc_vectors() {
  static const std::vector<Vector> all = [] {
    std::vector<Vector> out;
    std::string dir = std::string(OUTBOUND_VECTORS_DIR) + "/xmlenc";
    DIR *d = opendir(dir.c_str());
    if (!d) return out;
    while (dirent *e = readdir(d)) {
      std::string name = e->d_name;
      if (name.size() < 6 || name.substr(name.size() - 5) != ".json") continue;
      wsfed::Json body = wsfed::parse_json(read_file(dir + "/" + name));
      Vector v{name, {}};
      for (const auto &field : body.obj)
        if (field.second.type == wsfed::Json::String) v.fields[field.first] = field.second.text;
      out.push_back(v);
    }
    closedir(d);
    return out;
  }();
  return all;
}

std::shared_ptr<wsfed::PKey> fresh_key_like(EVP_PKEY *key) {
  EVP_PKEY *out = nullptr;
  if (EVP_PKEY_is_a(key, "RSA")) out = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(3072));
  else if (EVP_PKEY_is_a(key, "EC")) out = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
  else out = EVP_PKEY_Q_keygen(nullptr, nullptr, EVP_PKEY_get0_type_name(key));
  return std::make_shared<wsfed::PKey>(out);
}

std::string open_with(const std::string &xml, EVP_PKEY *key, bool allow_cbc) {
  wsfed::Xml doc = wsfed::parse_xml(xml, "the vector");
  return wsfed::decrypt_element(doc.root(), key, allow_cbc);
}

std::set<std::string> passing_content;
std::set<std::string> passing_transport;

void note_algorithms(const std::string &xml) {
  wsfed::Xml doc = wsfed::parse_xml(xml, "the vector");
  std::vector<xmlNodePtr> methods;
  wsfed::descendants(doc.root(), wsfed::NS_XENC, "EncryptionMethod", methods);
  wsfed::descendants(doc.root(), wsfed::NS_XENC, "AgreementMethod", methods);
  for (xmlNodePtr m : methods) {
    std::string uri = wsfed::attr_or(m, "Algorithm");
    if (wsfed::xmlenc::content_cipher(uri)) passing_content.insert(uri);
    else passing_transport.insert(uri);
  }
}

void TestEveryXmlencVectorDecrypts() {
  int ran = 0;
  for (const auto &v : xmlenc_vectors()) {
    if (v.fields.at("expect") != "decrypts") continue;
    ran++;
    try {
      auto key = wsfed::load_private_key(v.fields.at("recipient_private_key_pem"));
      std::string got = open_with(v.fields.at("encrypted_xml"), key->key, false);
      check(got == v.fields.at("plaintext_xml"), v.file + " decrypted to another assertion");
      if (got == v.fields.at("plaintext_xml")) note_algorithms(v.fields.at("encrypted_xml"));
    } catch (const std::exception &e) {
      check(false, v.file + ": " + e.what());
    }
  }
  check(ran >= 7, "fewer than 7 xmlenc vectors: " + std::to_string(ran));
}

void expect_uniform(const std::string &xml, EVP_PKEY *key, bool allow_cbc, const std::string &what) {
  try {
    open_with(xml, key, allow_cbc);
    check(false, what + " decrypted");
  } catch (const wsfed::failure &f) {
    check(f.code == "decryption" && std::string(f.what()).find(wsfed::xmlenc::kDecryptFailed) != std::string::npos,
          what + " failed with " + f.code + ": " + f.what());
  }
}

void TestEveryXmlencVectorFailsWithTheOneError() {
  for (const auto &v : xmlenc_vectors()) {
    auto key = wsfed::load_private_key(v.fields.at("recipient_private_key_pem"));
    auto other = fresh_key_like(key->key);
    std::string xml = v.fields.at("encrypted_xml");
    expect_uniform(xml, other->key, false, v.file + ": another key");
    size_t last = xml.rfind("</xenc:CipherValue>");
    size_t prev = xml.rfind("</xenc:CipherValue>", last - 1);
    for (size_t end : {last, prev}) {
      std::string altered = xml;
      altered[end - 6] = altered[end - 6] == 'A' ? 'B' : 'A';
      expect_uniform(altered, key->key, false, v.file + ": an altered CipherValue");
    }
  }
}

// A second implementation of the sender: AES-GCM / AES-CBC content under RSA-OAEP-256.
std::string seal(const std::string &plain, const std::string &cipher_uri, X509 *cert, unsigned char pad_fill) {
  const wsfed::xmlenc::Cipher *c = wsfed::xmlenc::content_cipher(cipher_uri);
  std::string key(c->key_len, '\0');
  RAND_bytes(reinterpret_cast<unsigned char *>(&key[0]), static_cast<int>(key.size()));
  std::string blob;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  int fin = 0;
  if (c->gcm) {
    std::string iv(12, '\0');
    RAND_bytes(reinterpret_cast<unsigned char *>(&iv[0]), 12);
    std::string out(plain.size() + 16, '\0');
    EVP_EncryptInit_ex(ctx, c->key_len == 16 ? EVP_aes_128_gcm() : EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, reinterpret_cast<const unsigned char *>(key.data()), reinterpret_cast<const unsigned char *>(iv.data()));
    EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(&out[0]), &len, reinterpret_cast<const unsigned char *>(plain.data()),
                      static_cast<int>(plain.size()));
    EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(&out[0]) + len, &fin);
    out.resize(static_cast<size_t>(len + fin));
    std::string tag(16, '\0');
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, &tag[0]);
    blob = iv + out + tag;
  } else {
    std::string padded = plain;
    size_t pad = 16 - plain.size() % 16;
    padded.append(pad - 1, static_cast<char>(pad_fill));
    padded.push_back(static_cast<char>(pad));
    std::string iv(16, '\0');
    RAND_bytes(reinterpret_cast<unsigned char *>(&iv[0]), 16);
    std::string out(padded.size() + 16, '\0');
    EVP_EncryptInit_ex(ctx, c->key_len == 16 ? EVP_aes_128_cbc() : EVP_aes_256_cbc(), nullptr, reinterpret_cast<const unsigned char *>(key.data()),
                       reinterpret_cast<const unsigned char *>(iv.data()));
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char *>(&out[0]), &len, reinterpret_cast<const unsigned char *>(padded.data()),
                      static_cast<int>(padded.size()));
    EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char *>(&out[0]) + len, &fin);
    out.resize(static_cast<size_t>(len + fin));
    blob = iv + out;
  }
  EVP_CIPHER_CTX_free(ctx);
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_pkey(nullptr, X509_get0_pubkey(cert), nullptr);
  EVP_PKEY_encrypt_init(pctx);
  EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_OAEP_PADDING);
  EVP_PKEY_CTX_set_rsa_oaep_md(pctx, EVP_sha256());
  EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256());
  size_t wl = 0;
  EVP_PKEY_encrypt(pctx, nullptr, &wl, reinterpret_cast<const unsigned char *>(key.data()), key.size());
  std::string wrapped(wl, '\0');
  EVP_PKEY_encrypt(pctx, reinterpret_cast<unsigned char *>(&wrapped[0]), &wl, reinterpret_cast<const unsigned char *>(key.data()), key.size());
  wrapped.resize(wl);
  EVP_PKEY_CTX_free(pctx);
  auto b64 = [](const std::string &raw) { return wsfed::b64_encode(raw); };
  return std::string("<saml:EncryptedAssertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">") +
         "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\">"
         "<xenc:EncryptionMethod Algorithm=\"" + cipher_uri + "\"/>" +
         "<ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey>"
         "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\">"
         "<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>"
         "<xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha256\"/>"
         "</xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>" + b64(wrapped) +
         "</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo>"
         "<xenc:CipherData><xenc:CipherValue>" + b64(blob) + "</xenc:CipherValue></xenc:CipherData>"
         "</xenc:EncryptedData></saml:EncryptedAssertion>";
}

const std::string kPlain =
    "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_cbc\" Version=\"2.0\"><saml:Issuer>x</saml:Issuer></saml:Assertion>";

const Vector *rsa_vector() {
  for (const auto &v : xmlenc_vectors())
    if (v.file == "enc-rsa__aes256-gcm__rsa-oaep.json") return &v;
  return nullptr;
}

void TestCbcNeedsTheOptInAndUsesXmlEncPadding() {
  const Vector *v = rsa_vector();
  check(v != nullptr, "the RSA vector is missing");
  if (!v) return;
  auto key = wsfed::load_private_key(v->fields.at("recipient_private_key_pem"));
  auto cert = wsfed::load_certificate(v->fields.at("recipient_certificate_pem"));
  for (const char *uri : {wsfed::xmlenc::kAes128Cbc, wsfed::xmlenc::kAes256Cbc}) {
    std::string sealed = seal(kPlain, uri, cert->cert, 0xA5);
    try {
      open_with(sealed, key->key, false);
      check(false, std::string(uri) + " decrypted without allowCbcEncryption");
    } catch (const wsfed::failure &f) {
      check(std::string(f.what()).find("allowCbcEncryption") != std::string::npos, f.what());
    }
    try {
      check(open_with(sealed, key->key, true) == kPlain, std::string(uri) + " with arbitrary padding octets");
      passing_content.insert(uri);
    } catch (const std::exception &e) {
      check(false, std::string(uri) + ": " + e.what());
    }
  }
  for (const char *uri : {wsfed::xmlenc::kAes128Gcm, wsfed::xmlenc::kAes256Gcm}) {
    try {
      check(open_with(seal(kPlain, uri, cert->cert, 0), key->key, false) == kPlain, uri);
    } catch (const std::exception &e) {
      check(false, std::string(uri) + ": " + e.what());
    }
  }
  // Under another key the padding check alone passes one time in sixteen; 64 rounds
  // reach that case, which must fail with the same error.
  auto other = fresh_key_like(key->key);
  for (int round = 0; round < 64; round++) expect_uniform(seal(kPlain, wsfed::xmlenc::kAes256Cbc, cert->cert, 0), other->key, true, "CBC under another key");
}

void TestEveryDecryptedAlgorithmHasAPassingCase() {
  if (passing_content.empty()) TestEveryXmlencVectorDecrypts();
  TestCbcNeedsTheOptInAndUsesXmlEncPadding();
  for (const auto &uri : wsfed::xmlenc::content_ciphers(true)) check(passing_content.count(uri) == 1, "no passing case for " + uri);
  for (const char *uri : {wsfed::xmlenc::kRsaOaep11, wsfed::xmlenc::kRsaOaepMgf1p, wsfed::xmlenc::kEcdhEs, wsfed::xmlenc::kKwAes256,
                          wsfed::xmlenc::kMlKem512, wsfed::xmlenc::kMlKem768, wsfed::xmlenc::kMlKem1024})
    check(passing_transport.count(uri) == 1, std::string("no passing vector for ") + uri);
}

// The defect: an OAEP digest/MGF mismatch said "node:crypto uses one hash for both".
void TestErrorsNameNoOtherRuntime() {
  const Vector *v = rsa_vector();
  if (!v) return;
  auto key = wsfed::load_private_key(v->fields.at("recipient_private_key_pem"));
  std::string xml = v->fields.at("encrypted_xml");
  std::string mgf = "mgf1sha256";
  xml.replace(xml.find(mgf), mgf.size(), "mgf1sha512");
  try {
    open_with(xml, key->key, false);
    check(false, "a mismatched MGF decrypted");
  } catch (const wsfed::failure &f) {
    check(std::string(f.what()).find("node:crypto") == std::string::npos, f.what());
  }
}

std::string config_with(const wsfed::KeyPairPem &pair, const std::string &extra = "") {
  return "{\"realm\":\"https://rp.test/\",\"replyUrl\":\"https://rp.test/wsfed\",\"idpMetadata\":\"https://idp.test/metadata.xml\","
         "\"privateKey\":" + json_quote(pair.private_key_pem) + ",\"certificate\":" + json_quote(pair.certificate_pem) +
         (extra.empty() ? "" : "," + extra) + "}";
}

std::string resolve_error(const std::string &json) {
  try {
    wsfed::resolve_config_json(wsfed::parse_json(json), "");
    return "";
  } catch (const std::exception &e) {
    return e.what();
  }
}

std::string metadata_for(const wsfed::KeyPairPem &pair, bool allow_cbc) {
  auto key = wsfed::load_private_key(pair.private_key_pem);
  return wsfed::write_rp_metadata("https://rp.test/", "https://rp.test/wsfed", pair.certificate_pem, key->key, allow_cbc);
}

void TestKeyRulesAndGeneration() {
  for (const auto &type : wsfed::key_types()) {
    try {
      wsfed::KeyPairPem pair = wsfed::create_typed_key(type, "outbound " + type, "https://rp.test/", "https://rp.test/", 30, 2048);
      check(resolve_error(config_with(pair)).empty(), type + " as privateKey: " + resolve_error(config_with(pair)));
      auto cert = wsfed::load_certificate(pair.certificate_pem);
      if (type.rfind("ml-kem-", 0) == 0) check(X509_get_key_usage(cert->cert) == KU_KEY_ENCIPHERMENT, type + ": keyUsage");
    } catch (const std::exception &e) {
      check(false, type + ": " + e.what());
    }
  }
  // A TEST key read from a fixture, so the test makes no weak key.
  auto small = wsfed::load_private_key(read_file(std::string(OUTBOUND_VECTORS_DIR) + "/rsa-1024-test-key.pem"));
  try {
    // The size comes from the fixture, so no 1024 literal reaches key generation.
    wsfed::create_named_key("x", "", "", 30, EVP_PKEY_get_bits(small->key));
    check(false, "create_named_key made a 1024-bit key");
  } catch (const std::exception &e) {
    check(std::string(e.what()).find("2048") != std::string::npos, e.what());
  }
  X509 *cert = X509_new();
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), 0);
  X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
  X509_set_issuer_name(cert, X509_get_subject_name(cert));
  X509_set_pubkey(cert, small->key);
  X509_sign(cert, small->key, EVP_sha256());
  wsfed::KeyPairPem weak;
  weak.private_key_pem = wsfed::private_pem(small->key);
  weak.certificate_pem = wsfed::cert_pem(cert);
  X509_free(cert);
  std::string why = resolve_error(config_with(weak));
  check(why.find("2048") != std::string::npos, "a 1024-bit privateKey: " + why);
  // A signature-only key cannot decrypt.
  EVP_PKEY *mldsa = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-65");
  X509 *mc = X509_new();
  X509_set_version(mc, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(mc), 1);
  X509_gmtime_adj(X509_getm_notBefore(mc), 0);
  X509_gmtime_adj(X509_getm_notAfter(mc), 86400);
  X509_set_issuer_name(mc, X509_get_subject_name(mc));
  X509_set_pubkey(mc, mldsa);
  X509_sign(mc, mldsa, nullptr);
  wsfed::KeyPairPem sig_only;
  sig_only.private_key_pem = wsfed::private_pem(mldsa);
  sig_only.certificate_pem = wsfed::cert_pem(mc);
  X509_free(mc);
  EVP_PKEY_free(mldsa);
  why = resolve_error(config_with(sig_only));
  check(why.find("cannot decrypt") != std::string::npos, "an ML-DSA privateKey: " + why);
  wsfed::KeyPairPem rsa = wsfed::create_typed_key("rsa", "x", "", "", 30, 2048);
  why = resolve_error(config_with(rsa, "\"allowCbcEncryption\":1"));
  check(why.find("allowCbcEncryption must be true or false") != std::string::npos, why);
}

void TestMetadataAdvertisesWhatIsAccepted() {
  wsfed::KeyPairPem rsa = wsfed::create_typed_key("rsa", "x", "", "", 30, 2048);
  std::string md = metadata_for(rsa, false);
  for (const char *uri : {wsfed::xmlenc::kAes256Gcm, wsfed::xmlenc::kAes128Gcm, wsfed::xmlenc::kRsaOaep11, wsfed::xmlenc::kRsaOaepMgf1p})
    check(md.find(uri) != std::string::npos, std::string("RSA metadata lacks ") + uri);
  check(md.find("cbc") == std::string::npos && md.find("ml-kem") == std::string::npos, "RSA metadata: " + md);
  check(metadata_for(rsa, true).find(wsfed::xmlenc::kAes256Cbc) != std::string::npos, "allowCbcEncryption advertises aes256-cbc");
  wsfed::KeyPairPem kem = wsfed::create_typed_key("ml-kem-768", "x", "", "", 30, 0);
  md = metadata_for(kem, false);
  check(md.find(wsfed::xmlenc::kMlKem768) != std::string::npos && md.find("rsa-oaep") == std::string::npos, "ML-KEM metadata: " + md);
  wsfed::KeyPairPem ec = wsfed::create_typed_key("ec-p384", "x", "", "", 30, 0);
  md = metadata_for(ec, false);
  check(md.find(wsfed::xmlenc::kEcdhEs) != std::string::npos && md.find(wsfed::xmlenc::kKwAes256) != std::string::npos, "EC metadata: " + md);
}

const std::map<std::string, std::function<void()>> kTests = {
    {"TestEveryXmlencVectorDecrypts", TestEveryXmlencVectorDecrypts},
    {"TestEveryXmlencVectorFailsWithTheOneError", TestEveryXmlencVectorFailsWithTheOneError},
    {"TestCbcNeedsTheOptInAndUsesXmlEncPadding", TestCbcNeedsTheOptInAndUsesXmlEncPadding},
    {"TestEveryDecryptedAlgorithmHasAPassingCase", TestEveryDecryptedAlgorithmHasAPassingCase},
    {"TestErrorsNameNoOtherRuntime", TestErrorsNameNoOtherRuntime},
    {"TestKeyRulesAndGeneration", TestKeyRulesAndGeneration},
    {"TestMetadataAdvertisesWhatIsAccepted", TestMetadataAdvertisesWhatIsAccepted},
};

}  // namespace

int main(int argc, char **argv) {
  if (argc != 2 || !kTests.count(argv[1])) {
    std::cerr << "usage: wsfed_outbound <test>\n";
    for (const auto &kv : kTests) std::cerr << "  " << kv.first << "\n";
    return 2;
  }
  kTests.at(argv[1])();
  if (failures) return 1;
  std::cout << "ok " << argv[1] << "\n";
  return 0;
}
