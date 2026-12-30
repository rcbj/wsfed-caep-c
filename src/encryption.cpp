// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// XML Encryption of a token (EncryptedAssertion / EncryptedData), its EncryptedID and
// EncryptedAttribute: the XML is read here, the cryptography is src/xmlenc.cpp.
// Every cryptographic failure is one error (xmlenc::kDecryptFailed); a refusal of what
// the message asks for (an algorithm, a key type) names it.

#include "crypto_table.hpp"
#include "detail.hpp"
#include "xmlenc.hpp"
#include "xmlsec_std.hpp"

#include <openssl/rand.h>

namespace iya::wsfed {
namespace {

[[noreturn]] void decrypt_failed() { fail("decryption", xmlenc::kDecryptFailed); }

std::string random_key(size_t len) {
  std::string out(len, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char *>(&out[0]), static_cast<int>(len)) != 1) decrypt_failed();
  return out;
}

std::string oaep_digest_name(const std::string &alg, bool &ok) {
  ok = true;
  if (alg == "http://www.w3.org/2000/09/xmldsig#sha1") return "sha1";
  if (alg == "http://www.w3.org/2001/04/xmlenc#sha256") return "sha256";
  if (alg == "http://www.w3.org/2001/04/xmldsig-more#sha384") return "sha384";
  if (alg == "http://www.w3.org/2001/04/xmlenc#sha512") return "sha512";
  ok = false;
  return "";
}

std::string mgf_name(const std::string &alg, bool &ok) {
  ok = true;
  if (alg == "http://www.w3.org/2009/xmlenc11#mgf1sha1") return "sha1";
  if (alg == "http://www.w3.org/2009/xmlenc11#mgf1sha256") return "sha256";
  if (alg == "http://www.w3.org/2009/xmlenc11#mgf1sha384") return "sha384";
  if (alg == "http://www.w3.org/2009/xmlenc11#mgf1sha512") return "sha512";
  ok = false;
  return "";
}

std::string b64_text(xmlNodePtr el) {
  std::string compact;
  for (char c : text_content(el)) {
    if (!std::isspace(static_cast<unsigned char>(c))) compact.push_back(c);
  }
  try {
    auto raw = b64_decode(compact, false);
    return std::string(raw.begin(), raw.end());
  } catch (const failure &) {
    decrypt_failed();
  }
}

std::string local_of(xmlNodePtr el) { return el && el->name ? reinterpret_cast<const char *>(el->name) : ""; }

std::string cipher_value_of(xmlNodePtr parent) {
  xmlNodePtr data = one_child(parent, NS_XENC, "CipherData");
  xmlNodePtr value = data ? one_child(data, NS_XENC, "CipherValue") : nullptr;
  if (!value) fail("decryption", "<" + local_of(parent) + "> has no CipherData/CipherValue");
  return b64_text(value);
}

std::string rsa_transport(xmlNodePtr encrypted_key, xmlNodePtr method, const std::string &alg, EVP_PKEY *key, size_t key_len) {
  // The OAEP parameters this library accepts; xmlsec1 reads the same elements.
  std::string digest = "sha1";
  if (xmlNodePtr digest_method = one_child(method, NS_DS, "DigestMethod")) {
    std::string digest_alg = attr_or(digest_method, "Algorithm");
    if (!digest_alg.empty()) {
      bool ok = false;
      digest = oaep_digest_name(digest_alg, ok);
      if (!ok) fail("decryption", "the OAEP digest " + digest_alg + " is not supported");
    }
  }
  std::string mgf = "sha1";
  if (alg == xmlenc::kRsaOaep11) {
    if (xmlNodePtr mgf_el = one_child(method, NS_XENC11, "MGF")) {
      std::string mgf_alg = attr_or(mgf_el, "Algorithm");
      if (!mgf_alg.empty()) {
        bool ok = false;
        mgf = mgf_name(mgf_alg, ok);
        if (!ok) fail("decryption", "the OAEP mask generation function " + mgf_alg + " is not supported");
      }
    }
  }
  if (xmlenc::key_kind(key) != "RSA") fail("decryption", "the content key is wrapped with RSA-OAEP, and this relying party's key is not RSA");
  cipher_value_of(encrypted_key);
  if (!crypto::is_standard(crypto::Family::XmlKeyTransport, alg)) decrypt_failed();
  // Any failure goes on with a random content key, so it fails at the content
  // cipher like every other failure, and a padding error is never its own.
  std::string cek;
  if (!xmlsec_std::decrypt_key(encrypted_key, key, alg, cek) || cek.size() != key_len) cek = random_key(key_len);
  return cek;
}

std::string mlkem_transport(xmlNodePtr encrypted_key, xmlNodePtr method, const std::string &alg, EVP_PKEY *key, const std::string &cipher_uri,
                            size_t key_len) {
  xmlNodePtr kdm = one_child(method, NS_XENC11, "KeyDerivationMethod");
  if (!kdm || attr_or(kdm, "Algorithm") != xmlenc::kHkdf) fail("decryption", "an ML-KEM EncryptedKey must name the HKDF key derivation");
  xmlNodePtr params = one_child(kdm, xmlenc::kNsDsigMore, "HKDFParams");
  xmlNodePtr prf = params ? one_child(params, xmlenc::kNsDsigMore, "PRF") : nullptr;
  xmlNodePtr info = params ? one_child(params, xmlenc::kNsDsigMore, "Info") : nullptr;
  xmlNodePtr length = params ? one_child(params, xmlenc::kNsDsigMore, "KeyLength") : nullptr;
  if (!prf || !length) fail("decryption", "the ML-KEM HKDFParams must carry PRF and KeyLength");
  if (text_of(length) != std::to_string(key_len))
    fail("decryption", "the HKDF KeyLength is " + text_of(length) + "; " + cipher_uri + " needs " + std::to_string(key_len));
  std::string info_bytes = info ? b64_text(info) : "";
  try {
    return xmlenc::mlkem_content_key(key, alg, cipher_value_of(encrypted_key), info_bytes, attr_or(prf, "Algorithm"), key_len);
  } catch (const xmlenc::Error &e) {
    fail("decryption", e.what());
  }
}

std::string ecdh_transport(xmlNodePtr encrypted_key, const std::string &alg, EVP_PKEY *key, size_t key_len) {
  xmlNodePtr info = one_child(encrypted_key, NS_DS, "KeyInfo");
  xmlNodePtr agreement = info ? one_child(info, NS_XENC, "AgreementMethod") : nullptr;
  if (!agreement || attr_or(agreement, "Algorithm") != xmlenc::kEcdhEs)
    fail("decryption", "a key wrapped with " + alg + " must carry an ECDH-ES AgreementMethod");
  xmlNodePtr kdm = one_child(agreement, NS_XENC11, "KeyDerivationMethod");
  if (!kdm || attr_or(kdm, "Algorithm") != xmlenc::kConcatKdf) fail("decryption", "the ECDH-ES agreement must use ConcatKDF");
  xmlNodePtr params = one_child(kdm, NS_XENC11, "ConcatKDFParams");
  xmlNodePtr digest = params ? one_child(params, NS_DS, "DigestMethod") : nullptr;
  if (!params || !digest) fail("decryption", "the ConcatKDF parameters are missing");
  xmlNodePtr originator = one_child(agreement, NS_XENC, "OriginatorKeyInfo");
  xmlNodePtr value = originator ? one_child(originator, NS_DS, "KeyValue") : nullptr;
  xmlNodePtr ec = value ? one_child(value, xmlenc::kNsDsig11, "ECKeyValue") : nullptr;
  xmlNodePtr curve = ec ? one_child(ec, xmlenc::kNsDsig11, "NamedCurve") : nullptr;
  xmlNodePtr point = ec ? one_child(ec, xmlenc::kNsDsig11, "PublicKey") : nullptr;
  if (!curve || !point) fail("decryption", "the ECDH-ES agreement carries no originator ECKeyValue");
  std::string oid = attr_or(curve, "URI");
  if (oid.rfind("urn:oid:", 0) == 0) oid = oid.substr(8);
  try {
    xmlenc::check_ecdh_es(key, oid, b64_text(point), attr_or(params, "AlgorithmID"), attr_or(params, "PartyUInfo"),
                          attr_or(params, "PartyVInfo"), attr_or(digest, "Algorithm"));
  } catch (const xmlenc::Error &e) {
    fail("decryption", e.what());
  }
  cipher_value_of(encrypted_key);
  if (!crypto::is_standard(crypto::Family::XmlKeyTransport, alg)) decrypt_failed();
  std::string cek;
  if (!xmlsec_std::decrypt_key(encrypted_key, key, alg, cek) || cek.size() != key_len) decrypt_failed();
  return cek;
}

std::string content_key(xmlNodePtr encrypted_key, EVP_PKEY *key, const std::string &cipher_uri, size_t key_len) {
  xmlNodePtr method = one_child(encrypted_key, NS_XENC, "EncryptionMethod");
  std::string alg = method ? attr_or(method, "Algorithm") : "";
  if (alg == xmlenc::kRsaOaepMgf1p || alg == xmlenc::kRsaOaep11) return rsa_transport(encrypted_key, method, alg, key, key_len);
  if (alg == xmlenc::kMlKem512 || alg == xmlenc::kMlKem768 || alg == xmlenc::kMlKem1024)
    return mlkem_transport(encrypted_key, method, alg, key, cipher_uri, key_len);
  if (alg == xmlenc::kKwAes256) return ecdh_transport(encrypted_key, alg, key, key_len);
  fail("decryption", "the content key is protected with " + (alg.empty() ? std::string("(none)") : alg) +
                         "; RSA-OAEP, ECDH-ES with kw-aes256, and ML-KEM-512/768/1024 are accepted");
}

}  // namespace

std::string decrypt_element(xmlNodePtr encrypted, EVP_PKEY *key, bool allow_cbc) {
  xmlNodePtr data = encrypted;
  if (!is_el(encrypted, NS_XENC, "EncryptedData")) data = one_child(encrypted, NS_XENC, "EncryptedData");
  std::string tag = local_of(encrypted);
  if (!data) fail("decryption", "<" + tag + "> has no EncryptedData");
  xmlNodePtr method = one_child(data, NS_XENC, "EncryptionMethod");
  std::string alg = method ? attr_or(method, "Algorithm") : "";
  const xmlenc::Cipher *cipher = xmlenc::content_cipher(alg);
  if (!cipher) fail("decryption", "the content is encrypted with " + (alg.empty() ? std::string("(none)") : alg) + ", which is not supported");
  if (!cipher->gcm && !allow_cbc)
    fail("decryption", "the content is encrypted with " + alg + " (AES-CBC, unauthenticated); set allowCbcEncryption to accept it");
  std::vector<xmlNodePtr> keys;
  descendants(encrypted, NS_XENC, "EncryptedKey", keys);
  if (keys.empty()) fail("decryption", "<" + tag + "> carries no EncryptedKey");
  if (!key) fail("decryption", "the token is encrypted, and this relying party has no privateKey to decrypt it");
  std::string cek = content_key(keys[0], key, alg, cipher->key_len);
  cipher_value_of(data);
  std::string plain;
  if (!crypto::is_standard(crypto::Family::XmlContent, alg) || !xmlsec_std::decrypt_content(data, cek, alg, plain)) decrypt_failed();
  // AES-CBC has no tag: a wrong key passes the padding check one time in sixteen. The
  // result must be an element, refused with the same error when it is not.
  try {
    Xml check = parse_xml(plain, "the decrypted element");
    if (!check.root()) decrypt_failed();
  } catch (const failure &) {
    decrypt_failed();
  }
  return plain;
}

}  // namespace iya::wsfed
