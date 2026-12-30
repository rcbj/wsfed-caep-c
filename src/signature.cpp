// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "crypto_table.hpp"
#include "detail.hpp"
#include "xmlsec_std.hpp"

#include <openssl/evp.h>

namespace iya::wsfed {
namespace {

const char *const kSha256Digest = "http://www.w3.org/2001/04/xmlenc#sha256";

bool is_transform(const std::string &alg) {
  return alg == ENVELOPED || alg == EXC_C14N || alg == EXC_C14N_COMMENTS || alg == C14N10 || alg == C14N10_COMMENTS;
}

bool is_c14n(const std::string &alg) {
  return alg == EXC_C14N || alg == EXC_C14N_COMMENTS || alg == C14N10 || alg == C14N10_COMMENTS;
}

const EVP_MD *digest_md(const std::string &alg) {
  if (alg == "http://www.w3.org/2001/04/xmlenc#sha256") return EVP_sha256();
  if (alg == "http://www.w3.org/2001/04/xmldsig-more#sha384") return EVP_sha384();
  if (alg == "http://www.w3.org/2001/04/xmlenc#sha512") return EVP_sha512();
  return nullptr;
}

std::string algorithm_of(xmlNodePtr parent, const char *local) {
  xmlNodePtr el = one_child(parent, NS_DS, local);
  if (!el) return "";
  return attr_or(el, "Algorithm");
}

std::vector<unsigned char> b64_el(xmlNodePtr el) {
  std::string raw = text_content(el);
  std::string compact;
  for (char c : raw) {
    if (!std::isspace(static_cast<unsigned char>(c))) compact.push_back(c);
  }
  if (compact.empty()) return {};
  try {
    return b64_decode(compact, false);
  } catch (const failure &) {
    while (compact.size() % 4) compact.pop_back();
    return b64_decode(compact, false);
  }
}

std::string dump_doc(xmlDocPtr doc) {
  xmlChar *out = nullptr;
  int len = 0;
  xmlDocDumpMemory(doc, &out, &len);
  std::string text;
  if (out && len > 0) text.assign(reinterpret_cast<char *>(out), static_cast<size_t>(len));
  if (out) xmlFree(out);
  if (text.compare(0, 5, "<?xml") == 0) {
    auto end = text.find("?>");
    if (end != std::string::npos) {
      end += 2;
      if (end < text.size() && text[end] == '\r') end++;
      if (end < text.size() && text[end] == '\n') end++;
      text.erase(0, end);
    }
  }
  return text;
}

void insert_after(xmlNodePtr parent, xmlNodePtr after, xmlNodePtr child) {
  if (!parent || !child) return;
  if (!after) {
    xmlAddChild(parent, child);
    return;
  }
  xmlAddNextSibling(after, child);
}

}  // namespace

std::string verify_signed(xmlNodePtr el, const std::vector<std::shared_ptr<Cert>> &certs, const std::string &what) {
  xmlNodePtr sig = one_child(el, NS_DS, "Signature");
  if (!sig) return "";
  std::string element_id = attr_or(el, "ID");
  if (element_id.empty()) fail("signature", what + " is signed but has no ID for the signature to refer to");
  xmlNodePtr signed_info = one_child(sig, NS_DS, "SignedInfo");
  if (!signed_info) fail("signature", what + "'s signature has no SignedInfo");
  std::string c14n_alg = algorithm_of(signed_info, "CanonicalizationMethod");
  if (!is_c14n(c14n_alg)) {
    std::string shown = c14n_alg.empty() ? "(none)" : c14n_alg;
    fail("signature", what + "'s signature uses the canonicalization " + shown + ", which is refused");
  }
  std::string sig_alg = algorithm_of(signed_info, "SignatureMethod");
  if (!sigalg::xml_method_supported(sig_alg)) {
    std::string shown = sig_alg.empty() ? "(none)" : sig_alg;
    fail("signature", what + "'s signature uses " + shown + ", which is refused (accepted: " +
                          sigalg::xml_signature_method_list() + "; SHA-1 is not)");
  }
  auto refs = children(signed_info, NS_DS, "Reference");
  if (refs.size() != 1) {
    fail("signature", what + "'s signature has " + itoa_i(static_cast<long long>(refs.size())) + " references; exactly one is accepted");
  }
  xmlNodePtr ref = refs[0];
  std::string uri = attr_or(ref, "URI");
  if (uri != "#" + element_id) {
    std::string shown = uri.empty() ? "(nothing)" : uri;
    fail("signature", what + "'s signature refers to " + shown + ", not to " + what + " itself (#" + element_id + ")");
  }
  std::string digest_alg = algorithm_of(ref, "DigestMethod");
  const EVP_MD *dmd = digest_md(digest_alg);
  if (!dmd) {
    std::string shown = digest_alg.empty() ? "(none)" : digest_alg;
    fail("signature", what + "'s signature digests with " + shown + ", which is refused");
  }
  xmlNodePtr transforms_el = one_child(ref, NS_DS, "Transforms");
  std::vector<xmlNodePtr> transform_els;
  if (transforms_el) transform_els = children(transforms_el, NS_DS, "Transform");
  for (xmlNodePtr transform : transform_els) {
    std::string alg = attr_or(transform, "Algorithm");
    if (!is_transform(alg)) {
      std::string shown = alg.empty() ? "(none)" : alg;
      fail("signature", what + "'s signature uses the transform " + shown + ", which is refused");
    }
  }
  if (certs.empty()) {
    fail("signature", "no signing certificate is known for the identity provider, so " + what + " cannot be verified");
  }
  const std::string not_verified = what + "'s signature does not verify against the identity provider's certificate: ";
  if (!crypto::is_standard(crypto::Family::XmlVerify, sig_alg)) fail("signature", what + "'s signature cannot be verified: no provider for " + sig_alg);
  // xmlsec1, held to what was checked above: this one Reference, these
  // transforms and methods, same-document only, and the metadata key. What is
  // returned is the octets it digested for that Reference: what was verified.
  xmlsec_std::SignatureProfile profile;
  profile.id = element_id;
  profile.canonicalization = c14n_alg;
  profile.signature_method = sig_alg;
  profile.digest_method = digest_alg;
  for (xmlNodePtr transform : transform_els) profile.transforms.push_back(attr_or(transform, "Algorithm"));
  xmlNodePtr sig_value = one_child(sig, NS_DS, "SignatureValue");
  if (!sig_value) fail("signature", not_verified + "the signature does not verify");
  std::string sig_text = text_content(sig_value);
  std::vector<unsigned char> sig_bytes;
  try {
    sig_bytes = b64_el(sig_value);
  } catch (const failure &ex) {
    fail("signature", not_verified + ex.what());
  }
  std::string reason = "the signature does not verify";
  for (const auto &cert : certs) {
    EVP_PKEY *pub = X509_get_pubkey(cert->cert);
    if (!pub) {
      reason = "the certificate has no public key this library reads";
      continue;
    }
    std::string verified;
    bool ok = false;
    if (sigalg::xml_key_fits(pub, sig_alg)) {
      // An ECDSA SignatureValue is raw r || s (XML Signature 1.1); a DER one is
      // read too, as before, by handing xmlsec1 its raw form. The value is
      // outside SignedInfo, so this changes nothing that is signed.
      std::vector<unsigned char> raw;
      bool der = sigalg::ecdsa_der_as_raw(pub, sig_bytes.data(), sig_bytes.size(), raw);
      if (der) xmlNodeSetContent(sig_value, BAD_CAST b64_encode(raw.data(), raw.size()).c_str());
      try {
        ok = xmlsec_std::verify(el, sig, pub, profile, &verified);
      } catch (const std::runtime_error &e) {
        EVP_PKEY_free(pub);
        if (der) xmlNodeSetContent(sig_value, BAD_CAST sig_text.c_str());
        fail("signature", what + "'s signature cannot be verified: " + e.what());
      }
      if (der) xmlNodeSetContent(sig_value, BAD_CAST sig_text.c_str());
    }
    EVP_PKEY_free(pub);
    if (!ok) {
      reason = "the signature does not verify";
      continue;
    }
    return verified;
  }
  fail("signature", not_verified + reason);
}

std::string sign_enveloped(const std::string &xml, const std::string &element_id, const std::string &key_pem,
                           const std::string &cert_pem) {
  Xml doc = parse_xml(xml, "the signed element");
  xmlNodePtr target = find_id(doc.root(), element_id);
  if (!target) fail("signature", "no element ID " + element_id);
  auto key = load_private_key(key_pem);
  // rsa-sha256 is the one method written below: an RSA key of 2048 bits or more.
  if (!EVP_PKEY_is_a(key->key, "RSA")) fail("config", "the private key is not RSA; SignEnveloped signs rsa-sha256 only");
  if (EVP_PKEY_get_bits(key->key) < 2048) fail("config", "the RSA key is " + std::to_string(EVP_PKEY_get_bits(key->key)) + " bits; 2048 or more is required");
  // The template xmlsec1 fills in: DigestValue and SignatureValue empty, then
  // KeyInfo after SignatureValue, where XML Signature puts it.
  std::string sig_xml =
      "<ds:Signature xmlns:ds=\"" + std::string(NS_DS) + "\"><ds:SignedInfo>"
      "<ds:CanonicalizationMethod Algorithm=\"" +
      std::string(EXC_C14N) + "\"/>"
      "<ds:SignatureMethod Algorithm=\"" +
      std::string(kRsaSha256) + "\"/>"
      "<ds:Reference URI=\"#" +
      escape_xml(element_id) + "\"><ds:Transforms>"
      "<ds:Transform Algorithm=\"" +
      std::string(ENVELOPED) + "\"/>"
      "<ds:Transform Algorithm=\"" +
      std::string(EXC_C14N) + "\"/>"
      "</ds:Transforms><ds:DigestMethod Algorithm=\"" + std::string(kSha256Digest) + "\"/>"
      "<ds:DigestValue></ds:DigestValue></ds:Reference></ds:SignedInfo>"
      "<ds:SignatureValue></ds:SignatureValue></ds:Signature>";
  Xml sig_doc = parse_xml(sig_xml, "the signature");
  xmlNodePtr sig = xmlDocCopyNode(sig_doc.root(), doc.doc, 1);
  xmlNodePtr issuer = one_child(target, NS_SAML, "Issuer");
  insert_after(target, issuer, sig);
  if (!crypto::is_standard(crypto::Family::XmlSign, kRsaSha256)) fail("signature", "no provider signs " + std::string(kRsaSha256));
  xmlsec_std::SignatureProfile profile;
  profile.id = element_id;
  profile.canonicalization = EXC_C14N;
  profile.signature_method = kRsaSha256;
  profile.digest_method = kSha256Digest;
  profile.transforms = {ENVELOPED, EXC_C14N};
  try {
    xmlsec_std::sign(target, sig, key->key, profile);
  } catch (const std::runtime_error &e) {
    fail("signature", std::string("the element could not be signed: ") + e.what());
  }
  std::string key_info = "<ds:KeyInfo xmlns:ds=\"" + std::string(NS_DS) + "\"><ds:X509Data><ds:X509Certificate>" + pem_body(cert_pem) +
                         "</ds:X509Certificate></ds:X509Data></ds:KeyInfo>";
  Xml key_info_doc = parse_xml(key_info, "the signature's KeyInfo");
  xmlAddChild(sig, xmlDocCopyNode(key_info_doc.root(), doc.doc, 1));
  return dump_doc(doc.doc);
}

void VerifyEnveloped(const std::string &xml, const std::string &cert_pem) {
  auto cert = load_certificate(cert_pem);
  Xml doc = parse_xml(xml, "the signed element");
  assert_unique_ids(doc.root());
  std::string what = "the " + std::string(doc.root() && doc.root()->name ? reinterpret_cast<const char *>(doc.root()->name) : "document");
  if (verify_signed(doc.root(), {cert}, what).empty()) fail("signature", what + " is not signed");
}

std::string SignEnveloped(const std::string &xml, const std::string &element_id, const std::string &key_pem,
                          const std::string &cert_pem) {
  return sign_enveloped(xml, element_id, key_pem, cert_pem);
}

}  // namespace iya::wsfed
