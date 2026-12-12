// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Binds tests/sig_vectors.cpp to this library: a Security Event Token is
// verified with iya::wsfed::VerifyCompactJws (the receiver's check), an XML
// signature with iya::wsfed::VerifyEnveloped (the check a sign-in response's
// assertion gets) against the vector's certificate.

#pragma once

#include "iya/wsfed.hpp"
#include "sigalg.hpp"

#include <string>
#include <vector>

#define SIG_VECTORS_XML 1
#define SIG_VECTORS_ID_TOKEN 0

struct Outcome {
  bool ok = false;
  std::string payload;
  std::string code;
  std::string message;
};

constexpr const char* kSignatureCode = "signature";

inline Outcome verify_set(const std::string& token, const std::string& jwks_json) {
  Outcome out;
  try {
    out.payload = iya::wsfed::VerifyCompactJws(token, jwks_json).payload_json;
    out.ok = true;
  } catch (const iya::wsfed::failure& err) {
    out.code = err.code;
    out.message = err.what();
  }
  return out;
}

inline Outcome verify_xml(const std::string& xml, const std::string& cert_pem) {
  Outcome out;
  try {
    iya::wsfed::VerifyEnveloped(xml, cert_pem);
    out.ok = true;
  } catch (const iya::wsfed::failure& err) {
    out.code = err.code;
    out.message = err.what();
  }
  return out;
}

inline const std::vector<std::string>& jws_allow_list() { return iya::wsfed::sigalg::jws_algorithms(); }
inline const std::vector<std::string>& xml_allow_list() { return iya::wsfed::sigalg::xml_signature_methods(); }
