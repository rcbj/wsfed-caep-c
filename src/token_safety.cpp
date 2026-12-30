// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// Redaction and the opt-in process hardening (docs/token-cache.md).

#include "iya/wsfed.hpp"

#include <ostream>

#include "token_cache.hpp"

namespace iya::wsfed {

std::ostream &operator<<(std::ostream &out, const KeyPairPem &pair) {
  return out << "KeyPairPem{private_key_pem=" << (pair.private_key_pem.empty() ? "<none>" : "<redacted>")
             << ", common_name=" << pair.common_name << "}";
}

void HardenProcess(unsigned flags) {
  std::string failed = tokencache::Harden(flags);
  if (!failed.empty()) fail("config", "process hardening failed: " + failed);
}

}  // namespace iya::wsfed
