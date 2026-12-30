// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "crypto.hpp"
#include "json.hpp"
#include "sigalg.hpp"
#include "token_cache.hpp"
#include "xml.hpp"

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace iya::wsfed {

struct TlsMaterial {
  std::string ca;
  std::string cert;
  std::string key;
};

struct HttpResult {
  int status = 0;
  std::string content_type;
  std::string body;
  std::vector<std::pair<std::string, std::string>> headers;
};

HttpResult http_send(const std::string &method, const std::string &url,
                     const std::vector<std::pair<std::string, std::string>> &headers, const std::string *body,
                     const TlsMaterial *tls, const std::string &code);

std::string itoa_i(long long n);
int64_t now_ms();
#ifdef IYA_WSFED_TEST_HOOKS
// Test only: the session index's compare-and-take loses every race.
void test_take_if_always_loses(bool on);
#endif
bool parse_instant(const std::string &value, const std::string &what, int64_t &ms_out);
std::string iso_time(int64_t ms);
std::string random_hex(size_t nbytes);
std::string read_file(const std::string &path);
void write_file_mode(const std::string &path, const std::string &body, int mode);
bool file_exists(const std::string &path);
std::string abs_path(const std::string &path);
std::string join_path(const std::string &dir, const std::string &rel);
std::string cwd_path();
std::string clip_runes(const std::string &value, int n);

struct UrlParts {
  std::string scheme;
  std::string host;
  std::string port;
  std::string path;
  std::string query;
};
bool loopback_host(const std::string &host);
UrlParts split_url(const std::string &raw);
std::string join_url(const UrlParts &u);
std::string on_port(const std::string &raw, int port);
std::string move_origin(const std::string &value, const std::string &public_url);
// The realm and reply URL the demo serves for the configured ones: a public
// URL (--public-url or PUBLIC_URL) replaces the origin, else a port replaces
// a loopback port.
std::pair<std::string, std::string> endpoints_for(const std::string &realm, const std::string &reply,
                                                  const std::string &public_url, bool given, int port);

struct FullConfig {
  Resolved view;
  std::string private_key_pem;
  std::string certificate_pem;
  std::shared_ptr<PKey> private_key;
  std::shared_ptr<Cert> certificate;
  bool allow_cbc = false;
  bool has_pep = false;
  Json pep_section;
  std::string ssf_client_cert_pem;
  std::string ssf_client_key_pem;
};

#if IYA_WSFED_PEP
std::shared_ptr<iya::pep::Pep> open_pep(FullConfig &config, const std::string &issuer);
iya::pep::Decision decide_login(iya::pep::Pep *pep, const RelyingParty::LoginResult &login, const iya::pep::Access &access,
                                const SignalsReceiver *receiver, const std::string &local_id);
bool pep_wants_events(const iya::pep::Pep &pep);
// A status object a page can write, or null when pep is null. No secret.
Json pep_status_object(iya::pep::Pep *pep);
#endif

FullConfig resolve_config_json(const Json &config, const std::string &base_dir);
FullConfig read_config_file(const std::string &path, const Json *overrides);

struct IdpInfo {
  std::string entity_id;
  std::string passive;
  std::vector<std::string> token_types;
  std::vector<std::shared_ptr<Cert>> certs;
};

IdpInfo read_idp_metadata(const std::string &xml, const std::string &entity_id);
// RP metadata: the encryption certificate, and EncryptionMethod exactly what is accepted
// for its key type (content ciphers, CBC only with allow_cbc).
std::string write_rp_metadata(const std::string &realm, const std::string &reply, const std::string &cert_pem, EVP_PKEY *key, bool allow_cbc);

// Assertions already accepted, kept as HMAC-SHA-256 of the id under a random
// key made with the cache (docs/token-cache.md).
class ReplayCache {
 public:
  explicit ReplayCache(int max_entries = 10000);
  bool check_and_record(const std::string &id, int64_t expires_ms);

 private:
  std::mutex mu_;
  tokencache::SecretKey key_ = tokencache::SecretKey::Random();
  std::map<std::string, int64_t> entries_;
  int max_;
};

struct TokenIn {
  std::string realm;
  std::string reply_url;
  std::string idp_entity;
  std::vector<std::shared_ptr<Cert>> certs;
  std::shared_ptr<PKey> decryption_key;
  int clock_skew_ms = 60000;
  bool want_encrypted = false;
  bool allow_cbc = false;
  ReplayCache *replay = nullptr;
};

RelyingParty::LoginResult validate_token(const std::string &wresult, TokenIn ctx);

std::string sign_enveloped(const std::string &xml, const std::string &element_id, const std::string &key_pem,
                           const std::string &cert_pem);
std::string verify_signed(xmlNodePtr el, const std::vector<std::shared_ptr<Cert>> &certs, const std::string &what);
// Decrypts an EncryptedAssertion / EncryptedData / EncryptedID / EncryptedAttribute with
// the relying party key (RSA, EC or ML-KEM); AES-CBC only with allow_cbc.
std::string decrypt_element(xmlNodePtr encrypted, EVP_PKEY *key, bool allow_cbc);

}  // namespace iya::wsfed
