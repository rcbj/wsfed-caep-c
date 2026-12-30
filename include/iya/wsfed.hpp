// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#pragma once

#include "iya/wsfed_build.h"

#if IYA_WSFED_PEP
#include "iya/pep.hpp"
#endif

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace iya::wsfed {

class failure : public std::runtime_error {
 public:
  std::string code;
  failure(std::string code_in, std::string message)
      : std::runtime_error(std::move(message)), code(std::move(code_in)) {}
};

[[noreturn]] inline void fail(const std::string &code, const std::string &message) {
  throw failure(code, message);
}

struct Resolved {
  std::string realm;
  std::string reply_url;
  std::string idp_metadata;
  int clock_skew_ms = 60000;
  bool want_assertions_encrypted = false;
  bool allow_unsolicited = false;
  bool request_token_type = true;
  bool signals_set = false;
  bool signals = false;
  bool has_private_key = false;
  std::string idp_ca;
  std::string idp_entity_id;
};

Resolved ResolveConfig(const std::string &json, const std::string &base_dir);

struct KeyPairPem {
  std::string private_key_pem;
  std::string certificate_pem;
  std::string common_name;
};

// Printing a KeyPairPem never shows the private key.
std::ostream &operator<<(std::ostream &out, const KeyPairPem &pair);

// Opt-in process hardening (docs/token-cache.md); the library never calls it.
// kHardenNoDumps is prctl(PR_SET_DUMPABLE, 0), kHardenNoCoreFiles is
// setrlimit(RLIMIT_CORE, 0), kHardenLockKeys holds every cache key made
// afterwards in OpenSSL's secure heap (NO_DUMPS is Linux only).
// Throws failure "config" naming a step that
// failed; the others still apply. Call it before starting any thread:
// setting up the secure heap is not safe while other threads use OpenSSL.
enum HardenFlags : unsigned { kHardenNoDumps = 1, kHardenNoCoreFiles = 2, kHardenLockKeys = 4, kHardenAll = 7 };
void HardenProcess(unsigned flags = kHardenAll);

KeyPairPem CreateSelfSignedKeyPair(const std::string &common_name, int days, int bits);

std::string SignEnveloped(const std::string &xml, const std::string &element_id,
                          const std::string &key_pem, const std::string &cert_pem);

// Verifies the enveloped XML Signature on xml's document element (a SAML 2.0
// assertion, the token WS-Federation carries) against cert_pem, the identity
// provider's certificate, exactly as a sign-in response's assertion is checked.
// Throws failure "signature" when it does not verify; returns when it does.
void VerifyEnveloped(const std::string &xml, const std::string &cert_pem);

inline constexpr const char *kStatusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success";
inline constexpr const char *kRsaSha256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
inline constexpr const char *kDefaultSubjectAttribute =
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
inline constexpr const char *kSaml2Token = "urn:oasis:names:tc:SAML:2.0:assertion";

const std::map<std::string, std::string> &EventCatalog();
const std::vector<std::string> &CaepEvents();
const std::vector<std::string> &RiscEvents();

struct SubjectView {
  std::optional<std::string> person;
  std::optional<std::string> email;
  std::optional<std::string> idp_session;
};

SubjectView SubjectOf(const std::string &sub_json, const std::string &issuer);

struct JwsVerified {
  std::string header_json;
  std::string payload_json;
};

JwsVerified VerifyCompactJws(const std::string &token, const std::string &keys_json);

class SignalsReceiver;

class RelyingParty {
 public:
  struct LoginRequest {
    std::string id;
    std::string url;
    std::string wctx;
  };
  struct LoginOptions {
    std::optional<std::string> relay_state;
    bool force_authn = false;
    std::optional<int> freshness;
    std::string authentication_method;
    std::string home_realm;
    std::vector<std::pair<std::string, std::string>> params;
  };
  struct Attribute {
    std::string name;
    std::vector<std::string> values;
    std::string friendly_name;
  };
  struct LoginResult {
    std::string name_id;
    std::optional<std::string> name_id_format;
    std::optional<std::string> name_qualifier;
    std::optional<std::string> sp_name_qualifier;
    std::optional<std::string> session_index;
    std::optional<std::string> relay_state;
    std::optional<std::string> request_id;
    std::optional<std::string> authn_context_class_ref;
    std::string trust_version;
    std::string realm;
    std::string issuer;
    bool encrypted = false;
    std::string assertion_id;
    std::int64_t not_on_or_after_ms = 0;
    std::int64_t authn_instant_ms = 0;
    // The assertion's SessionNotOnOrAfter, when the identity provider sent one.
    // Absent is not an ended session. Distinct from the bearer confirmation above.
    std::optional<std::int64_t> session_not_on_or_after_ms;
    std::vector<Attribute> attributes;
  };

  static RelyingParty Create(const std::string &json, const std::string &base_dir);
  static RelyingParty FromFile(const std::string &path, const std::string &overrides_json);

  RelyingParty(RelyingParty &&) noexcept;
  RelyingParty &operator=(RelyingParty &&) noexcept;
  ~RelyingParty();
  RelyingParty(const RelyingParty &) = delete;
  RelyingParty &operator=(const RelyingParty &) = delete;

  LoginRequest Login(const LoginOptions &options);
  LoginResult HandleReply(const std::string &method, const std::string &url, const std::string &body,
                          const std::vector<std::string> &request_ids);
  std::string Logout(const std::string &reply);
  bool IsSignOutCleanup(const std::string &method, const std::string &url, const std::string &body) const;
  std::string Metadata() const;
  const Resolved &config() const;
  std::string IdpEntityId() const;
  std::string PassiveEndpoint() const;
  std::vector<std::string> TokenTypesOffered() const;
  int SigningCertificateCount() const;
  const std::string &SsfClientCertificatePem() const;
  const std::string &SsfClientKeyPem() const;
#if IYA_WSFED_PEP
  // The embedded PEP, or null when the configuration has no pep section.
  // The party owns it and stops it.
  iya::pep::Pep *pep() const;
  // 200 only for a Permit. No pep section is Unavailable (403). Never throws.
  iya::pep::Decision Decide(const LoginResult &login, const iya::pep::Access &access) const;
  // Denies an ended or untracked sign-in without asking. Otherwise Decide.
  iya::pep::Decision DecideSession(const SignalsReceiver &receiver, const std::string &local_id,
                                   const LoginResult &login, const iya::pep::Access &access) const;
#endif

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
  explicit RelyingParty(std::unique_ptr<Impl> impl);
};

// The PEP subject for a validated sign-in. The id is the name claim, else
// the NameID. nameidentifier is never the id.
#if IYA_WSFED_PEP
iya::pep::Subject SubjectOfLogin(const RelyingParty::LoginResult &login);
#endif

struct SignalEvent {
  std::string type;
  std::string payload_json;
  SubjectView subject;
  std::string jti;
  std::vector<std::string> sessions;
  bool ended = false;
  std::optional<double> iat;
  std::optional<std::string> txn;
};

class SignalsReceiver {
 public:
  struct Options {
    int poll_interval_ms = 0;
    int max_events = 0;
    std::string subject_attribute;
    std::string description;
    std::string tls_ca;
    std::string tls_cert;
    std::string tls_key;
    std::function<void(const std::string &level, const std::string &message)> log;
    // Add Subject at sign-in and Remove Subject when that person's last
    // sign-in ends. A refusal is recorded and never fails the sign-in.
    bool add_subjects = true;
    // Event types that also end the sessions they name, beyond the defaults
    // (session-revoked, sessions-revoked, account-disabled, account-purged,
    // credential-compromise), such as credential-change, token-claims-change
    // or identifier-changed. Empty by default.
    std::vector<std::string> also_end_on;
    // A tracked session idle this long, or this old, is no longer tracked
    // (docs/token-cache.md). 0 turns either off; the idle timeout is off by
    // default.
    int64_t idle_timeout_sec = 0;
    int64_t absolute_lifetime_sec = 2592000;
    // A tracked session an event ends that cannot be removed: the SET is
    // delivered again for this long from its first failure, then refused
    // and the removal retried on every poll until the bound plus the
    // absolute lifetime (30 days when off) plus 60 s. Default 900.
    int64_t removal_retry_sec = 900;
    // An event ends only sessions tracked at or before the earliest of its
    // iat, its first failed delivery and this delivery, plus this. Default 60.
    // From 0 to 3600; anything else fails configuration.
    int64_t retry_clock_tolerance_sec = 60;
#if IYA_WSFED_PEP
    // Non-owning. Events and the application subject are asked only when
    // this PEP wants them (local mode, or a central Permit cache).
    iya::pep::Pep *pep = nullptr;
#endif
  };
  // What the Add Subject and Remove Subject calls have done since the
  // receiver was made. A call is never retried: refused counts 4xx answers
  // (a 403 is expected when the person's session at the transmitter is
  // already gone), failed counts transport errors and 5xx. SSF 1.0 section
  // 9.1: a 2xx does not promise events.
  struct SubjectsHealth {
    uint64_t added = 0;
    uint64_t removed = 0;
    uint64_t refused = 0;
    uint64_t failed = 0;
    std::string last_error;
  };
  using EndFn = std::function<void(const std::vector<std::string> &ids, const SignalEvent &event)>;
  using HandlerFn = std::function<void(const SignalEvent &event)>;

  SignalsReceiver(std::string transmitter, EndFn on_end, Options options);
  ~SignalsReceiver();
  SignalsReceiver(SignalsReceiver &&) noexcept;
  SignalsReceiver &operator=(SignalsReceiver &&) noexcept;
  SignalsReceiver(const SignalsReceiver &) = delete;
  SignalsReceiver &operator=(const SignalsReceiver &) = delete;

  // Thread safety: one receiver serves every request thread. Track, Untrack,
  // IsTracked, SessionsByPerson, StreamId, GetSubjectsHealth, On and PollOnce
  // may be called from any thread at once. Handlers and onEndSessions run on
  // the poll thread (or the thread calling PollOnce): they must not block on
  // a lock the application holds while it calls Untrack or Stop.
  void Start();
  // Joins the poll thread: once Stop returns no handler or onEndSessions runs
  // on it. Called from a handler on the poll thread, it returns at once and
  // the thread ends when that handler returns.
  void Stop();
  bool PollOnce();
  void On(const std::string &event_type, HandlerFn handler);
  void Track(const std::string &local_id, const std::string &name_id, const std::string &name_id_format,
             const std::string &session_index, const std::string &subject_value, const std::string &email);
  // As Track, with the time the session ends (Unix milliseconds; 0 is never,
  // as the other overload). An expired session is no longer tracked. Expiry
  // does not remove the subject at the transmitter.
  void Track(const std::string &local_id, const std::string &name_id, const std::string &name_id_format,
             const std::string &session_index, const std::string &subject_value, const std::string &email,
             int64_t expires_at_ms);
  void Untrack(const std::string &local_id);
  bool IsTracked(const std::string &local_id) const;
  std::vector<std::string> SessionsByPerson(const std::string &person) const;
  // As Options::also_end_on, after construction: whether event_type ends
  // the sessions it names.
  void EndOn(const std::string &event_type, bool ends);
  void SetSessionLifetimes(int64_t idle_timeout_sec, int64_t absolute_lifetime_sec);
  std::string StreamId() const;
  SubjectsHealth GetSubjectsHealth() const;
  // Asks the transmitter for a verification event (SSF 1.0 section 8.1.4).
  // state, when not empty, is echoed in the event. Throws when the transmitter
  // publishes no verification_endpoint, when there is no stream yet, or when
  // the answer is other than 200 or 204.
  void Verify(const std::string &state);

 private:
  struct Impl;
  // Shared with the poll thread, which holds a reference while it runs.
  std::shared_ptr<Impl> impl_;
};


int CliMain(int argc, char **argv);

struct HttpResponse {
  int status = 0;
  std::string body;
  std::vector<std::pair<std::string, std::string>> headers;
};

HttpResponse HttpRequest(const std::string &method, const std::string &url, const std::string &content_type,
                         const std::string &body, const std::string &cookie);

class HttpServer {
 public:
  using Handler = std::function<HttpResponse(const std::string &method, const std::string &target,
                                             const std::vector<std::pair<std::string, std::string>> &headers,
                                             const std::string &body)>;
  // Serves one connection at a time.
  HttpServer(Handler handler, int *port_out);
  // Serves up to max_concurrent connections at once, each on its own thread
  // (the handler must then be thread-safe); further connections wait for a
  // slot. Every connection has receive and send timeouts. Close returns once
  // every connection in flight has been answered.
  HttpServer(Handler handler, int *port_out, int max_concurrent);
  ~HttpServer();
  void Close();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace iya::wsfed
