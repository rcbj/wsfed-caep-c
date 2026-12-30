// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "detail.hpp"
#include "token_cache.hpp"
#include "json_names.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <functional>
#include <limits>
#include <deque>
#include <set>
#include <list>
#include <map>
#include <optional>
#include <thread>

namespace iya::wsfed {
namespace {

const char *kCaep = "https://schemas.openid.net/secevent/caep/event-type/";
const char *kRisc = "https://schemas.openid.net/secevent/risc/event-type/";
const char *kSsf = "https://schemas.openid.net/secevent/ssf/event-type/";
const char *kPoll = "urn:ietf:rfc:8936";

const char *kMail[] = {
    "urn:oid:0.9.2342.19200300.100.1.3",
    "mail",
    "email",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
};

std::string ev(const char *prefix, const char *name) { return std::string(prefix) + name; }

const std::map<std::string, std::string> &event_map() {
  static const std::map<std::string, std::string> events = {
      {"session_revoked", ev(kCaep, "session-revoked")},
      {"token_claims_change", ev(kCaep, "token-claims-change")},
      {"credential_change", ev(kCaep, "credential-change")},
      {"assurance_level_change", ev(kCaep, "assurance-level-change")},
      {"device_compliance_change", ev(kCaep, "device-compliance-change")},
      {"session_established", ev(kCaep, "session-established")},
      {"session_presented", ev(kCaep, "session-presented")},
      {"risk_level_change", ev(kCaep, "risk-level-change")},
      {"account_credential_change_required", ev(kRisc, "account-credential-change-required")},
      {"account_purged", ev(kRisc, "account-purged")},
      {"account_disabled", ev(kRisc, "account-disabled")},
      {"account_enabled", ev(kRisc, "account-enabled")},
      {"identifier_changed", ev(kRisc, "identifier-changed")},
      {"identifier_recycled", ev(kRisc, "identifier-recycled")},
      {"credential_compromise", ev(kRisc, "credential-compromise")},
      {"opt_in", ev(kRisc, "opt-in")},
      {"opt_out_initiated", ev(kRisc, "opt-out-initiated")},
      {"opt_out_cancelled", ev(kRisc, "opt-out-cancelled")},
      {"opt_out_effective", ev(kRisc, "opt-out-effective")},
      {"recovery_activated", ev(kRisc, "recovery-activated")},
      {"recovery_information_changed", ev(kRisc, "recovery-information-changed")},
      {"sessions_revoked", ev(kRisc, "sessions-revoked")},
      {"verification", ev(kSsf, "verification")},
      {"stream_updated", ev(kSsf, "stream-updated")},
  };
  return events;
}

Json j_string(const std::string &s) { return obj_string(s); }
Json j_bool(bool v) { return obj_bool(v); }
Json j_num(long long n) { return obj_number(n); }
Json j_obj() {
  Json j;
  j.type = Json::Object;
  return j;
}
Json j_arr() {
  Json j;
  j.type = Json::Array;
  return j;
}
void j_put(Json &obj, const std::string &key, Json value) { obj.obj.emplace_back(key, std::move(value)); }

std::string lower_copy(std::string s) {
  for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

bool contains_str(const std::vector<std::string> &list, const std::string &value) {
  return std::find(list.begin(), list.end(), value) != list.end();
}

std::map<std::string, std::string> simple_subject(const Json *identifier, const std::string &issuer) {
  std::map<std::string, std::string> out;
  if (!identifier || identifier->type != Json::Object) return out;
  std::string fmt = string_of(identifier->get("format"));
  if (fmt.empty()) fmt = string_of(identifier->get("subject_type"));
  if (fmt == "iss_sub") {
    const Json *iss = identifier->get("iss");
    bool iss_ok = !iss || iss->type == Json::Null || (iss->type == Json::String && iss->text == issuer);
    if (iss_ok && identifier->get("sub") && identifier->get("sub")->type == Json::String) out["sub"] = identifier->get("sub")->text;
  } else if (fmt == "email") {
    if (identifier->get("email") && identifier->get("email")->type == Json::String) out["email"] = identifier->get("email")->text;
  } else if (fmt == "opaque") {
    if (identifier->get("id") && identifier->get("id")->type == Json::String) out["opaque"] = identifier->get("id")->text;
  } else if (fmt == "aliases") {
    const Json *list = identifier->get("identifiers");
    if (list && list->type == Json::Array) {
      for (const auto &child : list->arr) {
        auto part = simple_subject(&child, issuer);
        for (const auto &kv : part) out[kv.first] = kv.second;
      }
    }
  }
  return out;
}

std::vector<std::string> string_list(const Json *value) {
  std::vector<std::string> out;
  if (!value || value->type == Json::Null) return out;
  if (value->type == Json::Array) {
    for (const auto &item : value->arr) {
      if (item.type == Json::String) out.push_back(item.text);
      else if (item.type == Json::Number) out.push_back(item.text);
      else if (item.type == Json::Bool) out.push_back(item.b ? "true" : "false");
    }
    return out;
  }
  if (value->type == Json::String && !value->text.empty()) out.push_back(value->text);
  else if (value->type != Json::String) {
    std::string dumped = json_dump(*value);
    if (!dumped.empty() && dumped != "null") out.push_back(dumped);
  }
  return out;
}

struct Session {
  std::string local_id;
  std::string person;
  std::string email;
  std::string idp_session;
  // When the session ends, in Unix milliseconds; 0 is never. An expired
  // session is not tracked: IsTracked answers false and the lookups drop it.
  int64_t expires_at_ms = 0;
  bool expired(int64_t now) const { return expires_at_ms > 0 && expires_at_ms <= now; }
  // The Add/Remove Subject a session stands for: the person, else the email,
  // else none. Track and Untrack of one subject are serialized on this key.
  std::string subject_key() const {
    if (!person.empty()) return "p:" + person;
    if (!email.empty()) return "e:" + lower_copy(email);
    return "";
  }
};

// One lock per subject key. Track and Untrack hold the subject's lock across
// the index change and the Add or Remove Subject call that change implies, so
// for one subject the calls reach the transmitter in the order the index
// changed. Without it, the last session's Untrack could decide "remove", a
// concurrent Track of a new session for the same person could add and call
// Add Subject, and the late Remove Subject would leave a tracked person
// unsubscribed. Different subjects never wait on each other.
class SubjectLocks {
  struct Entry {
    std::mutex mu;
    int users = 0;
  };

 public:
  class Held {
   public:
    Held(SubjectLocks &owner, std::string key) : owner_(owner), key_(std::move(key)) {
      if (key_.empty()) return;
      std::shared_ptr<Entry> entry;
      {
        std::lock_guard<std::mutex> lock(owner_.mu_);
        auto &slot = owner_.entries_[key_];
        if (!slot) slot = std::make_shared<Entry>();
        slot->users++;
        entry = slot;
      }
      entry->mu.lock();
      entry_ = std::move(entry);
    }
    ~Held() {
      if (!entry_) return;
      entry_->mu.unlock();
      std::lock_guard<std::mutex> lock(owner_.mu_);
      if (--entry_->users == 0) owner_.entries_.erase(key_);
    }
    Held(const Held &) = delete;
    Held &operator=(const Held &) = delete;

   private:
    SubjectLocks &owner_;
    std::string key_;
    std::shared_ptr<Entry> entry_;
  };

 private:
  std::mutex mu_;
  std::map<std::string, std::shared_ptr<Entry>> entries_;
};

// What the receiver knows of the application's sign-ins (docs/token-cache.md):
// each row is sealed (AES-256-GCM) under a random key made with the index and
// held only in memory, and found by HMAC-SHA-256 of its id, person, email and
// IdP session, never by the values. A row idle for idle_ms or older than
// absolute_ms (0 is off) is gone at the next read.
#ifdef IYA_WSFED_TEST_HOOKS
// Test only: take_if loses every race (test_take_if_always_loses). Built
// only with the tests, so no shipped library carries it.
std::atomic<bool> g_take_if_always_loses{false};
#endif

class SessionIndex {
  struct Held {
    std::string person;
    std::string email;
    std::string idp_session;
    int64_t expires_at_ms = 0;
    int64_t created_ms = 0;
    int64_t last_used_ms = 0;
    std::string sealed;
    // Where the row is in order_, oldest first.
    std::list<std::string>::iterator pos;
  };

 public:
  void set_lifetimes(int64_t idle_sec, int64_t absolute_sec) {
    std::lock_guard<std::mutex> lock(mu_);
    // Seconds to milliseconds, clamped so a huge value cannot overflow: past
    // the clamp (about 292 million years) it is as good as off.
    constexpr int64_t kMaxSec = std::numeric_limits<int64_t>::max() / 1000;
    idle_ms_ = idle_sec <= 0 ? 0 : (idle_sec > kMaxSec ? kMaxSec : idle_sec) * 1000;
    absolute_ms_ = absolute_sec <= 0 ? 0 : (absolute_sec > kMaxSec ? kMaxSec : absolute_sec) * 1000;
  }
  int64_t absolute_lifetime_ms() {
    std::lock_guard<std::mutex> lock(mu_);
    return absolute_ms_;
  }
  void add(Session session) {
    if (!session.email.empty()) session.email = lower_copy(session.email);
    std::string slot = hash("wsfed-session-id", session.local_id);
    Held held;
    held.person = session.person.empty() ? std::string() : hash("wsfed-person", session.person);
    held.email = session.email.empty() ? std::string() : hash("wsfed-email", session.email);
    held.idp_session = session.idp_session.empty() ? std::string() : hash("wsfed-idp-session", session.idp_session);
    held.expires_at_ms = session.expires_at_ms;
    held.created_ms = now_ms();
    held.last_used_ms = held.created_ms;
    std::string plain = plain_of(session);
    held.sealed = tokencache::Seal(key_, "memory", kNs, slot, plain);
    tokencache::Wipe(plain);
    std::lock_guard<std::mutex> lock(mu_);
    auto again = sessions_.find(slot);
    if (again != sessions_.end()) erase(again);
    if (static_cast<int>(sessions_.size()) >= max_) {
      // Dead rows go first; only then the oldest.
      for (auto it = sessions_.begin(); it != sessions_.end();) {
        if (!live(it->second, held.created_ms)) it = erase(it);
        else ++it;
      }
      while (static_cast<int>(sessions_.size()) >= max_ && !order_.empty()) erase(sessions_.find(order_.front()));
    }
    held.pos = order_.insert(order_.end(), slot);
    sessions_[slot] = std::move(held);
  }
  void remove(const std::string &id) {
    std::string slot = hash("wsfed-session-id", id);
    std::lock_guard<std::mutex> lock(mu_);
    auto found = sessions_.find(slot);
    if (found != sessions_.end()) erase(found);
  }
  std::vector<std::string> by_person(const std::string &person) {
    std::string want = hash("wsfed-person", person);
    return find([&](const Held &h) { return !h.person.empty() && tokencache::Same(h.person, want); });
  }
  std::vector<std::string> by_email(const std::string &email) {
    std::string want = hash("wsfed-email", lower_copy(email));
    return find([&](const Held &h) { return !h.email.empty() && tokencache::Same(h.email, want); });
  }
  std::vector<std::string> by_idp(const std::string &idp) {
    std::string want = hash("wsfed-idp-session", idp);
    return find([&](const Held &h) { return !h.idp_session.empty() && tokencache::Same(h.idp_session, want); });
  }
  // Every session of the people (or, without a person, the email addresses)
  // the rows of this IdP session belong to, those rows included.
  std::vector<std::string> by_account_of_idp(const std::string &idp) {
    std::string want = hash("wsfed-idp-session", idp);
    auto of_session = [&](const Held &h) { return !h.idp_session.empty() && tokencache::Same(h.idp_session, want); };
    std::vector<std::string> people;
    std::vector<std::string> mails;
    find([&](const Held &h) {
      if (of_session(h)) {
        if (!h.person.empty()) people.push_back(h.person);
        else if (!h.email.empty()) mails.push_back(h.email);
      }
      return false;
    });
    auto among = [](const std::vector<std::string> &hashes, const std::string &h) {
      bool hit = false;
      for (const auto &one : hashes) hit = tokencache::Same(one, h) || hit;
      return hit;
    };
    return find([&](const Held &h) {
      return of_session(h) || (!h.person.empty() && among(people, h.person)) ||
             (h.person.empty() && !h.email.empty() && among(mails, h.email));
    });
  }
  // True for a live row; counts as use (written at most once a minute).
  bool contains(const std::string &id) {
    std::string slot = hash("wsfed-session-id", id);
    std::lock_guard<std::mutex> lock(mu_);
    auto found = sessions_.find(slot);
    int64_t now = now_ms();
    if (found == sessions_.end() || !live(found->second, now)) return false;
    if (now - found->second.last_used_ms >= 60000) found->second.last_used_ms = now;
    return true;
  }
  std::optional<Session> get(const std::string &id) {
    std::string slot = hash("wsfed-session-id", id);
    std::lock_guard<std::mutex> lock(mu_);
    auto found = sessions_.find(slot);
    if (found == sessions_.end()) return std::nullopt;
    return open(slot, found->second);
  }
  // Removes and returns id's session only while its subject key is still key.
  // The test hook (take_if_always_loses) makes it lose every time.
  std::optional<Session> take_if(const std::string &id, const std::string &key) {
#ifdef IYA_WSFED_TEST_HOOKS
    if (g_take_if_always_loses.load()) return std::nullopt;
#endif
    std::string slot = hash("wsfed-session-id", id);
    std::lock_guard<std::mutex> lock(mu_);
    auto found = sessions_.find(slot);
    if (found == sessions_.end()) return std::nullopt;
    std::optional<Session> session = open(slot, found->second);
    if (!session) {
      erase(found);
      return std::nullopt;
    }
    if (session->subject_key() != key) return std::nullopt;
    erase(found);
    return session;
  }
  // Those of ids whose session began at or before cut_ms; one with no known
  // start time counts as covered.
  std::vector<std::string> created_at_or_before(const std::vector<std::string> &ids, int64_t cut_ms) {
    std::vector<std::string> out;
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto &id : ids) {
      auto found = sessions_.find(hash("wsfed-session-id", id));
      if (found == sessions_.end() || found->second.created_ms <= 0 || found->second.created_ms <= cut_ms)
        out.push_back(id);
    }
    return out;
  }

 private:
  static constexpr const char *kNs = "wsfed-session";

  // Erases a row and its place in order_; mu_ is held.
  std::map<std::string, Held>::iterator erase(std::map<std::string, Held>::iterator it) {
    order_.erase(it->second.pos);
    return sessions_.erase(it);
  }

  std::string hash(const char *what, const std::string &value) const { return tokencache::SlotKey(&index_key_, what, value); }

  bool live(const Held &h, int64_t now) const {
    if (h.expires_at_ms > 0 && h.expires_at_ms <= now) return false;
    if (absolute_ms_ > 0 && now - h.created_ms >= absolute_ms_) return false;
    if (idle_ms_ > 0 && now - h.last_used_ms >= idle_ms_) return false;
    return true;
  }

  static std::string plain_of(const Session &s) {
    std::string out = s.local_id;
    out.push_back('\0');
    out += s.person;
    out.push_back('\0');
    out += s.email;
    out.push_back('\0');
    out += s.idp_session;
    return out;
  }

  std::optional<Session> open(const std::string &slot, const Held &h) const {
    std::string plain;
    if (!tokencache::Open(key_, kNs, slot, h.sealed, plain)) return std::nullopt;
    std::vector<std::string> parts;
    size_t start = 0;
    for (size_t i = 0; i <= plain.size(); i++) {
      if (i == plain.size() || plain[i] == '\0') {
        parts.push_back(plain.substr(start, i - start));
        start = i + 1;
      }
    }
    tokencache::Wipe(plain);
    if (parts.size() != 4) return std::nullopt;
    Session session;
    session.local_id = parts[0];
    session.person = parts[1];
    session.email = parts[2];
    session.idp_session = parts[3];
    session.expires_at_ms = h.expires_at_ms;
    return session;
  }

  std::vector<std::string> find(const std::function<bool(const Held &)> &match) {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<std::string> out;
    int64_t now = now_ms();
    for (auto it = sessions_.begin(); it != sessions_.end();) {
      if (!live(it->second, now)) {
        it = erase(it);
        continue;
      }
      if (match(it->second)) {
        auto session = open(it->first, it->second);
        if (session) out.push_back(session->local_id);
      }
      ++it;
    }
    return out;
  }

  std::mutex mu_;
  tokencache::SecretKey key_ = tokencache::SecretKey::Random();
  tokencache::SecretKey index_key_ = tokencache::SecretKey::Random();
  std::map<std::string, Held> sessions_;
  std::list<std::string> order_;
  int max_ = 100000;
  int64_t idle_ms_ = 0;
  int64_t absolute_ms_ = 2592000LL * 1000;
};

struct Flight {
  std::mutex mu;
  std::condition_variable cv;
  bool done = false;
  bool result = false;
  std::exception_ptr error;
};

const std::vector<std::string> &default_requested() {
  static const std::vector<std::string> values = {
      event_map().at("session_revoked"),
      event_map().at("credential_change"),
      event_map().at("assurance_level_change"),
      event_map().at("token_claims_change"),
      event_map().at("account_disabled"),
      event_map().at("account_enabled"),
      event_map().at("account_purged"),
      event_map().at("credential_compromise"),
      event_map().at("sessions_revoked"),
      event_map().at("account_credential_change_required"),
  };
  return values;
}

const std::vector<std::string> &default_ending() {
  static const std::vector<std::string> values = {
      event_map().at("session_revoked"), event_map().at("account_disabled"), event_map().at("account_purged"),
      event_map().at("credential_compromise"), event_map().at("sessions_revoked"),
  };
  return values;
}

}  // namespace

#ifdef IYA_WSFED_TEST_HOOKS
void test_take_if_always_loses(bool on) { g_take_if_always_loses.store(on); }
#endif

const std::map<std::string, std::string> &EventCatalog() { return event_map(); }

const std::vector<std::string> &CaepEvents() {
  static const std::vector<std::string> values = {
      ev(kCaep, "session-revoked"),
      ev(kCaep, "token-claims-change"),
      ev(kCaep, "credential-change"),
      ev(kCaep, "assurance-level-change"),
      ev(kCaep, "device-compliance-change"),
      ev(kCaep, "session-established"),
      ev(kCaep, "session-presented"),
      ev(kCaep, "risk-level-change"),
  };
  return values;
}

const std::vector<std::string> &RiscEvents() {
  static const std::vector<std::string> values = {
      ev(kRisc, "account-credential-change-required"),
      ev(kRisc, "account-purged"),
      ev(kRisc, "account-disabled"),
      ev(kRisc, "account-enabled"),
      ev(kRisc, "identifier-changed"),
      ev(kRisc, "identifier-recycled"),
      ev(kRisc, "credential-compromise"),
      ev(kRisc, "opt-in"),
      ev(kRisc, "opt-out-initiated"),
      ev(kRisc, "opt-out-cancelled"),
      ev(kRisc, "opt-out-effective"),
      ev(kRisc, "recovery-activated"),
      ev(kRisc, "recovery-information-changed"),
      ev(kRisc, "sessions-revoked"),
  };
  return values;
}

SubjectView SubjectOf(const std::string &sub_json, const std::string &issuer) {
  SubjectView view;
  if (sub_json.empty()) return view;
  Json item = parse_json(sub_json);
  if (item.type != Json::Object) return view;
  std::string fmt = string_of(item.get("format"));
  if (fmt.empty()) fmt = string_of(item.get("subject_type"));
  auto fill = [](SubjectView &view, const std::map<std::string, std::string> &one) {
    if (one.count("sub")) view.person = one.at("sub");
    if (one.count("email")) view.email = one.at("email");
  };
  if (fmt == "complex" || (fmt.empty() && (item.get("user") || item.get("session")))) {
    auto user = simple_subject(item.get("user"), issuer);
    auto session = simple_subject(item.get("session"), issuer);
    if (user.count("sub")) view.person = user["sub"];
    if (user.count("email")) view.email = user["email"];
    std::string session_id = session.count("opaque") ? session["opaque"] : "";
    if (session_id.empty() && session.count("sub")) session_id = session["sub"];
    if (!session_id.empty()) view.idp_session = session_id;
    return view;
  }
  fill(view, simple_subject(&item, issuer));
  return view;
}

JwsVerified VerifyCompactJws(const std::string &token, const std::string &keys_json) {
  // A token over 1 MiB is refused before anything in it is decoded or parsed.
  if (token.size() > (static_cast<size_t>(1) << 20)) fail("signature", "the SET is longer than 1 MiB");
  auto parts_split = [](const std::string &s) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i <= s.size()) {
      auto dot = s.find('.', i);
      if (dot == std::string::npos) {
        out.push_back(s.substr(i));
        break;
      }
      out.push_back(s.substr(i, dot - i));
      i = dot + 1;
    }
    return out;
  };
  auto parts = parts_split(token);
  if (parts.size() != 3) fail("signature", "the SET is not a compact JWS");
  auto decode_part = [](const std::string &value, const std::string &what) {
    for (char c : value) {
      bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
      if (!ok) fail("signature", "the SET's " + what + " is not base64url");
    }
    auto raw = b64_decode(value, true);
    return std::string(reinterpret_cast<char *>(raw.data()), raw.size());
  };
  std::string header_raw = decode_part(parts[0], "header");
  std::string payload_raw = decode_part(parts[1], "payload");
  Json header;
  Json payload;
  try {
    header = parse_jose_json(header_raw);
    payload = parse_jose_json(payload_raw);
  } catch (const json_depth_failure &e) {
    fail("signature", std::string("the SET's header or payload: ") + e.what());
  } catch (const failure &e) {
    fail("signature", std::string("the SET's header or payload is not JSON: ") + e.what());
  }
  if (header.type != Json::Object || payload.type != Json::Object) fail("signature", "the SET's header or payload is not JSON");
  if (json_names::has_duplicate(header_raw) || json_names::has_duplicate(payload_raw)) {
    fail("signature", "the SET's header or payload names a member twice");
  }
  std::string alg = string_of(header.get("alg"));
  std::string kty = sigalg::jws_kty(alg);
  if (kty.empty()) {
    std::string shown = alg.empty() ? "(no alg)" : alg;
    fail("signature", "the SET is signed with " + shown + ", which this receiver does not verify (" +
                          sigalg::jws_algorithm_list() + ")");
  }
  if (header.has("crit") && header.get("crit") && header.get("crit")->type != Json::Null) {
    fail("signature", "the SET's header has a crit member this receiver does not understand");
  }
  std::string kid = string_of(header.get("kid"));
  Json keys;
  try {
    keys = parse_jose_json(keys_json.empty() ? "{\"keys\":[]}" : keys_json);
  } catch (const failure &e) {
    fail("signature", std::string("the transmitter's JWKS is not usable JSON: ") + e.what());
  }
  const Json *list = keys.type == Json::Array ? &keys : keys.get("keys");
  std::vector<sigalg::Jwk> candidates;
  if (list && list->type == Json::Array) {
    for (const auto &key : list->arr) {
      if (key.type != Json::Object) continue;
      sigalg::Jwk jwk;
      jwk.kid = string_of(key.get("kid"));
      jwk.kty = string_of(key.get("kty"));
      jwk.crv = string_of(key.get("crv"));
      jwk.alg = string_of(key.get("alg"));
      jwk.use = string_of(key.get("use"));
      jwk.x = string_of(key.get("x"));
      jwk.y = string_of(key.get("y"));
      jwk.n = string_of(key.get("n"));
      jwk.e = string_of(key.get("e"));
      jwk.pub = string_of(key.get("pub"));
      if (sigalg::jwk_applies(alg, kid, jwk)) candidates.push_back(std::move(jwk));
    }
  }
  if (candidates.empty()) {
    std::string suffix = kid.empty() ? "" : " with kid " + kid;
    fail("signature", "the transmitter publishes no " + kty + " signing key" + suffix);
  }
  std::string data = parts[0] + "." + parts[1];
  auto signature = b64_decode(parts[2], true);
  bool ok = false;
  for (const auto &jwk : candidates) {
    try {
      ok = sigalg::verify_jws(alg, jwk, data, signature.data(), signature.size());
    } catch (const sigalg::Unavailable &unavailable) {
      fail("signature", std::string("the SET cannot be verified: ") + unavailable.what());
    }
    if (ok) break;
  }
  if (!ok) fail("signature", "the SET's signature does not verify against the transmitter's keys");
  JwsVerified verified;
  verified.header_json = header_raw;
  verified.payload_json = payload_raw;
  return verified;
}

struct SignalsReceiver::Impl {
  std::string transmitter;
  EndFn on_end;
  TlsMaterial tls;
  bool has_tls = false;
  std::vector<std::string> events_requested;
  std::mutex end_on_mu;
  std::vector<std::string> end_on;
  SessionIndex index;
  SubjectLocks subject_locks;
  std::string subject_attribute;
  std::string description;
  int poll_interval_ms = 5000;
  int max_events = 50;
  std::function<void(const std::string &, const std::string &)> log;
  bool add_subjects = true;
  std::mutex health_mu;
  SignalsReceiver::SubjectsHealth health;
#if IYA_WSFED_PEP
  // Non-owning. Set only when the PEP wants policy events on this stream.
  iya::pep::Pep *pep = nullptr;
  // requested or excluded, once start knows. A failed poll reports down and
  // leaves this so the next good poll says it again.
  std::optional<iya::pep::EventStream> pep_stream;
#endif
  std::mutex mu;
  Json config;
  Json stream;
  Json keys;
  int64_t keys_at = 0;
  bool running = false;
  std::vector<std::string> ack;
  std::map<std::string, std::pair<std::string, std::string>> errs;
  std::map<std::string, std::vector<HandlerFn>> handlers;
  std::shared_ptr<Flight> inflight;
  std::mutex poll_mu;
  // Start and Stop, one at a time. Holds the poll thread.
  std::mutex life_mu;
  std::thread thread;
  // The poll thread's id while its loop runs, so Stop (and Start) can tell
  // a call from a handler on that thread, which cannot join itself.
  std::atomic<std::thread::id> poll_thread{};
  std::mutex stop_mu;
  std::condition_variable stop_cv;
  bool stop = false;
  // Each Start's loop runs only while this is still its generation.
  uint64_t generation = 0;

  void note(const std::string &level, const std::string &message) {
    if (log) log(level, message);
    else if (level == "info") std::fprintf(stdout, "%s\n", message.c_str());
    else std::fprintf(stderr, "%s\n", message.c_str());
  }

#if IYA_WSFED_PEP
  void report_stream(std::optional<iya::pep::EventStream> state) {
    if (!pep || !state) return;
    try {
      pep->SetEventStream(*state);
    } catch (const std::exception &ex) {
      note("warn", std::string("ssf: the PEP was not told the stream state: ") + ex.what());
    }
  }
#endif

  void send_subject(bool add, const Json &subject) {
    std::string endpoint;
    std::string stream_id;
    {
      std::lock_guard<std::mutex> lock(mu);
      if (!add_subjects || !running) return;
      const char *name = add ? "add_subject_endpoint" : "remove_subject_endpoint";
      endpoint = string_of(config.get(name));
      stream_id = string_of(stream.get("stream_id"));
    }
    if (endpoint.empty() || stream_id.empty()) return;
    Json body = j_obj();
    j_put(body, "stream_id", j_string(stream_id));
    j_put(body, "subject", subject);
    if (add) j_put(body, "verified", j_bool(true));
    std::string format = string_of(subject.get("format"));
    if (format.empty()) format = "opaque";
    std::string what = add ? "adding" : "removing";
    try {
      HttpResult outcome = call("POST", endpoint, &body);
      if (outcome.status >= 200 && outcome.status < 300) {
        std::lock_guard<std::mutex> lock(health_mu);
        if (add) health.added++;
        else health.removed++;
        return;
      }
      std::string text = outcome.body.size() > 300 ? outcome.body.substr(0, 300) : outcome.body;
      std::string line = "ssf: " + what + " a subject (" + format + ") on stream " + stream_id + " answered " +
                         itoa_i(outcome.status) + ": " + text;
      {
        std::lock_guard<std::mutex> lock(health_mu);
        if (outcome.status >= 400 && outcome.status < 500) health.refused++;
        else health.failed++;
        health.last_error = line;
      }
      // A 403 is expected in a race: the person's session at the
      // transmitter ended before this call.
      if (outcome.status == 403) note("warn", line);
      else note("error", line);
    } catch (const std::exception &ex) {
      std::string line = "ssf: " + what + " a subject (" + format + ") on stream " + stream_id + " failed: " + ex.what();
      {
        std::lock_guard<std::mutex> lock(health_mu);
        health.failed++;
        health.last_error = line;
      }
      note("error", line);
    }
  }

  void subject_call(bool add, const Session &session) {
    std::string issuer;
    {
      std::lock_guard<std::mutex> lock(mu);
      if (!add_subjects || !running) return;
      issuer = string_of(config.get("issuer"));
    }
    Json subject;
    if (!session.person.empty() && !issuer.empty()) {
      subject = j_obj();
      j_put(subject, "format", j_string("iss_sub"));
      j_put(subject, "iss", j_string(issuer));
      j_put(subject, "sub", j_string(session.person));
    } else if (!session.email.empty()) {
      subject = j_obj();
      j_put(subject, "format", j_string("email"));
      j_put(subject, "email", j_string(session.email));
    } else {
      return;
    }
    send_subject(add, subject);
  }

  void track(Session session) {
    if (!session.email.empty()) session.email = lower_copy(session.email);
    SubjectLocks::Held held(subject_locks, session.subject_key());
    index.add(session);
    subject_call(true, session);
  }

  // kRemoved, or kNotThere (nothing to remove), or kLost when the session
  // was re-tracked under another subject eight times while being looked at:
  // it is left in place (it may be a newer sign-in), and the caller fails
  // the removal so the SET is delivered again.
  enum class Forgot { kRemoved, kNotThere, kLost };
  Forgot forget(const std::string &local_id) {
    for (int attempt = 0; attempt < 8; attempt++) {
      auto seen = index.get(local_id);
      if (!seen) return Forgot::kNotThere;
      std::string key = seen->subject_key();
      SubjectLocks::Held held(subject_locks, key);
      // Re-tracked under another subject since the look: look again.
      auto taken = index.take_if(local_id, key);
      if (!taken) continue;
      std::vector<std::string> others;
      if (!taken->person.empty()) others = index.by_person(taken->person);
      else if (!taken->email.empty()) others = index.by_email(taken->email);
      if (others.empty()) subject_call(false, *taken);
      return Forgot::kRemoved;
    }
    return Forgot::kLost;
  }

  void add_application_subject() {
#if IYA_WSFED_PEP
    if (!add_subjects || !pep) return;
    std::string application = pep->Config().application;
    if (application.empty()) return;
    Json subject = j_obj();
    j_put(subject, "format", j_string("opaque"));
    j_put(subject, "id", j_string(application));
    send_subject(true, subject);
#endif
  }

  HttpResult call(const std::string &method, const std::string &url, const Json *body) {
    std::vector<std::pair<std::string, std::string>> headers = {{"accept", "application/json"}};
    std::string payload;
    const std::string *sent = nullptr;
    if (body) {
      payload = json_dump(*body);
      sent = &payload;
      headers.emplace_back("content-type", "application/json");
    }
    return http_send(method, url, headers, sent, has_tls ? &tls : nullptr, "ssf");
  }

  // The same verification request the other receivers make. Not a new protocol.
  void verify(const std::string &state) {
    std::string endpoint;
    std::string stream_id;
    {
      std::lock_guard<std::mutex> lock(mu);
      endpoint = string_of(config.get("verification_endpoint"));
      stream_id = string_of(stream.get("stream_id"));
    }
    if (endpoint.empty()) fail("ssf", "the transmitter publishes no verification_endpoint");
    if (stream_id.empty()) fail("ssf", "the receiver has no stream yet");
    Json body = j_obj();
    j_put(body, "stream_id", j_string(stream_id));
    if (!state.empty()) j_put(body, "state", j_string(state));
    HttpResult answer = call("POST", endpoint, &body);
    if (answer.status != 200 && answer.status != 204)
      fail("ssf", "verification answered " + itoa_i(answer.status));
  }

  // unique_names: a member named twice is refused, as in a JOSE header. Every
  // answer from the transmitter (discovery, the JWKS, polls) is read that way.
  Json parse_body(const std::string &body, bool unique_names) {
    if (body.empty()) return Json();
    try {
      return unique_names ? parse_jose_json(body) : parse_json(body);
    } catch (const failure &) {
      Json text;
      text.type = Json::String;
      text.text = body;
      return text;
    }
  }

  Json discover() {
    std::string url = transmitter + "/.well-known/ssf-configuration";
    HttpResult answer = call("GET", url, nullptr);
    Json config = parse_body(answer.body, true);
    if (answer.status != 200 || config.type != Json::Object || string_of(config.get("configuration_endpoint")).empty() ||
        string_of(config.get("jwks_uri")).empty()) {
      fail("ssf", url + " answered " + itoa_i(answer.status) + " without a usable transmitter configuration");
    }
    const Json *supported = config.get("delivery_methods_supported");
    if (supported && supported->type == Json::Array) {
      bool found = false;
      for (const auto &item : supported->arr) {
        if (item.type == Json::String && item.text == kPoll) found = true;
      }
      if (!found) fail("ssf", "the transmitter does not offer poll delivery (RFC 8936)");
    }
    return config;
  }

  Json jwks(bool force) {
    std::unique_lock<std::mutex> lock(mu);
    if (!force && keys.type == Json::Object && keys.get("keys") && now_ms() - keys_at < 3600LL * 1000) {
      return keys;
    }
    std::string uri = string_of(config.get("jwks_uri"));
    lock.unlock();
    HttpResult answer = call("GET", uri, nullptr);
    Json body = parse_body(answer.body, true);
    bool has_keys = body.type == Json::Object && body.get("keys");
    if (answer.status != 200 || !has_keys) fail("ssf", "the transmitter's JWKS answered " + itoa_i(answer.status));
    lock.lock();
    keys = body;
    keys_at = now_ms();
    return keys;
  }

  // A stream found rather than created can predate an event type this
  // receiver asks for now: the embedded PEP's pep-policies-changed, added once
  // the configuration gained a pep section (or moved from central to local).
  // Reused as it was, the transmitter never sends that type and the PEP hears
  // of a change only on its fallback poll. PATCH merges the missing types in
  // (SSF 1.0, updating a stream). A transmitter that refuses leaves the stream
  // as it was, the refusal goes to the log as an error, and the receiver still
  // starts.
  Json with_requested_events(const Json &stream, const std::string &endpoint) {
    auto listed = [&](const char *name) -> std::optional<std::vector<std::string>> {
      const Json *list = stream.get(name);
      if (!list || list->type != Json::Array) return std::nullopt;
      std::vector<std::string> out;
      for (const auto &item : list->arr) {
        if (item.type == Json::String) out.push_back(item.text);
      }
      return out;
    };
    std::optional<std::vector<std::string>> requested = listed("events_requested");
    if (!requested) requested = listed("events_delivered");
    if (!requested) return stream;
    std::vector<std::string> missing;
    for (const auto &event : events_requested) {
      if (!contains_str(*requested, event)) missing.push_back(event);
    }
    if (missing.empty()) return stream;
    std::string stream_id = string_of(stream.get("stream_id"));
    std::string names;
    for (const auto &event : missing) names += (names.empty() ? "" : ", ") + event;
    Json body = j_obj();
    j_put(body, "stream_id", j_string(stream_id));
    Json merged = j_arr();
    for (const auto &event : *requested) merged.arr.push_back(j_string(event));
    for (const auto &event : missing) merged.arr.push_back(j_string(event));
    j_put(body, "events_requested", std::move(merged));
    std::string line;
    try {
      HttpResult answer = call("PATCH", endpoint, &body);
      Json updated = parse_body(answer.body, true);
      if (answer.status == 200 && updated.type == Json::Object && string_of(updated.get("stream_id")) == stream_id) {
        const Json *delivery = stream.get("delivery");
        if (!updated.has("delivery") && delivery) j_put(updated, "delivery", *delivery);
        return updated;
      }
      std::string text = json_dump(updated);
      if (text.size() > 300) text.resize(300);
      line = "ssf: adding " + names + " to stream " + stream_id + " answered " + itoa_i(answer.status) + ": " + text;
    } catch (const std::exception &err) {
      line = "ssf: adding " + names + " to stream " + stream_id + " failed: " + err.what();
    }
    note("error", line);
    return stream;
  }

  Json ensure_stream() {
    std::string endpoint;
    {
      std::lock_guard<std::mutex> lock(mu);
      endpoint = string_of(config.get("configuration_endpoint"));
    }
    HttpResult answer = call("GET", endpoint, nullptr);
    Json parsed = parse_body(answer.body, true);
    if (answer.status == 200) {
      std::vector<const Json *> all;
      if (parsed.type == Json::Array) {
        for (const auto &item : parsed.arr) all.push_back(&item);
      } else if (parsed.type == Json::Object) {
        all.push_back(&parsed);
      }
      for (const Json *item : all) {
        if (!item || item->type != Json::Object || string_of(item->get("stream_id")).empty()) continue;
        const Json *delivery = item->get("delivery");
        if (delivery && string_of(delivery->get("method")) == kPoll) return with_requested_events(*item, endpoint);
      }
    } else if (answer.status != 404) {
      std::string text = json_dump(parsed);
      if (text.size() > 300) text.resize(300);
      fail("ssf", "listing the streams at " + endpoint + " answered " + itoa_i(answer.status) + ": " + text);
    }
    Json body = j_obj();
    Json delivery = j_obj();
    j_put(delivery, "method", j_string(kPoll));
    j_put(body, "delivery", std::move(delivery));
    Json events = j_arr();
    for (const auto &event : events_requested) events.arr.push_back(j_string(event));
    j_put(body, "events_requested", std::move(events));
    if (!description.empty()) j_put(body, "description", j_string(description));
    answer = call("POST", endpoint, &body);
    parsed = parse_body(answer.body, true);
    if ((answer.status != 200 && answer.status != 201) || parsed.type != Json::Object || string_of(parsed.get("stream_id")).empty()) {
      std::string text = answer.body.size() > 300 ? answer.body.substr(0, 300) : answer.body;
      fail("ssf", "creating a stream at " + endpoint + " answered " + itoa_i(answer.status) + ": " + text);
    }
    return parsed;
  }

  std::vector<std::string> sessions_for(const std::string &event_type, const SubjectView &subject) {
    if (event_type == event_map().at("verification") || event_type == event_map().at("stream_updated")) return {};
    // Only CAEP session-revoked narrows to the session a complex subject
    // names. Every other event is about the account: every session of its
    // person (or email), and, when the subject names only a session, every
    // session of the people that session belongs to.
    if (subject.idp_session && event_type == event_map().at("session_revoked")) return index.by_idp(*subject.idp_session);
    if (subject.person) return index.by_person(*subject.person);
    if (subject.email) return index.by_email(*subject.email);
    if (subject.idp_session) return index.by_account_of_idp(*subject.idp_session);
    return {};
  }

  // The clock tolerance a SET's time is given against a session's start.
  int64_t clock_tolerance_ms = 60000;

  // Thrown by handle when a removal must be tried again: the SET is neither
  // acknowledged nor refused, so the transmitter delivers it again.
  struct redeliver_set : std::runtime_error {
    using std::runtime_error::runtime_error;
  };
  // Thrown by handle when the SET is refused past the bound; its removal
  // goes on the local retry list.
  struct refuse_set : std::runtime_error {
    using std::runtime_error::runtime_error;
  };
  struct LocalRetry {
    SignalEvent event;
    std::vector<std::string> ids;
    int64_t cut_ms = 0;
    int64_t deadline_ms = 0;
  };
  static constexpr size_t kFailuresMax = 10000;
  static constexpr size_t kRetryBatch = 100;
  int64_t removal_retry_ms = 900000;
  std::map<std::string, int64_t> first_failure;
  std::deque<std::string> first_failure_order;
  std::set<std::string> evicted_failures;
  std::deque<std::string> evicted_order;
  std::deque<LocalRetry> local_retry;

  void handle(const std::string &jti, const std::string &token) {
    const int64_t arrived_ms = now_ms();
    std::vector<LocalRetry> failed;
    Json keyset = jwks(false);
    JwsVerified verified;
    try {
      verified = VerifyCompactJws(token, json_dump(keyset));
    } catch (const failure &ex) {
      std::string message = ex.what();
      if (message.find("publishes no") != std::string::npos || message.find("does not verify") != std::string::npos) {
        try {
          keyset = jwks(true);
          verified = VerifyCompactJws(token, json_dump(keyset));
        } catch (const failure &) {
          throw ex;
        }
      } else {
        throw;
      }
    }
    Json header = parse_json(verified.header_json);
    Json payload = parse_json(verified.payload_json);
    const Json *typ = header.get("typ");
    if (typ && typ->type != Json::Null) {
      std::string shown = typ->type == Json::String ? typ->text : json_dump(*typ);
      if (lower_copy(shown) != "secevent+jwt") fail("validation", "the SET's typ is " + shown);
    }
    std::string issuer;
    Json stream_copy;
    {
      std::lock_guard<std::mutex> lock(mu);
      issuer = string_of(config.get("issuer"));
      stream_copy = stream;
    }
    std::string got_iss = payload.get("iss") ? (payload.get("iss")->type == Json::String ? payload.get("iss")->text : json_dump(*payload.get("iss"))) : "";
    if (string_of(payload.get("iss")) != issuer) fail("validation", "the SET was issued by " + got_iss + ", not " + issuer);
    auto want_list = string_list(stream_copy.get("aud"));
    auto aud_list = string_list(payload.get("aud"));
    if (!want_list.empty()) {
      bool hit = false;
      for (const auto &item : aud_list) {
        if (contains_str(want_list, item)) hit = true;
      }
      if (!hit) {
        std::string joined;
        for (size_t i = 0; i < aud_list.size(); i++) {
          if (i) joined += ", ";
          joined += aud_list[i];
        }
        fail("validation", "the SET is for " + joined + ", not this stream");
      }
    }
    if (payload.get("jti") && payload.get("jti")->type != Json::Null && string_of(payload.get("jti")) != jti) {
      fail("validation", "the SET's jti is not the one it was delivered under");
    }
    const Json *events = payload.get("events");
    if (!events || events->type != Json::Object || events->obj.empty()) fail("validation", "the SET carries no events");
    for (const auto &event_kv : events->obj) {
      const Json *sub = payload.get("sub_id");
      if (!sub || sub->type == Json::Null) {
        if (event_kv.second.type == Json::Object) sub = event_kv.second.get("subject");
      }
      SubjectView subject;
      if (sub && sub->type == Json::Object) subject = SubjectOf(json_dump(*sub), issuer);
      // Only sessions that began at or before the event (the earlier of its
      // iat and its arrival, plus the clock tolerance) are ended: a SET that
      // arrives late does not end a sign-in made after it.
      // The first failed delivery of this SET too: a redelivery must not
      // widen what it ends to sign-ins made since.
      int64_t since_ms = arrived_ms;
      {
        std::lock_guard<std::mutex> lock(mu);
        auto first = first_failure.find(jti);
        if (first != first_failure.end() && first->second < since_ms) since_ms = first->second;
      }
      if (const Json *iat = payload.get("iat")) {
        double n = 0;
        if (iat->type == Json::Number && json_as_float(*iat, n) && n > 0 && n * 1000 < static_cast<double>(since_ms))
          since_ms = static_cast<int64_t>(n * 1000);
      }
      const int64_t cut_ms = since_ms + clock_tolerance_ms;
      auto sessions = index.created_at_or_before(sessions_for(event_kv.first, subject), cut_ms);
      bool ends = false;
      {
        std::lock_guard<std::mutex> lock(end_on_mu);
        ends = contains_str(end_on, event_kv.first) && !sessions.empty();
      }
      SignalEvent event;
      event.type = event_kv.first;
      event.payload_json = json_dump(event_kv.second);
      event.subject = subject;
      event.jti = jti;
      event.sessions = sessions;
      event.ended = ends;
      if (payload.get("iat") && payload.get("iat")->type == Json::Number) {
        double n = 0;
        if (json_as_float(*payload.get("iat"), n)) event.iat = n;
      }
      if (payload.get("txn") && payload.get("txn")->type == Json::String) event.txn = payload.get("txn")->text;
      if (ends) {
        // The library's own removals first, then the application's: a
        // callback that throws cannot keep a row this receiver tracks.
        // Each on its own: one that fails is logged and the rest still go,
        // so on_end hears of every session already forgotten.
        std::vector<std::string> forgotten;
        std::vector<std::string> left;
        for (const auto &local : sessions) {
          try {
            // Only what this removed is told to on_end.
            Forgot done = forget(local);
            if (done == Forgot::kRemoved) forgotten.push_back(local);
            else if (done == Forgot::kLost) left.push_back(local);
          } catch (const std::exception &ex) {
            note("error", std::string("ssf: forgetting a tracked session failed: ") + ex.what());
            left.push_back(local);
          } catch (...) {
            note("error", "ssf: forgetting a tracked session failed");
            left.push_back(local);
          }
        }
        if (!left.empty()) {
          // A removal failure, like any other: redelivered within the bound,
          // retried here past it (failed_removal).
          LocalRetry retry;
          retry.event = event;
          retry.ids = left;
          retry.cut_ms = cut_ms;
          failed.push_back(std::move(retry));
        }
        // Only the sessions actually forgotten are ended by the application.
        event.sessions = forgotten;
        try {
          if (!forgotten.empty()) on_end(forgotten, event);
        } catch (const std::exception &ex) {
          note("error", "ssf: onEndSessions threw for " + event_type_name(event.type) + " (SET " + jti +
                            " is still acknowledged): " + ex.what());
        } catch (...) {
          note("error", "ssf: onEndSessions threw for " + event_type_name(event.type) + " (SET " + jti +
                            " is still acknowledged)");
        }
      }
      std::vector<HandlerFn> handlers_now;
      {
        std::lock_guard<std::mutex> lock(mu);
        if (handlers.count(event.type)) handlers_now.insert(handlers_now.end(), handlers[event.type].begin(), handlers[event.type].end());
        if (handlers.count("*")) handlers_now.insert(handlers_now.end(), handlers["*"].begin(), handlers["*"].end());
      }
      for (const auto &handler : handlers_now) {
        try {
          handler(event);
        } catch (const std::exception &ex) {
          note("error", "ssf: a handler for " + event.type + " threw (SET " + jti + " is still acknowledged): " + ex.what());
        } catch (...) {
          note("error", "ssf: a handler for " + event.type + " threw (SET " + jti + " is still acknowledged)");
        }
      }
    }
    if (!failed.empty()) failed_removal(jti, payload, std::move(failed), arrived_ms);
    else forget_failure(jti);
  }

  // A session an event ends that could not be removed: within
  // removal_retry_ms of the SET's first failure (and of its iat) the SET is
  // neither acknowledged nor refused, so it is delivered again; past that it
  // is refused and the removal goes on the local retry list, which every
  // poll tries until it succeeds or reaches its deadline (the bound plus the
  // absolute lifetime, 30 days when off, plus 60 s, from the first failure).
  void failed_removal(const std::string &jti, const Json &payload, std::vector<LocalRetry> failed,
                      int64_t arrived_ms) {
    int64_t now = now_ms();
    // A first failure is recorded at the SET's arrival, the time its cut-off
    // is taken from.
    int64_t first = arrived_ms;
    bool evicted = false;
    {
      std::lock_guard<std::mutex> lock(mu);
      auto it = first_failure.find(jti);
      if (it != first_failure.end()) {
        first = it->second;
      } else if (evicted_failures.count(jti)) {
        evicted = true;
      } else {
        while (first_failure_order.size() >= kFailuresMax) {
          std::string gone = first_failure_order.front();
          first_failure_order.pop_front();
          first_failure.erase(gone);
          if (evicted_order.size() >= kFailuresMax) {
            evicted_failures.erase(evicted_order.front());
            evicted_order.pop_front();
          }
          evicted_failures.insert(gone);
          evicted_order.push_back(gone);
        }
        first_failure[jti] = arrived_ms;
        first_failure_order.push_back(jti);
      }
    }
    bool stale = evicted || now - first >= removal_retry_ms;
    double iat = 0;
    const Json *iat_json = payload.get("iat");
    if (iat_json && iat_json->type == Json::Number && json_as_float(*iat_json, iat) && iat > 0 &&
        static_cast<double>(now) - iat * 1000 >= static_cast<double>(removal_retry_ms))
      stale = true;
    if (!stale) throw redeliver_set("a tracked session it ends could not be removed yet");
    int64_t lifetime_ms = index.absolute_lifetime_ms();
    if (lifetime_ms <= 0) lifetime_ms = 2592000LL * 1000;
    int64_t deadline = first + removal_retry_ms + lifetime_ms + 60000;
    size_t dropped = 0;
    {
      std::lock_guard<std::mutex> lock(mu);
      for (auto &one : failed) {
        one.deadline_ms = deadline;
        while (local_retry.size() >= kFailuresMax) {
          local_retry.pop_front();
          dropped++;
        }
        local_retry.push_back(std::move(one));
      }
    }
    // Logged after mu is released: the log callback is the application's.
    if (dropped > 0)
      note("error", "ssf: the local list of removals to retry is full; the oldest " + itoa_i(static_cast<long long>(dropped)) +
                        " were dropped");
    forget_failure(jti);
    note("error", "ssf: a tracked session a Shared Signals event ends could not be removed for " +
                      itoa_i(removal_retry_ms / 1000) + " s; the SET is refused and the removal is retried on every poll");
    throw refuse_set("the receiver could not apply the event yet");
  }

  void forget_failure(const std::string &jti) {
    std::lock_guard<std::mutex> lock(mu);
    if (first_failure.erase(jti) == 0) return;
    first_failure_order.erase(std::remove(first_failure_order.begin(), first_failure_order.end(), jti),
                              first_failure_order.end());
  }

  // Tries the local list at the start of every poll: at most kRetryBatch.
  // A session signed in after the cut-off is kept; one forgotten now is
  // told to on_end; one still lost stays on the list.
  void retry_locally() {
    std::vector<LocalRetry> batch;
    {
      std::lock_guard<std::mutex> lock(mu);
      while (!local_retry.empty() && batch.size() < kRetryBatch) {
        batch.push_back(std::move(local_retry.front()));
        local_retry.pop_front();
      }
    }
    std::vector<LocalRetry> again;
    for (auto &one : batch) {
      if (now_ms() >= one.deadline_ms) {
        note("error", "ssf: a removal from a Shared Signals event was still failing at its deadline; it is dropped");
        continue;
      }
      std::vector<std::string> covered = index.created_at_or_before(one.ids, one.cut_ms);
      std::vector<std::string> forgotten;
      std::vector<std::string> left;
      for (const auto &local : covered) {
        try {
          Forgot done = forget(local);
          if (done == Forgot::kRemoved) forgotten.push_back(local);
          else if (done == Forgot::kLost) left.push_back(local);
        } catch (const std::exception &ex) {
          note("error", std::string("ssf: forgetting a tracked session failed: ") + ex.what());
          left.push_back(local);
        } catch (...) {
          note("error", "ssf: forgetting a tracked session failed");
          left.push_back(local);
        }
      }
      if (!forgotten.empty()) {
        SignalEvent event = one.event;
        event.sessions = forgotten;
        try {
          on_end(forgotten, event);
        } catch (const std::exception &ex) {
          note("error", std::string("ssf: onEndSessions threw for a retried removal: ") + ex.what());
        } catch (...) {
          note("error", "ssf: onEndSessions threw for a retried removal");
        }
      }
      if (!left.empty()) {
        one.ids = left;
        again.push_back(std::move(one));
      }
    }
    std::lock_guard<std::mutex> lock(mu);
    for (auto &one : again) local_retry.push_back(std::move(one));
  }

  static std::string event_type_name(const std::string &type) { return type; }

  bool poll_now() {
    retry_locally();
    std::string url;
    std::vector<std::string> ack_now;
    std::map<std::string, std::pair<std::string, std::string>> errs_now;
    {
      std::lock_guard<std::mutex> lock(mu);
      const Json *delivery = stream.get("delivery");
      url = delivery ? string_of(delivery->get("endpoint_url")) : "";
      ack_now.swap(ack);
      errs_now.swap(errs);
    }
    Json body = j_obj();
    j_put(body, "maxEvents", j_num(max_events));
    j_put(body, "returnImmediately", j_bool(true));
    if (!ack_now.empty()) {
      Json arr = j_arr();
      for (const auto &item : ack_now) arr.arr.push_back(j_string(item));
      j_put(body, "ack", std::move(arr));
    }
    if (!errs_now.empty()) {
      Json obj = j_obj();
      for (const auto &kv : errs_now) {
        Json err = j_obj();
        j_put(err, "err", j_string(kv.second.first));
        j_put(err, "description", j_string(kv.second.second));
        j_put(obj, kv.first, std::move(err));
      }
      j_put(body, "setErrs", std::move(obj));
    }
    HttpResult answer;
    try {
      answer = call("POST", url, &body);
    } catch (...) {
      restore(ack_now, errs_now);
      throw;
    }
    if (answer.status != 200) {
      restore(ack_now, errs_now);
      std::string text = answer.body.size() > 300 ? answer.body.substr(0, 300) : answer.body;
      fail("ssf", "the poll answered " + itoa_i(answer.status) + ": " + text);
    }
    Json payload = parse_body(answer.body, true);
    const Json *sets = payload.type == Json::Object ? payload.get("sets") : nullptr;
    if (sets && sets->type == Json::Object) {
      for (const auto &kv : sets->obj) {
        std::string text = kv.second.type == Json::String ? kv.second.text : "";
        try {
          handle(kv.first, text);
          std::lock_guard<std::mutex> lock(mu);
          ack.push_back(kv.first);
        } catch (const redeliver_set &ex) {
          // Neither acknowledged nor refused: delivered again, within the
          // bound (failed_removal). Logged once per delivery.
          note("error", "ssf: SET " + kv.first + " is not acknowledged and will be delivered again: " + ex.what());
        } catch (const refuse_set &ex) {
          std::lock_guard<std::mutex> lock(mu);
          errs[kv.first] = {"invalid_request", ex.what()};
        } catch (const failure &ex) {
          note("warn", "ssf: SET " + kv.first + " refused: " + ex.what());
          std::string code = ex.code == "signature" ? "invalid_key" : "invalid_request";
          std::lock_guard<std::mutex> lock(mu);
          errs[kv.first] = {code, ex.what()};
        } catch (const std::exception &ex) {
          note("warn", "ssf: SET " + kv.first + " refused: " + ex.what());
          std::lock_guard<std::mutex> lock(mu);
          errs[kv.first] = {"invalid_request", ex.what()};
        } catch (...) {
          note("warn", "ssf: SET " + kv.first + " refused: an unexpected error");
          std::lock_guard<std::mutex> lock(mu);
          errs[kv.first] = {"invalid_request", "the receiver could not handle the SET"};
        }
      }
    }
    const Json *more = payload.type == Json::Object ? payload.get("moreAvailable") : nullptr;
    return more && more->type == Json::Bool && more->b;
  }

  void restore(const std::vector<std::string> &ack_now, const std::map<std::string, std::pair<std::string, std::string>> &errs_now) {
    std::lock_guard<std::mutex> lock(mu);
    std::vector<std::string> merged = ack_now;
    merged.insert(merged.end(), ack.begin(), ack.end());
    ack.swap(merged);
    auto kept = errs;
    errs = errs_now;
    for (const auto &kv : kept) errs[kv.first] = kv.second;
  }

  bool alive(uint64_t gen) {
    {
      std::lock_guard<std::mutex> lock(stop_mu);
      if (stop || generation != gen) return false;
    }
    std::lock_guard<std::mutex> lock(mu);
    return running;
  }

  void loop(uint64_t gen) {
    poll_thread.store(std::this_thread::get_id());
    while (alive(gen)) {
      int delay = poll_interval_ms;
      try {
        bool more = poll_shared();
        if (more) delay = 0;
      } catch (const std::exception &ex) {
        note("warn", std::string("ssf: poll failed: ") + ex.what());
        delay = poll_interval_ms * 4;
        if (delay > 60000) delay = 60000;
      } catch (...) {
        note("warn", "ssf: poll failed: an unexpected error");
        delay = poll_interval_ms * 4;
        if (delay > 60000) delay = 60000;
      }
      std::unique_lock<std::mutex> lock(stop_mu);
      if (stop_cv.wait_for(lock, std::chrono::milliseconds(delay), [&] { return stop || generation != gen; })) break;
    }
    std::thread::id me = std::this_thread::get_id();
    poll_thread.compare_exchange_strong(me, std::thread::id());
  }

  bool on_poll_thread() const { return poll_thread.load() == std::this_thread::get_id(); }

  bool poll_shared() {
    std::shared_ptr<Flight> mine;
    {
      std::unique_lock<std::mutex> lock(poll_mu);
      if (inflight) {
        auto current = inflight;
        lock.unlock();
        std::unique_lock<std::mutex> fl(current->mu);
        current->cv.wait(fl, [&] { return current->done; });
        if (current->error) std::rethrow_exception(current->error);
        return current->result;
      }
      mine = std::make_shared<Flight>();
      inflight = mine;
    }
    bool result = false;
    std::exception_ptr err;
    try {
      result = poll_now();
      // Under mu, so a poll that lands while Stop runs cannot report the
      // stream back after Stop reported it down.
#if IYA_WSFED_PEP
      std::lock_guard<std::mutex> lock(mu);
      report_stream(running ? pep_stream : std::optional<iya::pep::EventStream>(iya::pep::EventStream::Down));
#endif
    } catch (...) {
#if IYA_WSFED_PEP
      if (pep) report_stream(iya::pep::EventStream::Down);
#endif
      err = std::current_exception();
    }
    {
      std::lock_guard<std::mutex> lock(poll_mu);
      if (inflight == mine) inflight.reset();
    }
    {
      std::lock_guard<std::mutex> fl(mine->mu);
      mine->result = result;
      mine->error = err;
      mine->done = true;
    }
    mine->cv.notify_all();
    if (err) std::rethrow_exception(err);
    return result;
  }
};

SignalsReceiver::SignalsReceiver(std::string transmitter, EndFn on_end, Options options) : impl_(std::make_shared<Impl>()) {
  if (!on_end) fail("config", "onEndSessions is required");
  if (transmitter.compare(0, 7, "http://") != 0 && transmitter.compare(0, 8, "https://") != 0) {
    fail("config", "transmitter must be an http(s) URL");
  }
  while (!transmitter.empty() && transmitter.back() == '/') transmitter.pop_back();
  impl_->transmitter = std::move(transmitter);
  impl_->on_end = std::move(on_end);
  impl_->events_requested = default_requested();
  impl_->end_on = default_ending();
  for (const std::string &item : options.also_end_on) {
    if (!contains_str(impl_->end_on, item)) impl_->end_on.push_back(item);
  }
  impl_->index.set_lifetimes(options.idle_timeout_sec, options.absolute_lifetime_sec);
  {
    constexpr int64_t kMaxSec = std::numeric_limits<int64_t>::max() / 4000;
    constexpr int64_t kMaxClockToleranceSec = 3600;
    int64_t bound = options.removal_retry_sec < 0 ? 0 : std::min(options.removal_retry_sec, kMaxSec);
    impl_->removal_retry_ms = bound * 1000;
    if (options.retry_clock_tolerance_sec < 0 || options.retry_clock_tolerance_sec > kMaxClockToleranceSec)
      fail("config", "retry_clock_tolerance_sec must be from 0 to 3600");
    impl_->clock_tolerance_ms = options.retry_clock_tolerance_sec * 1000;
  }
  if (options.poll_interval_ms > 0) impl_->poll_interval_ms = options.poll_interval_ms;
  if (options.max_events > 0) impl_->max_events = options.max_events;
  if (!options.subject_attribute.empty()) impl_->subject_attribute = options.subject_attribute;
  impl_->description = options.description;
  impl_->log = std::move(options.log);
  if (!options.tls_ca.empty() || !options.tls_cert.empty() || !options.tls_key.empty()) {
    impl_->has_tls = true;
    impl_->tls.ca = options.tls_ca;
    impl_->tls.cert = options.tls_cert;
    impl_->tls.key = options.tls_key;
  }
  impl_->add_subjects = options.add_subjects;
#if IYA_WSFED_PEP
  if (options.pep) {
    if (!options.tls_key.empty()) {
      std::optional<std::string> mine = iya::pep::PemThumbprint(options.tls_key);
      std::string theirs = options.pep->KeyThumbprint();
      if (mine && !mine->empty() && !theirs.empty() && *mine == theirs) {
        fail("config", "the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own");
      }
    }
    if (pep_wants_events(*options.pep)) {
      impl_->pep = options.pep;
      if (!contains_str(impl_->events_requested, iya::pep::kPoliciesChangedEvent)) {
        impl_->events_requested.emplace_back(iya::pep::kPoliciesChangedEvent);
      }
      iya::pep::Pep *pep = options.pep;
      impl_->handlers[iya::pep::kPoliciesChangedEvent].push_back([pep](const SignalEvent &event) {
        pep->OnPolicyEvent(iya::pep::Parse(event.payload_json));
      });
    }
  }
#endif
}

SignalsReceiver::~SignalsReceiver() { Stop(); }
SignalsReceiver::SignalsReceiver(SignalsReceiver &&) noexcept = default;
SignalsReceiver &SignalsReceiver::operator=(SignalsReceiver &&other) noexcept {
  if (this != &other) {
    // The receiver being replaced stops first: its thread never outlives it.
    Stop();
    impl_ = std::move(other.impl_);
  }
  return *this;
}

void SignalsReceiver::Start() {
  // The poll thread shares Impl with this object, never this object itself.
  std::shared_ptr<Impl> impl = impl_;
  if (!impl) fail("config", "the receiver was moved from");
  if (impl->on_poll_thread()) fail("config", "Start cannot be called from a handler on the poll thread");
  std::lock_guard<std::mutex> life(impl->life_mu);
  {
    std::lock_guard<std::mutex> lock(impl->mu);
    if (impl->running) return;
  }
  Json config = impl->discover();
  {
    std::lock_guard<std::mutex> lock(impl->mu);
    impl->config = config;
  }
  impl->jwks(true);
  Json stream = impl->ensure_stream();
#if IYA_WSFED_PEP
  if (impl->pep) {
    const char *event = iya::pep::kPoliciesChangedEvent;
    auto carries = [&](const char *name) -> std::optional<bool> {
      const Json *list = stream.get(name);
      if (!list || list->type != Json::Array) return std::nullopt;
      for (const auto &item : list->arr) {
        if (item.type == Json::String && item.text == event) return true;
      }
      return false;
    };
    std::optional<bool> delivered_carries = carries("events_delivered");
    bool carried = true;
    if (delivered_carries) carried = *delivered_carries;
    else {
      std::optional<bool> requested_carries = carries("events_requested");
      if (requested_carries) carried = *requested_carries;
    }
    iya::pep::EventStream state = carried ? iya::pep::EventStream::Requested : iya::pep::EventStream::Excluded;
    impl->pep_stream = state;
    impl->report_stream(state);
  }
#endif
  const Json *delivery = stream.get("delivery");
  if (!delivery || string_of(delivery->get("endpoint_url")).empty()) fail("ssf", "the stream has no poll endpoint_url");
  {
    std::lock_guard<std::mutex> lock(impl->mu);
    if (impl->running) {
      impl->stream = stream;
      return;
    }
    impl->stream = stream;
    impl->running = true;
  }
  uint64_t gen = 0;
  {
    std::lock_guard<std::mutex> stop_lock(impl->stop_mu);
    impl->stop = false;
    gen = ++impl->generation;
  }
  const Json *delivered = stream.get("events_delivered");
  int count = delivered && delivered->type == Json::Array ? static_cast<int>(delivered->arr.size()) : 0;
  impl->note("info", "ssf: polling stream " + string_of(stream.get("stream_id")) + " at " + string_of(delivery->get("endpoint_url")) +
                          ", delivering " + itoa_i(count) + " event type(s)");
  impl->add_application_subject();
  // A thread that stopped itself from a handler was detached and ends on
  // its own; one that is still joinable is joined before it is replaced.
  if (impl->thread.joinable()) impl->thread.join();
  // The thread owns a reference to Impl, never to this object: a receiver
  // moved or destroyed while the thread runs leaves it nothing dangling.
  impl->thread = std::thread([impl, gen] { impl->loop(gen); });
}

void SignalsReceiver::Stop() {
  std::shared_ptr<Impl> impl = impl_;
  if (!impl) return;
  {
    std::lock_guard<std::mutex> lock(impl->mu);
    impl->running = false;
#if IYA_WSFED_PEP
    if (impl->pep) impl->report_stream(iya::pep::EventStream::Down);
#endif
  }
  {
    std::lock_guard<std::mutex> lock(impl->stop_mu);
    impl->stop = true;
  }
  impl->stop_cv.notify_all();
  if (impl->on_poll_thread()) {
    // From a handler or onEndSessions on the poll thread, which cannot join
    // itself. The loop ends when that callback returns, and the thread's own
    // reference keeps Impl alive until it does. When another thread is in
    // Start or Stop it joins this one; otherwise nobody will, so detach.
    std::unique_lock<std::mutex> life(impl->life_mu, std::try_to_lock);
    if (life.owns_lock() && impl->thread.joinable()) impl->thread.detach();
    return;
  }
  // Always joined: once Stop returns, no handler or onEndSessions runs on
  // the poll thread. A poll in flight ends within the HTTP timeout; a handler
  // that blocks holds Stop for as long as it blocks.
  std::lock_guard<std::mutex> life(impl->life_mu);
  if (impl->thread.joinable()) impl->thread.join();
}

bool SignalsReceiver::PollOnce() {
  std::shared_ptr<Impl> impl = impl_;
  if (!impl) fail("config", "the receiver was moved from");
  return impl->poll_shared();
}

void SignalsReceiver::On(const std::string &event_type, HandlerFn handler) {
  std::lock_guard<std::mutex> lock(impl_->mu);
  impl_->handlers[event_type].push_back(std::move(handler));
}

void SignalsReceiver::Track(const std::string &local_id, const std::string &name_id, const std::string &name_id_format,
                            const std::string &session_index, const std::string &subject_value, const std::string &email) {
  Track(local_id, name_id, name_id_format, session_index, subject_value, email, 0);
}

void SignalsReceiver::Track(const std::string &local_id, const std::string &name_id, const std::string &name_id_format,
                            const std::string &session_index, const std::string &subject_value, const std::string &email,
                            int64_t expires_at_ms) {
  if (!impl_) return;
  Session session;
  session.expires_at_ms = expires_at_ms > 0 ? expires_at_ms : 0;
  session.local_id = local_id;
  session.person = subject_value;
  session.email = email;
  if (session.email.empty() && name_id_format == "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress") session.email = name_id;
  session.idp_session = session_index;
  (void)impl_->subject_attribute;
  impl_->track(std::move(session));
}

void SignalsReceiver::Untrack(const std::string &local_id) {
  if (impl_) impl_->forget(local_id);
}

bool SignalsReceiver::IsTracked(const std::string &local_id) const {
  return impl_ && impl_->index.contains(local_id);
}

std::vector<std::string> SignalsReceiver::SessionsByPerson(const std::string &person) const { return impl_->index.by_person(person); }

void SignalsReceiver::EndOn(const std::string &event_type, bool ends) {
  std::lock_guard<std::mutex> lock(impl_->end_on_mu);
  auto &list = impl_->end_on;
  list.erase(std::remove(list.begin(), list.end(), event_type), list.end());
  if (ends) list.push_back(event_type);
}

void SignalsReceiver::SetSessionLifetimes(int64_t idle_timeout_sec, int64_t absolute_lifetime_sec) {
  impl_->index.set_lifetimes(idle_timeout_sec, absolute_lifetime_sec);
}

SignalsReceiver::SubjectsHealth SignalsReceiver::GetSubjectsHealth() const {
  if (!impl_) return SubjectsHealth{};
  std::lock_guard<std::mutex> lock(impl_->health_mu);
  return impl_->health;
}

std::string SignalsReceiver::StreamId() const {
  std::lock_guard<std::mutex> lock(impl_->mu);
  return string_of(impl_->stream.get("stream_id"));
}

void SignalsReceiver::Verify(const std::string &state) {
  if (!impl_) fail("ssf", "receiver is null");
  impl_->verify(state);
}

}  // namespace iya::wsfed
