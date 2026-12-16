// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "b64.hpp"
#include "detail.hpp"
#include "demo.hpp"

#include <openssl/hmac.h>
#include <openssl/rand.h>

#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <tuple>

namespace iya::wsfed {
namespace {

const char *kStyles =
    "body { font-family: sans-serif; margin: 2rem; } a.button, button { padding: 0.4rem 0.8rem; }"
    " nav a { margin-right: 1rem; } header { margin-bottom: 1rem; }"
    " .page-tabs { display: flex; gap: 0.25rem; border-bottom: 1px solid #d9dcdf; margin: 1rem 0; }"
    " .page-tab { padding: 0.5rem 0.9rem; text-decoration: none; border: 1px solid transparent; border-bottom: none;"
    " border-radius: 6px 6px 0 0; margin-bottom: -1px; }"
    " .page-tab[aria-selected=\"true\"] { font-weight: 600; }"
    " .page-tab .count:not(:empty) { display: inline-block; min-width: 1.4em; padding: 0 0.35em; margin-left: 0.25em;"
    " border-radius: 999px; background: #2a5db0; color: #fff; font-size: 0.75rem; text-align: center; }";
// Requests served at once; more wait for a slot. Each connection has the
// library's receive and send timeouts, so a slow client holds a slot for at
// most that long.
constexpr int kMaxConcurrentRequests = 32;
const char *kGifB64 = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";

std::string gif_bytes() {
  auto raw = b64_decode(kGifB64, false);
  return std::string(reinterpret_cast<char *>(raw.data()), raw.size());
}

std::string hmac_sign(const std::string &secret, const std::string &value) {
  unsigned char mac[EVP_MAX_MD_SIZE];
  unsigned int len = 0;
  HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
       reinterpret_cast<const unsigned char *>(value.data()), value.size(), mac, &len);
  return value + "." + b64url_encode(mac, len);
}

bool hmac_equal(const std::string &a, const std::string &b) {
  if (a.size() != b.size()) return false;
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

std::string hmac_unsign(const std::string &secret, const std::string &signed_value) {
  auto dot = signed_value.rfind('.');
  if (signed_value.empty() || dot == std::string::npos) return "";
  std::string value = signed_value.substr(0, dot);
  std::string again = hmac_sign(secret, value);
  if (hmac_equal(again, signed_value)) return value;
  return "";
}

std::map<std::string, std::string> cookie_jar(const std::string &header) {
  std::map<std::string, std::string> out;
  size_t i = 0;
  while (i < header.size()) {
    auto semi = header.find(';', i);
    std::string part = header.substr(i, semi == std::string::npos ? std::string::npos : semi - i);
    auto eq = part.find('=');
    if (eq != std::string::npos) {
      std::string name = trim_copy(part.substr(0, eq));
      std::string value = part.substr(eq + 1);
      if (!name.empty() && !value.empty() && !out.count(name)) out[name] = value;
    }
    if (semi == std::string::npos) break;
    i = semi + 1;
  }
  return out;
}

std::string html_escape(const std::string &value);

std::string lower_ascii(std::string value) {
  for (char &c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return value;
}

bool same_name(const std::string &left, const std::string &right) {
  if (left.size() != right.size()) return false;
  for (size_t i = 0; i < left.size(); i++) {
    unsigned char a = static_cast<unsigned char>(left[i]);
    unsigned char b = static_cast<unsigned char>(right[i]);
    if (std::tolower(a) != std::tolower(b)) return false;
  }
  return true;
}

std::string claim_label(const std::string &name) {
  auto cut = name.find_last_of("/:#");
  if (cut == std::string::npos) return name;
  return name.substr(cut + 1);
}

std::string display_name(const RelyingParty::LoginResult &who) {
  const char *wanted[] = {"username", "upn", "name", "preferred_username"};
  for (const char *want : wanted) {
    for (const auto &attr : who.attributes) {
      if (!same_name(claim_label(attr.name), want) && !same_name(attr.friendly_name, want)) continue;
      for (const auto &value : attr.values) {
        if (!value.empty()) return value;
      }
    }
  }
  return who.name_id;
}

std::string account_menu(const RelyingParty::LoginResult &who) {
  std::string raw = display_name(who);
  std::string name = html_escape(raw);
  std::string initial = "?";
  for (unsigned char c : raw) {
    if (std::isalnum(c)) {
      initial = html_escape(std::string(1, static_cast<char>(std::toupper(c))));
      break;
    }
  }
  return "<details class=\"acct-menu\"><summary aria-label=\"Account menu\">"
         "<span class=\"avatar\" aria-hidden=\"true\">" +
         initial + "</span><span class=\"menu-name\" title=\"" + name + "\">" + name +
         "</span><span class=\"caret\" aria-hidden=\"true\">&#9662;</span></summary>"
         "<div class=\"menu\" role=\"menu\"><p class=\"menu-head\">Signed in</p>"
         "<form method=\"post\" action=\"/logout\"><button>Sign out</button></form></div></details>";
}

std::string shell_page(const std::string &main, const RelyingParty::LoginResult *who) {
  std::string menu = who ? account_menu(*who) : "";
  std::string nav =
      "<nav class=\"site-nav\" aria-label=\"Demo pages\"><a href=\"/\">Home</a>"
      "<a href=\"/orders/42\">Order 42</a><a href=\"/attribute-protected\">Attribute-protected</a></nav>";
  return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
         "<title>WS-Federation</title><link rel=\"stylesheet\" href=\"/styles.css\"></head><body>"
         "<header class=\"topbar\"><a href=\"/\">wsfed-caep demo</a>" +
         nav + menu + "</header><main>" + main + "</main></body></html>";
}

std::string html_escape(const std::string &value) {
  std::string out;
  for (char c : value) {
    if (c == '&') out += "&amp;";
    else if (c == '<') out += "&lt;";
    else if (c == '>') out += "&gt;";
    else if (c == '"') out += "&quot;";
    else out.push_back(c);
  }
  return out;
}

std::string header_get(const std::vector<std::pair<std::string, std::string>> &headers, const std::string &name) {
  for (const auto &h : headers) {
    if (h.first == name) return h.second;
  }
  return "";
}

std::string path_of(const std::string &target) {
  auto q = target.find('?');
  std::string path = q == std::string::npos ? target : target.substr(0, q);
  if (path.empty()) return "/";
  return path;
}

std::string query_of(const std::string &target) {
  auto q = target.find('?');
  return q == std::string::npos ? std::string() : target.substr(q + 1);
}

std::string query_value(const std::string &query, const std::string &key) {
  size_t i = 0;
  while (i < query.size()) {
    auto amp = query.find('&', i);
    std::string pair = query.substr(i, amp == std::string::npos ? std::string::npos : amp - i);
    auto eq = pair.find('=');
    std::string name = eq == std::string::npos ? pair : pair.substr(0, eq);
    std::string value = eq == std::string::npos ? std::string() : pair.substr(eq + 1);
    if (name == key) return value;
    if (amp == std::string::npos) break;
    i = amp + 1;
  }
  return {};
}

std::string page_tab(const std::string &query) {
  std::string tab = query_value(query, "tab");
  if (tab == "events" || tab == "pep") return tab;
  return "identity";
}

std::string section_tabs(const std::string &active, size_t count) {
  auto link = [&](const std::string &id, const std::string &label) {
    std::string selected = id == active ? "true" : "false";
    return "<a class=\"page-tab\" role=\"tab\" href=\"/?tab=" + id + "\" aria-selected=\"" + selected + "\">" + label + "</a>";
  };
  std::string shown = count == 0 ? std::string() : std::to_string(count);
  std::string events = "CAEP &amp; RISC events <span class=\"count\" id=\"signal-count\">" + shown + "</span>";
  return "<nav class=\"page-tabs\" role=\"tablist\" aria-label=\"Sections\">" + link("identity", "Identity") +
         link("events", events) + link("pep", "Policy enforcement") + "</nav>";
}

std::string dash() { return "\u2014"; }

std::string format_millis(uint64_t ms, bool ago) {
  uint64_t s = ms / 1000;
  if (s == 0) return ago ? "just now" : "now";
  std::string text;
  if (s < 120) text = std::to_string(s) + " s";
  else if (s < 7200) text = std::to_string(s / 60) + " min " + std::to_string(s % 60) + " s";
  else text = std::to_string(s / 3600) + " h " + std::to_string((s % 3600) / 60) + " min";
  return ago ? text + " ago" : "in " + text;
}

std::string format_micros(uint64_t micros) {
  if (micros >= 1000) {
    char buf[64];
    std::snprintf(buf, sizeof buf, "%.1f ms", static_cast<double>(micros) / 1000.0);
    return buf;
  }
  return std::to_string(micros) + " \u00b5s";
}

bool as_u64(const Json *v, uint64_t &out) {
  if (v == nullptr || v->type != Json::Number || v->text.empty() || v->text[0] == '-') return false;
  char *end = nullptr;
  errno = 0;
  unsigned long long n = std::strtoull(v->text.c_str(), &end, 10);
  if (end == v->text.c_str() || *end != '\0' || errno == ERANGE) return false;
  out = static_cast<uint64_t>(n);
  return true;
}

const Json *pick(const Json &status, const char *primary, const char *fallback = nullptr) {
  const Json *v = status.get(primary);
  if (v != nullptr && v->type != Json::Null) return v;
  if (fallback == nullptr) return v;
  const Json *w = status.get(fallback);
  if (w != nullptr && w->type != Json::Null) return w;
  return v != nullptr ? v : w;
}

std::string show(const Json *v) {
  if (v == nullptr || v->type == Json::Null) return dash();
  if (v->type == Json::Bool) return v->b ? "yes" : "no";
  if (v->type == Json::String || v->type == Json::Number) return v->text.empty() ? dash() : v->text;
  return dash();
}

std::string show_key(const Json &status, const char *key) { return show(pick(status, key)); }

std::string raw_string(const Json *v) {
  if (v == nullptr || v->type != Json::String) return {};
  return v->text;
}

// One deadline per process. A file that never appears is left for FromFile.
void wait_for_ssf_client_files(const Json &raw, const std::string &config_path) {
  static std::chrono::steady_clock::time_point deadline;
  static bool deadline_set = false;
  if (const Json *signals = raw.get("signals"); signals && signals->type == Json::Bool && !signals->b) return;
  const Json *ssf = raw.get("ssf");
  if (!ssf || ssf->type != Json::Object) return;
  std::string base = abs_path(config_path);
  auto slash = base.find_last_of('/');
  base = slash == std::string::npos ? cwd_path() : base.substr(0, slash);
  const char *members[] = {"clientKey", "clientCertificate"};
  std::string paths[2];
  int count = 0;
  for (const char *member : members) {
    std::string text = string_of(ssf->get(member));
    if (text.rfind("file:", 0) == 0) text = text.substr(5);
    if (text.empty() || text.find("-----BEGIN") != std::string::npos || text.rfind("env:", 0) == 0) continue;
    paths[count++] = text[0] == '/' ? text : join_path(base, text);
  }
  if (count == 0) return;
  if (!deadline_set) {
    double seconds = 30;
    if (const char *env = std::getenv("SSF_CLIENT_WAIT_SECONDS")) {
      char *end = nullptr;
      double parsed = std::strtod(env, &end);
      if (end != env) seconds = parsed;
    }
    if (!(seconds >= 0)) seconds = 0;
    deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(static_cast<int>(seconds * 1000));
    deadline_set = true;
  }
  for (int i = 0; i < count; ++i) {
    for (;;) {
      std::error_code ec;
      auto size = std::filesystem::file_size(paths[i], ec);
      if (!ec && std::filesystem::is_regular_file(paths[i]) && size > 0) break;
      if (std::chrono::steady_clock::now() >= deadline) return;
      std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
  }
}

std::string ago(const Json &status, const char *ms_key, const char *plain, bool past) {
  uint64_t n = 0;
  if (!as_u64(pick(status, ms_key, plain), n)) return dash();
  return format_millis(n, past);
}

std::string micros_of(const Json &status, const char *key) {
  uint64_t n = 0;
  if (!as_u64(pick(status, key), n)) return dash();
  return format_micros(n);
}

std::string pep_row(const std::string &label, const std::string &value) {
  return "<tr><th>" + html_escape(label) + "</th><td>" + html_escape(value) + "</td></tr>";
}

std::string pep_pane(const char *id, const char *title, const std::string &rows) {
  return std::string("<details class=\"card pane\" id=\"") + id + "\" open><summary><h2>" + html_escape(title) +
         "</h2></summary><table class=\"facts\">" + rows + "</table></details>";
}

// Denied is the refused counter alone. Unavailable is its own row.
std::string policy_panes(const Json &status) {
  bool local = raw_string(pick(status, "mode")) == "local";
  std::string decisions;
  decisions += pep_row("Decisions", show_key(status, "decisions"));
  decisions += pep_row("Allowed", show_key(status, "allowed"));
  decisions += pep_row("Denied", show_key(status, "refused"));
  decisions += pep_row("Unavailable (no decision; refused)", show_key(status, "unavailable"));
  decisions += pep_row("Stopped by an obligation", show_key(status, "undischargeable"));
  decisions += pep_row("Mean time per decision", micros_of(status, "meanDecisionMicros"));
  decisions += pep_row("Slowest decision", micros_of(status, "maxDecisionMicros"));
  if (!local) {
    decisions += pep_row("Permit cache", show_key(status, "permitCacheEntries") + " held, " + show_key(status, "permitCacheHits") +
                                            " answered from it");
  }
  std::string policy;
  policy += pep_row("Policies held", local ? show_key(status, "policyCount") : "\u2014 (central mode: iya-sts decides)");
  policy += pep_row("Last policy update", ago(status, "sincePolicyUpdateMs", "sincePolicyUpdate", true));
  policy += pep_row("Last pull (changed or not)", ago(status, "sinceLastPullMs", "sinceLastPull", true));
  policy += pep_row("Next scheduled pull", ago(status, "untilNextPullMs", "untilNextPull", false));
  policy += pep_row("Pulls", show_key(status, "pulls") + " (" + show_key(status, "pullsChanged") + " brought changes, " +
                                 show_key(status, "pullFailures") + " failed)");
  policy += pep_row("Policy-change events", show_key(status, "eventsReceived") + " acted on, " + show_key(status, "eventsIgnored") +
                                               " for another PEP; last " + ago(status, "sinceLastEventMs", "sinceLastEvent", true));
  policy += pep_row("Catalogue claims sent", show_key(status, "catalogueSubjectProperties"));
  if (local) policy += pep_row("Policy set version", show_key(status, "syncToken"));
  policy += pep_row("Catalogue version", show_key(status, "catalogueToken"));
  std::string up = ago(status, "uptimeMs", "uptime", false);
  if (up.compare(0, 3, "in ") == 0) up.erase(0, 3);
  std::string pep;
  pep += pep_row("Name", show_key(status, "name"));
  pep += pep_row("Mode", show_key(status, "mode"));
  pep += pep_row("Application", show_key(status, "application"));
  pep += pep_row("iya-sts", show_key(status, "pdpUrl"));
  pep += pep_row("Registered", show_key(status, "registered"));
  pep += pep_row("Running", show_key(status, "running") + " (up " + up + ")");
  pep += pep_row("Policy-change events on the stream", show_key(status, "eventStream"));
  pep += pep_row("Protocol version", show_key(status, "protocolVersion"));
  pep += pep_row("Key thumbprint", show_key(status, "keyThumbprint"));
  std::string control;
  control += pep_row("Heartbeats", show_key(status, "heartbeats") + " (" + show_key(status, "heartbeatFailures") + " failed)");
  control += pep_row("Last heartbeat", ago(status, "sinceLastHeartbeatMs", "sinceLastHeartbeat", true));
  control += pep_row("Next heartbeat", ago(status, "untilNextHeartbeatMs", "untilNextHeartbeat", false));
  control += pep_row("Registrations", show_key(status, "registrations"));
  control += pep_row("Decision records", show_key(status, "recordsQueued") + " queued, " + show_key(status, "recordsShipped") +
                                            " sent, " + show_key(status, "recordsDropped") + " dropped");
  std::string out = "<h2>Policy enforcement</h2>";
  std::string err = raw_string(pick(status, "lastError"));
  if (!err.empty()) {
    out += "<details class=\"card pane\" id=\"pep-problems\" open><summary><h2>Problems</h2></summary><p class=\"problem\">" +
           html_escape(err) + "</p></details>";
  }
  out += pep_pane("pep-decisions", "Decisions", decisions);
  out += pep_pane("pep-cached-policy", "Cached policy", policy);
  out += pep_pane("pep-the-pep", "The PEP", pep);
  out += pep_pane("pep-control-plane", "Control plane", control);
  return out;
}

std::string token_url(size_t n) {
  std::vector<unsigned char> buf(n);
  if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) fail("config", "a session id could not be chosen");
  return b64url_encode(buf.data(), buf.size());
}

std::string material_of(const std::string &value, const std::string &base) {
  if (value.find("-----BEGIN ") != std::string::npos) return value;
  std::string path = value;
  if (path.compare(0, 5, "file:") == 0) path = path.substr(5);
  if (path.compare(0, 4, "env:") == 0) {
    const char *env = std::getenv(path.c_str() + 4);
    return env ? env : "";
  }
  if (path.empty() || path[0] != '/') path = join_path(base, path);
  return read_file(path);
}

std::string attr_first(const RelyingParty::LoginResult &who, const std::string &name) {
  for (const auto &attr : who.attributes) {
    if (attr.name == name && !attr.values.empty()) return attr.values[0];
  }
  return "";
}

const char *kMailNames[] = {
    "urn:oid:0.9.2342.19200300.100.1.3",
    "mail",
    "email",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
};

}  // namespace

struct DemoApp::Impl {
  RelyingParty party;
  std::unique_ptr<SignalsReceiver> receiver;
  std::unique_ptr<HttpServer> server;
  std::mutex sessions_mu;
  std::map<std::string, RelyingParty::LoginResult> sessions;
  std::string secret;
  std::string reply_path = "/wsfed";
  std::string secure;
  std::string gif;
  int bound_port = 0;
  std::mutex live_mu;
  std::string receiver_state = "not configured";
  std::vector<std::pair<std::string, std::string>> events;

  explicit Impl(RelyingParty party_in) : party(std::move(party_in)), gif(gif_bytes()) {
    unsigned char raw[32];
    if (RAND_bytes(raw, sizeof raw) != 1) fail("config", "a session secret could not be chosen");
    secret.assign(reinterpret_cast<char *>(raw), sizeof raw);
    UrlParts reply = split_url(party.config().reply_url);
    if (!reply.path.empty()) reply_path = reply.path;
    if (reply.scheme == "https") secure = "; Secure";
  }

  void drop(const std::string &id) {
    std::lock_guard<std::mutex> lock(sessions_mu);
    sessions.erase(id);
  }

  void set_state(const std::string &state) {
    std::lock_guard<std::mutex> lock(live_mu);
    receiver_state = state;
  }

  // Record an accepted Shared Signals event for GET /live-status (type and jti only).
  void remember(const SignalEvent &event) {
    {
      std::lock_guard<std::mutex> lock(live_mu);
      events.emplace_back(event.type, event.jti);
    }
    // iya-sts main sets the WS-Federation assertion's SessionIndex to the
    // assertion id. The CAEP session-revoked subject names the sign-on session
    // instead, so the index finds nobody and the end callback is not asked to
    // drop this login. End here the sessions of the person (or email) the
    // event names, and only those: another user's session is never ended by
    // an event about someone else. An event naming neither ends nothing.
    if (event.type != "https://schemas.openid.net/secevent/caep/event-type/session-revoked" || !event.sessions.empty()) return;
    if (!event.subject.person && !event.subject.email) return;
    std::string email = event.subject.email ? lower_ascii(*event.subject.email) : "";
    std::vector<std::string> ids;
    {
      std::lock_guard<std::mutex> lock(sessions_mu);
      for (auto it = sessions.begin(); it != sessions.end();) {
        if (is_about(it->second, event.subject.person, email)) {
          ids.push_back(it->first);
          it = sessions.erase(it);
        } else {
          ++it;
        }
      }
    }
    if (receiver) {
      for (const auto &id : ids) receiver->Untrack(id);
    }
  }

  // Whether a sign-in is the person the event names (the subject attribute
  // the receiver tracks it by) or carries the event's email.
  static bool is_about(const RelyingParty::LoginResult &who, const std::optional<std::string> &person,
                       const std::string &email) {
    if (person && !person->empty() && attr_first(who, kDefaultSubjectAttribute) == *person) return true;
    if (email.empty()) return false;
    for (const char *name : kMailNames) {
      std::string mine = attr_first(who, name);
      if (!mine.empty() && lower_ascii(mine) == email) return true;
    }
    return false;
  }

  // GET /live-status: signedIn, subject, receiver and the accepted events. Never tokens or assertions.
  std::string live_status(const std::string &sid) {
    std::string subject;
    bool signed_in = false;
    {
      std::lock_guard<std::mutex> lock(sessions_mu);
      auto found = sid.empty() ? sessions.end() : sessions.find(sid);
      if (found != sessions.end()) {
        signed_in = true;
        subject = display_name(found->second);
      }
    }
    Json out;
    out.type = Json::Object;
    Json flag;
    flag.type = Json::Bool;
    flag.b = signed_in;
    out.obj.emplace_back("signedIn", flag);
    Json nothing;
    nothing.type = Json::Null;
    out.obj.emplace_back("subject", signed_in ? obj_string(subject) : nothing);
    Json list;
    list.type = Json::Array;
    {
      std::lock_guard<std::mutex> lock(live_mu);
      out.obj.emplace_back("receiver", obj_string(receiver_state));
      for (const auto &item : events) {
        Json row;
        row.type = Json::Object;
        row.obj.emplace_back("type", obj_string(item.first));
        row.obj.emplace_back("jti", obj_string(item.second));
        list.arr.push_back(row);
      }
    }
    out.obj.emplace_back("events", list);
#if IYA_WSFED_PEP
    Json pep = pep_status_object(party.pep());
    if (pep.type == Json::Object) out.obj.emplace_back("pep", std::move(pep));
#endif
    return json_dump(out);
  }

  bool signed_in_as(const std::string &sid, RelyingParty::LoginResult &who) {
    std::lock_guard<std::mutex> lock(sessions_mu);
    auto found = sid.empty() ? sessions.end() : sessions.find(sid);
    if (found == sessions.end()) return false;
    who = found->second;
    return true;
  }

  DemoApp::Handled enforce(const std::string &sid, const std::string &action, const std::string &resource_type,
                           const std::string &resource_id) {
    DemoApp::Handled out;
    out.headers.push_back({"content-type", "text/html; charset=utf-8"});
    out.headers.push_back({"cache-control", "no-store"});
    RelyingParty::LoginResult who;
    if (!signed_in_as(sid, who)) {
      out.status = 401;
      out.body = shell_page("<h1>Sign in</h1><p>Sign in to continue.</p>", nullptr);
      return out;
    }
#if !IYA_WSFED_PEP
    (void)action;
    (void)resource_id;
    out.status = 403;
    out.body = shell_page("<h1>No decision</h1><p class=\"problem\">The PEP could not decide: this build has no embedded "
                          "PEP (build with -DIYA_WSFED_PEP=ON).</p>",
                          &who);
    return out;
#else
    iya::pep::Access access = iya::pep::Access::Of(action, resource_type, resource_id);
    iya::pep::Decision decision = receiver ? party.DecideSession(*receiver, sid, who, access) : party.Decide(who, access);
    out.status = decision.HttpStatus();
    std::string body;
    if (decision.IsPermit()) {
      if (resource_type == "order") {
        std::string note;
        if (!decision.obligations.empty()) {
          note = "<p><small>" + itoa_i(static_cast<long long>(decision.obligations.size())) +
                 " obligation(s) to discharge.</small></p>";
        }
        body = "<h1>Order " + html_escape(resource_id) + "</h1><p>The PEP permitted <code>" + html_escape(action) +
               "</code>.</p>" + note;
      } else {
        body = "<h1>Allowed</h1><p class=\"notice\">The PEP permitted it: your <code>attr1</code> is <code>abc123</code>.</p>"
               "<p><small>The demo application's policy permits <code>read</code> on <code>attribute-protected</code> "
               "when your directory attribute <code>attr1</code> is <code>abc123</code>. The PEP asked iya-sts's PIP for it: "
               "it is not in your security token.</small></p>";
      }
    } else if (decision.kind == iya::pep::DecisionKind::Deny) {
      std::string reason = html_escape(decision.why);
      if (resource_type == "order") {
        body = "<h1>Not allowed</h1><p class=\"problem\">The PEP denied <code>" + html_escape(action) + "</code> on order " +
               html_escape(resource_id) + ": " + reason + "</p>";
      } else {
        body = "<h1>Not allowed</h1><p class=\"problem\">The PEP denied it: " + reason + "</p>";
      }
    } else {
      body = "<h1>No decision</h1><p class=\"problem\">The PEP could not decide: " + html_escape(decision.why) + "</p>";
    }
    out.body = shell_page(body, &who);
    return out;
#endif
  }

  std::string pending(const std::string &value, int age) const {
    std::string mark = secure.empty() ? "; Secure" : secure;
    return "wsfed_caep_c_pending=" + value + "; Path=" + reply_path + "; HttpOnly; SameSite=None" + mark + "; Max-Age=" + itoa_i(age);
  }

  std::string events_panel(const std::string &verify) {
    std::vector<std::pair<std::string, std::string>> copy;
    std::string state;
    {
      std::lock_guard<std::mutex> lock(live_mu);
      copy = events;
      state = receiver_state;
    }
    std::string notice;
    if (verify == "sent") {
      notice = "<p class=\"notice\">A verification event was requested; it appears below when the transmitter sends it.</p>";
    } else if (verify == "refused") {
      notice = "<p class=\"problem\">The transmitter refused the verification request.</p>";
    }
    std::string items;
    for (auto it = copy.rbegin(); it != copy.rend(); ++it) {
      items += "<li class=\"log-item\"><p>" + html_escape(it->first) + "</p>";
      if (!it->second.empty()) items += "<p><small>jti " + html_escape(it->second) + "</small></p>";
      items += "</li>";
    }
    if (items.empty()) items = "<li class=\"empty\">No CAEP or RISC event yet.</li>";
    return notice + "<p><small>Shared Signals: " + html_escape(state) + "</small></p>" +
           "<form method=\"post\" action=\"/signals/verify\"><button type=\"submit\">Request verification event</button></form>" +
           "<ul class=\"log\" id=\"log\">" + items + "</ul>";
  }

  std::string policy_panel() {
#if IYA_WSFED_PEP
    Json status = pep_status_object(party.pep());
    if (status.type == Json::Object && !status.obj.empty()) {
      return policy_panes(status);
    }
#endif
    return "<h2>Policy enforcement</h2><p>No policy enforcement point is configured.</p>";
  }

  size_t event_count() {
    std::lock_guard<std::mutex> lock(live_mu);
    return events.size();
  }
};

DemoApp::DemoApp(RelyingParty party) : impl_(std::make_unique<Impl>(std::move(party))) {}

DemoApp::~DemoApp() {
  if (!impl_) return;
  if (impl_->receiver) impl_->receiver->Stop();
  if (impl_->server) impl_->server->Close();
}

DemoApp::DemoApp(DemoApp &&) noexcept = default;
DemoApp &DemoApp::operator=(DemoApp &&) noexcept = default;

void DemoApp::StartSignals(const std::string &transmitter, int poll_interval_ms, const std::string &ca_pem,
                           const std::string &cert_pem, const std::string &key_pem, bool add_subjects,
                           DemoPep *pep) {
  Impl *self = impl_.get();
  SignalsReceiver::Options options;
  options.poll_interval_ms = poll_interval_ms;
  options.tls_ca = ca_pem;
  options.tls_cert = cert_pem;
  options.tls_key = key_pem;
  options.add_subjects = add_subjects;
#if IYA_WSFED_PEP
  options.pep = pep;
#else
  (void)pep;
#endif
  auto receiver = std::make_unique<SignalsReceiver>(
      transmitter,
      [self](const std::vector<std::string> &ids, const SignalEvent &) {
        for (const auto &id : ids) self->drop(id);
      },
      options);
  receiver->On("*", [self](const SignalEvent &event) { self->remember(event); });
  impl_->receiver = std::move(receiver);
  try {
    impl_->receiver->Start();
  } catch (const std::exception &ex) {
    impl_->receiver.reset();
    impl_->set_state(std::string("not running: ") + ex.what());
    throw;
  }
  impl_->set_state("polling stream " + impl_->receiver->StreamId() + " at " + transmitter);
}

DemoApp::Handled DemoApp::Handle(const std::string &method_in, const std::string &target,
                                 const std::vector<std::pair<std::string, std::string>> &headers, const std::string &body) {
  std::string method = method_in;
  for (char &c : method) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  std::string path = path_of(target);
  auto jar = cookie_jar(header_get(headers, "cookie"));
  std::string sid = hmac_unsign(impl_->secret, jar.count("wsfed_caep_c_sid") ? jar["wsfed_caep_c_sid"] : "");
  Handled out;
  if (path == "/healthz" && method == "GET") {
    out.headers.push_back({"content-type", "text/plain"});
    out.body = "ok";
    return out;
  }
  if (path == "/live-status" && method == "GET") {
    out.headers.push_back({"content-type", "application/json"});
    out.headers.push_back({"cache-control", "no-store"});
    out.body = impl_->live_status(sid);
    return out;
  }
  if (path == "/login" && method == "GET") {
    RelyingParty::LoginOptions opts;
    opts.relay_state = std::string("/");
    auto request = impl_->party.Login(opts);
    out.status = 302;
    out.headers.push_back({"location", request.url});
    out.headers.push_back({"set-cookie", impl_->pending(hmac_sign(impl_->secret, request.id), 600)});
    return out;
  }
  if (path == impl_->reply_path && impl_->party.IsSignOutCleanup(method, target, body)) {
    if (!sid.empty()) {
      impl_->drop(sid);
      if (impl_->receiver) impl_->receiver->Untrack(sid);
    }
    out.headers.push_back({"content-type", "image/gif"});
    out.headers.push_back({"set-cookie", "wsfed_caep_c_sid=; Path=/; HttpOnly; Max-Age=0" + impl_->secure});
    out.body = impl_->gif;
    return out;
  }
  if (path == impl_->reply_path && method == "POST") {
    try {
    std::string pending = hmac_unsign(impl_->secret, jar.count("wsfed_caep_c_pending") ? jar["wsfed_caep_c_pending"] : "");
    std::vector<std::string> ids;
    if (!pending.empty()) ids.push_back(pending);
    RelyingParty::LoginResult who = impl_->party.HandleReply("POST", target, body, ids);
    std::string session_id = token_url(24);
    {
      std::lock_guard<std::mutex> lock(impl_->sessions_mu);
      impl_->sessions[session_id] = who;
    }
    if (impl_->receiver) {
      std::string person = attr_first(who, kDefaultSubjectAttribute);
      std::string email;
      for (const char *name : kMailNames) {
        email = attr_first(who, name);
        if (!email.empty()) break;
      }
      impl_->receiver->Track(session_id, who.name_id, who.name_id_format ? *who.name_id_format : "",
                             who.session_index ? *who.session_index : "", person, email,
                             who.session_not_on_or_after_ms.value_or(0));
    }
    std::string next = "/";
    if (who.relay_state && who.relay_state->compare(0, 1, "/") == 0 && who.relay_state->compare(0, 2, "//") != 0) {
      next = *who.relay_state;
    }
    out.status = 303;
    out.headers.push_back({"location", next});
    out.headers.push_back({"set-cookie", impl_->pending("", 0)});
    out.headers.push_back({"set-cookie", "wsfed_caep_c_sid=" + hmac_sign(impl_->secret, session_id) + "; Path=/; HttpOnly; SameSite=Lax" +
                                              impl_->secure});
    return out;
    } catch (const std::exception &) {
      Handled failed;
      failed.status = 400;
      failed.headers.push_back({"content-type", "text/plain"});
      failed.body = "Sign-in failed.";
      return failed;
    }
  }
  if (path == "/logout" && method == "POST") {
    if (!sid.empty()) {
      impl_->drop(sid);
      if (impl_->receiver) impl_->receiver->Untrack(sid);
    }
    UrlParts reply = split_url(impl_->party.config().reply_url);
    std::string origin = "/";
    if (!reply.scheme.empty()) {
      UrlParts home = reply;
      home.path = "/";
      home.query.clear();
      origin = join_url(home);
    }
    std::string location = impl_->party.Logout(origin);
    out.status = 303;
    out.headers.push_back({"location", location});
    out.headers.push_back({"set-cookie", "wsfed_caep_c_sid=; Path=/; HttpOnly; Max-Age=0" + impl_->secure});
    return out;
  }
  if (path == "/FederationMetadata/2007-06/FederationMetadata.xml" && method == "GET") {
    out.headers.push_back({"content-type", "application/samlmetadata+xml"});
    out.body = impl_->party.Metadata();
    return out;
  }
  if (path == "/attribute-protected") {
    return impl_->enforce(sid, "read", "attribute-protected", "attr1");
  }
  if (path.compare(0, 8, "/orders/") == 0) {
    std::string order_id = path.substr(8);
    if (!order_id.empty() && order_id.find('/') == std::string::npos) {
      std::string action = method == "GET" ? "read" : "write";
      return impl_->enforce(sid, action, "order", order_id);
    }
  }
  if (path == "/signals/verify" && method == "POST") {
    RelyingParty::LoginResult viewer;
    if (!impl_->signed_in_as(sid, viewer)) {
      out.status = 303;
      out.headers.push_back({"location", "/"});
      out.headers.push_back({"cache-control", "no-store"});
      return out;
    }
    std::string outcome = "refused";
    if (impl_->receiver) {
      try {
        impl_->receiver->Verify(token_url(8));
        try {
          impl_->receiver->PollOnce();
        } catch (const std::exception &) {
        }
        outcome = "sent";
      } catch (const std::exception &ex) {
        std::fprintf(stderr, "ssf: verification request refused: %s\n", ex.what());
      }
    }
    out.status = 303;
    out.headers.push_back({"location", "/?tab=events&verify=" + outcome});
    out.headers.push_back({"cache-control", "no-store"});
    return out;
  }
  if (path == "/pep-status" && method == "GET") {
    // For a signed-in browser only, like the page that shows it. Nothing in it
    // is secret: counts, times, tokens naming policy versions, and the PEP
    // key's public thumbprint.
    RelyingParty::LoginResult viewer;
    if (!impl_->signed_in_as(sid, viewer)) {
      out.status = 401;
      out.headers.push_back({"content-type", "text/plain; charset=utf-8"});
      out.headers.push_back({"cache-control", "no-store"});
      out.body = "sign in first";
      return out;
    }
    out.headers.push_back({"content-type", "application/json"});
    out.headers.push_back({"cache-control", "no-store"});
#if IYA_WSFED_PEP
    Json status = pep_status_object(impl_->party.pep());
#else
    Json status;
#endif
    if (status.type != Json::Object) {
      status.type = Json::Object;
      status.obj.clear();
      status.obj.emplace_back("configured", obj_bool(false));
    }
    out.body = json_dump(status);
    return out;
  }
  if (path == "/" && method == "GET") {
    RelyingParty::LoginResult who;
    bool signed_in = impl_->signed_in_as(sid, who);
    std::string page = "<p><a href=\"/login\">Sign in with WS-Federation</a></p>";
    if (signed_in) {
      std::string query = query_of(target);
      std::string tab = page_tab(query);
      std::string panel;
      if (tab == "events") panel = impl_->events_panel(query_value(query, "verify"));
      else if (tab == "pep") panel = impl_->policy_panel();
      else {
        panel = "<p>Signed in as <strong>" + html_escape(display_name(who)) + "</strong> by " + html_escape(who.issuer) +
                ".</p>";
      }
      page = section_tabs(tab, impl_->event_count()) + "<div role=\"tabpanel\" id=\"panel\" data-tab=\"" + tab + "\">" +
             panel + "</div><form method=\"post\" action=\"/logout\"><button>Sign out</button></form>";
    }
    out.headers.push_back({"content-type", "text/html; charset=utf-8"});
    out.body = shell_page(page, signed_in ? &who : nullptr);
    return out;
  }
  if (path == "/styles.css" && method == "GET") {
    out.headers.push_back({"content-type", "text/css"});
    out.body = kStyles;
    if (out.body.empty()) out.body = "body{font-family:sans-serif}\n";
    return out;
  }
  out.status = 404;
  out.headers.push_back({"content-type", "text/plain"});
  out.body = "Not found";
  return out;
}

void DemoApp::Listen(int port) {
  int bound = port;
  impl_->server = std::make_unique<HttpServer>(
      [this](const std::string &method, const std::string &target,
             const std::vector<std::pair<std::string, std::string>> &headers, const std::string &body) {
        Handled handled = Handle(method, target, headers, body);
        HttpResponse response;
        response.status = handled.status;
        response.headers = std::move(handled.headers);
        response.body = std::move(handled.body);
        return response;
      },
      &bound, kMaxConcurrentRequests);
  impl_->bound_port = bound;
}

int DemoApp::ListenEphemeral() {
  Listen(0);
  return impl_->bound_port;
}

void DemoApp::Close() {
  if (impl_ && impl_->server) impl_->server->Close();
}

namespace {

std::string public_url_of(int argc, char **argv, bool &given, std::string &error) {
  const char *env = std::getenv("PUBLIC_URL");
  given = env && *env;
  std::string public_url = env ? env : "";
  while (!public_url.empty() && public_url.back() == '/') public_url.pop_back();
  for (int i = 0; i < argc; i++) {
    if (std::strcmp(argv[i], "--public-url") == 0) {
      if (i + 1 >= argc || !argv[i + 1] || !argv[i + 1][0]) {
        error = "--public-url is empty";
        return "";
      }
      public_url = argv[i + 1];
      while (!public_url.empty() && public_url.back() == '/') public_url.pop_back();
      given = true;
    }
  }
  return public_url;
}

std::string config_path_of(int argc, char **argv) {
  const char *env = std::getenv("WSFED_CONFIG");
  std::string configured = env ? env : "";
  for (int i = 0; i < argc; i++) {
    if (std::strcmp(argv[i], "--config") == 0 && i + 1 < argc) configured = argv[i + 1];
  }
  if (configured.empty()) return "demo/wsfed.json";
  return configured;
}

int port_of(int argc, char **argv) {
  int port = 3000;
  const char *env = std::getenv("PORT");
  if (env && *env) port = std::atoi(env);
  for (int i = 0; i < argc; i++) {
    if (std::strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = std::atoi(argv[i + 1]);
  }
  return port;
}

}  // namespace

int DemoMain(int argc, char **argv) {
  int port = port_of(argc, argv);
  bool given = false;
  std::string error;
  std::string public_url = public_url_of(argc, argv, given, error);
  if (!error.empty()) {
    std::fprintf(stderr, "%s\n", error.c_str());
    return 1;
  }
  std::string path = config_path_of(argc, argv);
  // Built once, by the first request that needs it, under a lock: requests
  // are served concurrently.
  struct Holder {
    std::mutex mu;
    std::unique_ptr<DemoApp> app;
    std::string error;
    bool tried = false;
  } holder;
  int bound = port;
  try {
    HttpServer server(
        [&](const std::string &method, const std::string &target,
            const std::vector<std::pair<std::string, std::string>> &headers, const std::string &body) {
          HttpResponse response;
          std::string upper = method;
          for (char &c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
          if (path_of(target) == "/healthz" && upper == "GET") {
            response.status = 200;
            response.headers.push_back({"content-type", "text/plain"});
            response.body = "ok";
            return response;
          }
          DemoApp *app_now = nullptr;
          std::string error_now;
          {
            std::lock_guard<std::mutex> init_lock(holder.mu);
            if (!holder.tried) {
              holder.tried = true;
              try {
                std::string raw_text = read_file(path);
                if (raw_text.empty() && !file_exists(path)) throw std::runtime_error(path + " cannot be read");
                Json raw = parse_json(raw_text);
                std::string realm = string_of(raw.get("realm"));
                std::string reply = string_of(raw.get("replyUrl"));
                std::tie(realm, reply) = endpoints_for(realm, reply, public_url, given, port);
                Json overrides;
                overrides.type = Json::Object;
                if (!realm.empty()) overrides.obj.emplace_back("realm", obj_string(realm));
                if (!reply.empty()) overrides.obj.emplace_back("replyUrl", obj_string(reply));
                wait_for_ssf_client_files(raw, path);
                RelyingParty party = RelyingParty::FromFile(path, json_dump(overrides));
                bool signals_off = raw.get("signals") && raw.get("signals")->type == Json::Bool && !raw.get("signals")->b;
                const Json *ssf = raw.get("ssf");
                std::string transmitter = ssf ? string_of(ssf->get("transmitter")) : "";
                bool add_subjects = true;
                if (ssf && ssf->has("addSubjects") && ssf->get("addSubjects") && ssf->get("addSubjects")->type != Json::Null) {
                  if (ssf->get("addSubjects")->type != Json::Bool) {
                    throw std::runtime_error("ssf.addSubjects must be true or false");
                  }
                  add_subjects = ssf->get("addSubjects")->b;
                }
                std::string base = abs_path(path);
                auto slash = base.find_last_of('/');
                base = slash == std::string::npos ? cwd_path() : base.substr(0, slash);
                std::string cert = party.SsfClientCertificatePem();
                std::string key = party.SsfClientKeyPem();
                if (cert.empty() || key.empty()) {
                  key = material_of(string_of(raw.get("privateKey")), base);
                  cert = material_of(string_of(raw.get("certificate")), base);
                }
                std::string ca = raw.get("idpCa") ? material_of(string_of(raw.get("idpCa")), base) : "";
  #if IYA_WSFED_PEP
                DemoPep *pep = party.pep();
  #else
                DemoPep *pep = nullptr;
  #endif
                auto app = std::make_unique<DemoApp>(std::move(party));
                if (!signals_off && !transmitter.empty() && !key.empty() && !cert.empty()) {
                  int interval = 5000;
                  if (ssf && ssf->get("pollIntervalMs") && ssf->get("pollIntervalMs")->type == Json::Number) {
                    double n = 0;
                    if (json_as_float(*ssf->get("pollIntervalMs"), n) && n > 0) interval = static_cast<int>(n);
                  }
                  try {
                    app->StartSignals(transmitter, interval, ca, cert, key, add_subjects, pep);
                  } catch (const std::exception &ex) {
                    std::printf("ssf: not started: %s\n", ex.what());
                  }
                }
                holder.app = std::move(app);
              } catch (const std::exception &ex) {
                holder.error = ex.what();
              }
            }
            app_now = holder.app.get();
            error_now = holder.error;
          }
          if (!app_now) {
            response.status = 503;
            response.headers.push_back({"content-type", "text/plain"});
            response.body = "not ready: " + error_now + "\n";
            return response;
          }
          DemoApp::Handled handled = app_now->Handle(method, target, headers, body);
          response.status = handled.status;
          response.headers = handled.headers;
          response.body = std::move(handled.body);
          return response;
        },
        &bound, kMaxConcurrentRequests);
    std::printf("wsfed-caep demo on port %d\n", bound);
    std::fflush(stdout);
    for (;;) std::this_thread::sleep_for(std::chrono::hours(24));
  } catch (const std::exception &ex) {
    std::fprintf(stderr, "%s\n", ex.what());
    return 1;
  }
  return 0;
}

}  // namespace iya::wsfed
