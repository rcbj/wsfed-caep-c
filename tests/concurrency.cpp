// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// The concurrency suite: wsfed_concurrency <name> runs one concurrency_* test.
// Threads start together at a barrier and repeat for many rounds, so a race
// shows up in a plain build as a wrong answer and in the ThreadSanitizer build
// (tests/tsan.sh) as a report. Each test takes a few seconds at most.

#include "b64.hpp"
#include "demo.hpp"
#include "detail.hpp"
#include "iya/wsfed.hpp"
#include "iya_wsfed.h"
#include "token_cache.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

using iya::wsfed::DemoApp;
using iya::wsfed::HttpResponse;
using iya::wsfed::HttpServer;
using iya::wsfed::RelyingParty;
using iya::wsfed::SignalEvent;
using iya::wsfed::SignalsReceiver;
using Clock = std::chrono::steady_clock;

const char *kRealm = "https://rp.test/";
const char *kReply = "https://rp.test/wsfed";
const char *kIdp = "https://idp.test";
const char *kSessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
const char *kAccountEnabled = "https://schemas.openid.net/secevent/risc/event-type/account-enabled";

std::string g_test;

[[noreturn]] void die(const std::string &message) {
  std::fprintf(stderr, "%s: %s\n", g_test.c_str(), message.c_str());
  std::fflush(stderr);
  std::_Exit(1);
}

void expect(bool ok, const std::string &message) {
  if (!ok) die(message);
}

long long elapsed_ms(Clock::time_point since) {
  return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - since).count();
}

// Waits up to ms for done() to hold.
bool wait_for(const std::function<bool()> &done, int ms) {
  auto start = Clock::now();
  while (!done()) {
    if (elapsed_ms(start) > ms) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return true;
}

// Releases the threads of a round together.
class Gate {
 public:
  explicit Gate(int parties) : parties_(parties) {}
  void arrive() {
    std::unique_lock<std::mutex> lock(mu_);
    int round = round_;
    if (++waiting_ == parties_) {
      waiting_ = 0;
      round_++;
      cv_.notify_all();
      return;
    }
    cv_.wait(lock, [&] { return round_ != round; });
  }

 private:
  std::mutex mu_;
  std::condition_variable cv_;
  int parties_;
  int waiting_ = 0;
  int round_ = 0;
};

void run_threads(int n, const std::function<void(int)> &body) {
  std::vector<std::thread> threads;
  for (int i = 0; i < n; i++) threads.emplace_back(body, i);
  for (auto &t : threads) t.join();
}

void quiet(const std::string &, const std::string &) {}

std::string random_id() {
  unsigned char raw[12];
  if (RAND_bytes(raw, sizeof raw) != 1) die("rand");
  return iya::wsfed::b64url_encode(raw, sizeof raw);
}

std::string bn_b64url(EVP_PKEY *key, const char *name) {
  BIGNUM *bn = nullptr;
  if (EVP_PKEY_get_bn_param(key, name, &bn) != 1) die("rsa param");
  std::vector<unsigned char> buf(static_cast<size_t>(BN_num_bytes(bn)));
  BN_bn2bin(bn, buf.data());
  BN_free(bn);
  return iya::wsfed::b64url_encode(buf.data(), buf.size());
}

std::string rs256(EVP_PKEY *key, const std::string &data) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t len = 0;
  if (!ctx || EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key) != 1 ||
      EVP_DigestSign(ctx, nullptr, &len, reinterpret_cast<const unsigned char *>(data.data()), data.size()) != 1) {
    die("sign");
  }
  std::vector<unsigned char> sig(len);
  if (EVP_DigestSign(ctx, sig.data(), &len, reinterpret_cast<const unsigned char *>(data.data()), data.size()) != 1) die("sign");
  EVP_MD_CTX_free(ctx);
  return iya::wsfed::b64url_encode(sig.data(), len);
}

// A Shared Signals transmitter: poll delivery, Add/Remove Subject recorded in
// the order they were served. One connection at a time, so that order is the
// order the receiver's calls arrived in.
class Transmitter {
 public:
  Transmitter() : key_(EVP_RSA_gen(2048)) {
    if (!key_) die("rsa");
    jwk_ = "{\"kty\":\"RSA\",\"n\":\"" + bn_b64url(key_, OSSL_PKEY_PARAM_RSA_N) + "\",\"e\":\"" +
           bn_b64url(key_, OSSL_PKEY_PARAM_RSA_E) + "\"}";
    int port = 0;
    server_ = std::make_unique<HttpServer>(
        [this](const std::string &method, const std::string &target,
               const std::vector<std::pair<std::string, std::string>> &, const std::string &body) {
          return handle(method, target, body);
        },
        &port);
    base = "http://127.0.0.1:" + std::to_string(port);
  }
  ~Transmitter() {
    server_->Close();
    EVP_PKEY_free(key_);
  }

  std::string base;

  // Queues a SET; returns its jti. with_iat false: a SET with no iat.
  std::string put(const std::string &event_uri, const std::string &sub_json, bool with_iat = true) {
    std::string jti = random_id();
    std::string header = "{\"alg\":\"RS256\",\"typ\":\"secevent+jwt\"}";
    std::string payload = "{\"iss\":\"" + base + "\",\"aud\":\"my-app\",\"jti\":\"" + jti + "\"" +
                          (with_iat ? ",\"iat\":" + std::to_string(static_cast<long long>(std::time(nullptr))) : std::string()) +
                          ",\"sub_id\":" +
                          sub_json + ",\"events\":{\"" + event_uri + "\":{\"event_timestamp\":1}}}";
    std::string input = iya::wsfed::b64url_encode(reinterpret_cast<const unsigned char *>(header.data()), header.size()) + "." +
                        iya::wsfed::b64url_encode(reinterpret_cast<const unsigned char *>(payload.data()), payload.size());
    std::string token = input + "." + rs256(key_, input);
    std::lock_guard<std::mutex> lock(mu_);
    sets_[jti] = token;
    return jti;
  }

  // True while jti is still queued: neither acknowledged nor refused.
  bool pending(const std::string &jti) {
    std::lock_guard<std::mutex> lock(mu_);
    return sets_.count(jti) > 0;
  }

  // From now on the discovery document names jwks_uri twice, the first time
  // with an address that does not answer.
  void repeat_in_discovery() {
    std::lock_guard<std::mutex> lock(mu_);
    repeat_ = true;
  }

  void clear() {
    std::lock_guard<std::mutex> lock(mu_);
    sets_.clear();
    subject_calls_.clear();
  }

  // The last Add ("add") or Remove ("remove") Subject call about sub, or "".
  std::string last_subject_call(const std::string &sub) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string wanted = "\"" + sub + "\"";
    for (auto it = subject_calls_.rbegin(); it != subject_calls_.rend(); ++it) {
      if (it->second.find(wanted) != std::string::npos) return it->first;
    }
    return "";
  }

 private:
  HttpResponse answer(int status, const std::string &body) {
    HttpResponse out;
    out.status = status;
    out.body = body;
    out.headers.push_back({"content-type", "application/json"});
    return out;
  }

  std::string stream() const {
    return "{\"stream_id\":\"s1\",\"iss\":\"" + base + "\",\"aud\":\"my-app\",\"delivery\":{\"method\":\"urn:ietf:rfc:8936\","
           "\"endpoint_url\":\"" + base + "/ssf/poll/s1\"}}";
  }

  HttpResponse handle(const std::string &method, const std::string &target, const std::string &body) {
    std::string path = target.substr(0, target.find('?'));
    std::lock_guard<std::mutex> lock(mu_);
    if (path == "/.well-known/ssf-configuration") {
      return answer(200, "{\"issuer\":\"" + base + "\"," + (repeat_ ? "\"jwks_uri\":\"" + base + "/nowhere\"," : std::string()) +
                             "\"jwks_uri\":\"" + base + "/jwks\",\"configuration_endpoint\":\"" + base +
                             "/ssf/stream\",\"delivery_methods_supported\":[\"urn:ietf:rfc:8936\"],\"add_subject_endpoint\":\"" +
                             base + "/ssf/subjects:add\",\"remove_subject_endpoint\":\"" + base + "/ssf/subjects:remove\"}");
    }
    if (path == "/jwks") return answer(200, "{\"keys\":[" + jwk_ + "]}");
    if (path == "/ssf/stream" && method == "GET") return answer(200, created_ ? "[" + stream() + "]" : "[]");
    if (path == "/ssf/stream" && method == "POST") {
      created_ = true;
      return answer(201, stream());
    }
    if (path == "/ssf/subjects:add" || path == "/ssf/subjects:remove") {
      subject_calls_.emplace_back(path == "/ssf/subjects:add" ? "add" : "remove", body);
      return answer(200, "{}");
    }
    if (path == "/ssf/poll/s1") {
      for (auto it = sets_.begin(); it != sets_.end();) {
        if (body.find("\"" + it->first + "\"") != std::string::npos) it = sets_.erase(it);
        else ++it;
      }
      std::string sets;
      for (const auto &kv : sets_) sets += (sets.empty() ? "\"" : ",\"") + kv.first + "\":\"" + kv.second + "\"";
      return answer(200, "{\"sets\":{" + sets + "},\"moreAvailable\":false}");
    }
    return answer(404, "{\"err\":\"not found\"}");
  }

  EVP_PKEY *key_;
  std::string jwk_;
  std::mutex mu_;
  bool created_ = false;
  bool repeat_ = false;
  std::map<std::string, std::string> sets_;
  std::vector<std::pair<std::string, std::string>> subject_calls_;
  std::unique_ptr<HttpServer> server_;
};

SignalsReceiver::Options quiet_options(int poll_interval_ms, bool add_subjects) {
  SignalsReceiver::Options options;
  options.poll_interval_ms = poll_interval_ms;
  options.add_subjects = add_subjects;
  options.log = quiet;
  return options;
}

void no_end(const std::vector<std::string> &, const SignalEvent &) {}

// --- the relying party and its identity provider ---------------------------

void write_file(const std::string &path, const std::string &body) {
  FILE *f = std::fopen(path.c_str(), "w");
  if (!f) die("cannot write " + path);
  std::fwrite(body.data(), 1, body.size(), f);
  std::fclose(f);
}

std::string iso_at(long long offset_ms) {
  auto now = std::chrono::system_clock::now() + std::chrono::milliseconds(offset_ms);
  std::time_t sec = std::chrono::system_clock::to_time_t(now);
  std::tm tm{};
  gmtime_r(&sec, &tm);
  char out[40];
  std::strftime(out, sizeof out, "%Y-%m-%dT%H:%M:%S.000Z", &tm);
  return out;
}

std::string query_escape(const std::string &in) {
  static const char *hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : in) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out.push_back(static_cast<char>(c));
    else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
  return out;
}

std::string query_unescape(const std::string &in) {
  std::string out;
  for (size_t i = 0; i < in.size(); i++) {
    if (in[i] == '+') out.push_back(' ');
    else if (in[i] == '%' && i + 2 < in.size()) {
      out.push_back(static_cast<char>(std::strtol(in.substr(i + 1, 2).c_str(), nullptr, 16)));
      i += 2;
    } else {
      out.push_back(in[i]);
    }
  }
  return out;
}

std::string query_get(const std::string &url, const std::string &key) {
  auto q = url.find('?');
  if (q == std::string::npos) return "";
  std::string rest = url.substr(q + 1);
  size_t at = 0;
  while (at <= rest.size()) {
    auto amp = rest.find('&', at);
    std::string part = rest.substr(at, amp == std::string::npos ? std::string::npos : amp - at);
    if (part.compare(0, key.size() + 1, key + "=") == 0) return query_unescape(part.substr(key.size() + 1));
    if (amp == std::string::npos) break;
    at = amp + 1;
  }
  return "";
}

std::string header_of(const std::vector<std::pair<std::string, std::string>> &headers, const std::string &name) {
  for (const auto &h : headers) {
    if (strcasecmp(h.first.c_str(), name.c_str()) == 0) return h.second;
  }
  return "";
}

// The value of the cookie name among the response's Set-Cookie headers.
std::string cookie_of(const std::vector<std::pair<std::string, std::string>> &headers, const std::string &name) {
  for (const auto &h : headers) {
    if (strcasecmp(h.first.c_str(), "set-cookie") != 0) continue;
    if (h.second.compare(0, name.size() + 1, name + "=") != 0) continue;
    std::string value = h.second.substr(name.size() + 1);
    return value.substr(0, value.find(';'));
  }
  return "";
}

struct Federation {
  std::string dir;
  iya::wsfed::KeyPairPem rp;
  iya::wsfed::KeyPairPem idp;

  Federation()
      : rp(iya::wsfed::CreateSelfSignedKeyPair("rp", 30, 2048)), idp(iya::wsfed::CreateSelfSignedKeyPair("idp", 30, 2048)) {
    char pattern[] = "/tmp/wsfedconcXXXXXX";
    if (!mkdtemp(pattern)) die("mkdtemp");
    dir = pattern;
    write_file(dir + "/rp.key", rp.private_key_pem);
    write_file(dir + "/rp.crt", rp.certificate_pem);
    write_file(dir + "/idp.xml",
               std::string("<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" "
                           "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" "
                           "xmlns:fed=\"http://docs.oasis-open.org/wsfed/federation/200706\" "
                           "xmlns:wsa=\"http://www.w3.org/2005/08/addressing\" "
                           "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" entityID=\"") +
                   kIdp +
                   "\"><md:RoleDescriptor xsi:type=\"fed:SecurityTokenServiceType\" "
                   "protocolSupportEnumeration=\"http://docs.oasis-open.org/wsfed/federation/200706\">"
                   "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
                   iya::wsfed::pem_body(idp.certificate_pem) +
                   "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
                   "<fed:TokenTypesOffered><fed:TokenType Uri=\"urn:oasis:names:tc:SAML:2.0:assertion\"/>"
                   "</fed:TokenTypesOffered><fed:PassiveRequestorEndpoint><wsa:EndpointReference>"
                   "<wsa:Address>https://idp.test/wsfed</wsa:Address></wsa:EndpointReference>"
                   "</fed:PassiveRequestorEndpoint></md:RoleDescriptor></md:EntityDescriptor>");
  }

  RelyingParty party() const {
    std::string json = std::string("{\"realm\":\"") + kRealm + "\",\"replyUrl\":\"" + kReply + "\",\"privateKey\":\"" + dir +
                       "/rp.key\",\"certificate\":\"" + dir + "/rp.crt\",\"idpMetadata\":\"" + dir + "/idp.xml\"}";
    return RelyingParty::Create(json, dir);
  }

  // A signed WS-Federation response (wresult) for user, whose person is
  // urn:uuid:<user> and email <user>@example.com.
  std::string wresult(const std::string &user) const {
    std::string id = "_" + random_id();
    std::string now = iso_at(0);
    std::string later = iso_at(300000);
    std::string claims = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims";
    std::string assertion =
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"" + id + "\" Version=\"2.0\" IssueInstant=\"" +
        now + "\"><saml:Issuer>" + kIdp +
        "</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\">" + user +
        "</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData "
        "Recipient=\"" + kReply + "\" NotOnOrAfter=\"" + later + "\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions "
        "NotBefore=\"" + iso_at(-5000) + "\" NotOnOrAfter=\"" + later + "\"><saml:AudienceRestriction><saml:Audience>" + kRealm +
        "</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name=\"" + claims +
        "/nameidentifier\"><saml:AttributeValue>urn:uuid:" + user + "</saml:AttributeValue></saml:Attribute><saml:Attribute Name=\"" +
        claims + "/emailaddress\" FriendlyName=\"mail\"><saml:AttributeValue>" + user +
        "@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement><saml:AuthnStatement AuthnInstant=\"" +
        iso_at(-1000) + "\" SessionIndex=\"" + id +
        "\"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
        "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>";
    std::string token = iya::wsfed::SignEnveloped(assertion, id, idp.private_key_pem, idp.certificate_pem);
    std::string ns = "http://schemas.xmlsoap.org/ws/2005/02/trust";
    std::string wsu = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
    return "<t:RequestSecurityTokenResponse xmlns:t=\"" + ns + "\"><t:Lifetime><wsu:Created xmlns:wsu=\"" + wsu + "\">" + now +
           "</wsu:Created><wsu:Expires xmlns:wsu=\"" + wsu + "\">" + iso_at(3600000) +
           "</wsu:Expires></t:Lifetime><wsp:AppliesTo xmlns:wsp=\"http://schemas.xmlsoap.org/ws/2004/09/policy\">"
           "<wsa:EndpointReference xmlns:wsa=\"http://www.w3.org/2005/08/addressing\"><wsa:Address>" +
           kRealm + "</wsa:Address></wsa:EndpointReference></wsp:AppliesTo><t:RequestedSecurityToken>" + token +
           "</t:RequestedSecurityToken><t:TokenType>urn:oasis:names:tc:SAML:2.0:assertion</t:TokenType><t:RequestType>" + ns +
           "/Issue</t:RequestType><t:KeyType>" + ns + "/Bearer</t:KeyType></t:RequestSecurityTokenResponse>";
  }
};

std::string form(const std::string &wresult, const std::string &wctx) {
  return "wa=wsignin1.0&wresult=" + query_escape(wresult) + "&wctx=" + query_escape(wctx);
}

// Signs user in to the demo in process; returns the browser's "wsfed_caep_c_sid=..." cookie.
std::string demo_sign_in(DemoApp &app, const Federation &fed, const std::string &user) {
  auto login = app.Handle("GET", "/login", {}, "");
  expect(login.status == 302, "login redirects");
  std::string pending = cookie_of(login.headers, "wsfed_caep_c_pending");
  std::string wctx = query_get(header_of(login.headers, "location"), "wctx");
  expect(!pending.empty() && !wctx.empty(), "login sets the pending cookie and wctx");
  auto reply = app.Handle("POST", "/wsfed",
                          {{"cookie", "wsfed_caep_c_pending=" + pending}, {"content-type", "application/x-www-form-urlencoded"}},
                          form(fed.wresult(user), wctx));
  expect(reply.status == 303, "the reply signs in " + user + ": " + std::to_string(reply.status) + " " + reply.body);
  std::string sid = cookie_of(reply.headers, "wsfed_caep_c_sid");
  expect(!sid.empty(), "the reply sets sid");
  return "wsfed_caep_c_sid=" + sid;
}

std::string demo_status(DemoApp &app, const std::string &cookie) {
  return app.Handle("GET", "/live-status", {{"cookie", cookie}}, "").body;
}

bool demo_signed_in(DemoApp &app, const std::string &cookie) {
  return demo_status(app, cookie).find("\"signedIn\":true") != std::string::npos;
}

// --- finding: Stop and the poll thread's lifetime --------------------------

// A handler that destroys its own receiver: Stop runs on the poll thread,
// which cannot join itself. It must return at once (it used to wait 20 s,
// then detach a thread still inside the freed receiver), and the thread must
// finish its poll without touching freed memory (TSan's heap-use-after-free).
void concurrency_receiver_destroyed_from_its_own_handler() {
  Transmitter tx;
  for (int round = 0; round < 3; round++) {
    tx.clear();
    struct Holder {
      std::mutex mu;
      std::unique_ptr<SignalsReceiver> receiver;
      std::atomic<bool> done{false};
      std::atomic<long long> reset_ms{-1};
    };
    auto holder = std::make_shared<Holder>();
    holder->receiver = std::make_unique<SignalsReceiver>(tx.base, no_end, quiet_options(20, false));
    std::weak_ptr<Holder> weak = holder;
    holder->receiver->On("*", [weak](const SignalEvent &) {
      auto h = weak.lock();
      if (!h) return;
      std::unique_ptr<SignalsReceiver> mine;
      {
        std::lock_guard<std::mutex> lock(h->mu);
        mine = std::move(h->receiver);
      }
      if (!mine) return;
      auto start = Clock::now();
      mine.reset();
      h->reset_ms = elapsed_ms(start);
      h->done = true;
    });
    holder->receiver->Start();
    tx.put(kAccountEnabled, "{\"format\":\"iss_sub\",\"iss\":\"" + tx.base + "\",\"sub\":\"urn:uuid:erin\"}");
    expect(wait_for([&] { return holder->done.load(); }, 30000), "the handler ran and destroyed its receiver");
    expect(holder->reset_ms.load() < 5000,
           "destroying the receiver from its own handler returned in " + std::to_string(holder->reset_ms.load()) + " ms");
    // The detached thread finishes its poll and frees the receiver itself.
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
}

// A receiver moved while its poll thread starts: the thread holds the
// receiver's state, never the moved-from object (it used to capture this).
void concurrency_receiver_moved_while_starting() {
  Transmitter tx;
  for (int round = 0; round < 40; round++) {
    SignalsReceiver first(tx.base, no_end, quiet_options(5, false));
    first.Start();
    SignalsReceiver second(std::move(first));
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    second.Stop();
  }
}

// Stop joins: a handler running when Stop is called has returned by the time
// Stop does, and none runs after.
void concurrency_stop_waits_for_the_running_handler() {
  Transmitter tx;
  for (int round = 0; round < 3; round++) {
    tx.clear();
    SignalsReceiver receiver(tx.base, no_end, quiet_options(10, false));
    std::atomic<int> state{0};
    std::atomic<bool> stopped{false};
    std::atomic<int> after_stop{0};
    receiver.On("*", [&](const SignalEvent &) {
      if (stopped.load()) after_stop++;
      state = 1;
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
      state = 2;
    });
    receiver.Start();
    tx.put(kAccountEnabled, "{\"format\":\"iss_sub\",\"iss\":\"" + tx.base + "\",\"sub\":\"urn:uuid:erin\"}");
    expect(wait_for([&] { return state.load() >= 1; }, 10000), "the handler ran");
    receiver.Stop();
    stopped = true;
    expect(state.load() == 2, "Stop returned only after the running handler did");
    tx.put(kAccountEnabled, "{\"format\":\"iss_sub\",\"iss\":\"" + tx.base + "\",\"sub\":\"urn:uuid:frank\"}");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    expect(after_stop.load() == 0, "no handler ran after Stop returned");
  }
}

// PollOnce, Track and Untrack from several threads while the receiver is
// started and stopped over and over.
void concurrency_poll_versus_stop() {
  Transmitter tx;
  SignalsReceiver receiver(tx.base, no_end, quiet_options(1, true));
  std::atomic<bool> done{false};
  std::vector<std::thread> threads;
  for (int i = 0; i < 4; i++) {
    threads.emplace_back([&, i] {
      int n = 0;
      while (!done.load()) {
        if (i % 2 == 0) {
          try {
            receiver.PollOnce();
          } catch (const std::exception &) {
            // Not started yet, or stopping: the poll may fail; it may not crash.
          }
        } else {
          std::string local = "L-" + std::to_string(i) + "-" + std::to_string(n++ % 4);
          receiver.Track(local, "n", "", "", "urn:uuid:p" + std::to_string(i), "");
          receiver.IsTracked(local);
          receiver.Untrack(local);
        }
      }
    });
  }
  for (int round = 0; round < 15; round++) {
    receiver.Start();
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
    receiver.Stop();
  }
  done = true;
  for (auto &t : threads) t.join();
}

// --- finding: per-subject ordering of Add and Remove Subject ---------------

// The last session of a person untracked while a new session of the same
// person is tracked: the person stays subscribed, whichever ran first.
void concurrency_track_and_untrack_of_one_person() {
  Transmitter tx;
  SignalsReceiver receiver(tx.base, no_end, quiet_options(600000, true));
  receiver.Start();
  int wrong = 0;
  // A few rounds in a hundred lose the race without the per-subject lock.
  const int rounds = 400;
  for (int round = 0; round < rounds; round++) {
    std::string person = "urn:uuid:p" + std::to_string(round);
    std::string old_id = "old-" + std::to_string(round);
    std::string new_id = "new-" + std::to_string(round);
    receiver.Track(old_id, "n", "", "", person, "");
    Gate gate(2);
    run_threads(2, [&](int i) {
      gate.arrive();
      if (i == 0) receiver.Untrack(old_id);
      else receiver.Track(new_id, "n", "", "", person, "");
    });
    expect(receiver.IsTracked(new_id) && !receiver.IsTracked(old_id), "the index holds the new session only");
    if (tx.last_subject_call(person) != "add") wrong++;
    receiver.Untrack(new_id);
    expect(tx.last_subject_call(person) == "remove", "the last session's Untrack removes the subject");
  }
  receiver.Stop();
  expect(wrong == 0, std::to_string(wrong) + " of " + std::to_string(rounds) + " rounds left a tracked person removed at the transmitter");
}

#ifdef IYA_WSFED_TEST_HOOKS
// A session whose removal keeps losing (the test hook) is a removal failure:
// it stays tracked, the SET is not acknowledged within the bound and on_end
// is not told; past the bound the SET is refused, and the retry removes the
// session once it can.
void ssf_lost_take_is_a_removal_failure() {
  for (int past = 0; past < 2; past++) {
    Transmitter tx;
    std::mutex ended_mu;
    std::vector<std::string> ended;
    SignalsReceiver::Options options = quiet_options(600000, false);
    if (past) options.removal_retry_sec = 0;
    SignalsReceiver receiver(
        tx.base,
        [&](const std::vector<std::string> &sessions, const SignalEvent &) {
          std::lock_guard<std::mutex> lock(ended_mu);
          ended.insert(ended.end(), sessions.begin(), sessions.end());
        },
        options);
    receiver.Start();
    receiver.Track("L-lost", "n", "", "", "urn:uuid:lost", "");
    iya::wsfed::test_take_if_always_loses(true);
    std::string jti = tx.put("https://schemas.openid.net/secevent/risc/event-type/account-disabled",
                             "{\"format\":\"iss_sub\",\"iss\":\"" + tx.base + "\",\"sub\":\"urn:uuid:lost\"}");
    receiver.PollOnce();
    receiver.PollOnce();
    expect(receiver.IsTracked("L-lost"), "a session whose removal lost stays tracked");
    {
      std::lock_guard<std::mutex> lock(ended_mu);
      expect(ended.empty(), "on_end is not told of a session that was not removed");
    }
    if (!past) {
      expect(tx.pending(jti), "the SET is not acknowledged within the bound");
    } else {
      expect(!tx.pending(jti), "past the bound the SET is refused");
      iya::wsfed::test_take_if_always_loses(false);
      receiver.PollOnce();
      expect(!receiver.IsTracked("L-lost"), "the local retry removes the session");
      std::lock_guard<std::mutex> lock(ended_mu);
      expect(ended.size() == 1 && ended[0] == "L-lost", "on_end is told by the retry");
    }
    iya::wsfed::test_take_if_always_loses(false);
    receiver.Stop();
  }
}

// A redelivery of a SET with no iat ends only sessions tracked before its
// first failed delivery: a sign-in made since is kept.
void ssf_redelivery_keeps_sign_in_after_first_failure() {
  Transmitter tx;
  std::mutex ended_mu;
  std::vector<std::string> ended;
  SignalsReceiver::Options options = quiet_options(600000, false);
  options.retry_clock_tolerance_sec = 0;
  SignalsReceiver receiver(
      tx.base,
      [&](const std::vector<std::string> &sessions, const SignalEvent &) {
        std::lock_guard<std::mutex> lock(ended_mu);
        ended.insert(ended.end(), sessions.begin(), sessions.end());
      },
      options);
  receiver.Start();
  receiver.Track("R-before", "n", "", "", "urn:uuid:rita", "");
  iya::wsfed::test_take_if_always_loses(true);
  std::string jti = tx.put("https://schemas.openid.net/secevent/risc/event-type/account-disabled",
                           "{\"format\":\"iss_sub\",\"iss\":\"" + tx.base + "\",\"sub\":\"urn:uuid:rita\"}", false);
  receiver.PollOnce();  // the first failure
  iya::wsfed::test_take_if_always_loses(false);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  receiver.Track("R-after", "n", "", "", "urn:uuid:rita", "");
  receiver.PollOnce();  // the redelivery
  receiver.PollOnce();
  expect(!receiver.IsTracked("R-before"), "the redelivery ends the earlier sign-in");
  expect(receiver.IsTracked("R-after"), "a sign-in after the first failure is kept");
  expect(!tx.pending(jti), "the SET is acknowledged once applied");
  {
    std::lock_guard<std::mutex> lock(ended_mu);
    expect(ended == std::vector<std::string>{"R-before"}, "on_end hears only of the session removed");
  }
  receiver.Stop();
}

#endif  // IYA_WSFED_TEST_HOOKS

// retry_clock_tolerance_sec is from 0 to 3600.
void ssf_tolerance_is_bounded() {
  Transmitter tx;
  for (int64_t value : {int64_t(-1), int64_t(3601)}) {
    SignalsReceiver::Options options = quiet_options(600000, false);
    options.retry_clock_tolerance_sec = value;
    bool refused = false;
    try {
      SignalsReceiver receiver(tx.base, no_end, options);
    } catch (const iya::wsfed::failure &ex) {
      refused = ex.code == "config";
    }
    expect(refused, "retry_clock_tolerance_sec " + std::to_string(value) + " is refused");
  }
  for (int64_t value : {int64_t(0), int64_t(3600)}) {
    SignalsReceiver::Options options = quiet_options(600000, false);
    options.retry_clock_tolerance_sec = value;
    bool made = true;
    try {
      SignalsReceiver receiver(tx.base, no_end, options);
    } catch (const std::exception &) {
      made = false;
    }
    expect(made, "retry_clock_tolerance_sec " + std::to_string(value) + " is accepted");
  }
}

// --- finding: the C getters return per-call copies -------------------------

int c_end_ok(const iya_wsfed_event *, void *, char *, size_t) { return 0; }
void c_quiet(const char *, const char *, void *) {}

// Request threads asking for different people's sessions at once each get
// their own person's session ids (the handle used to cache one person).
void concurrency_c_getters_return_each_caller_its_own_answer() {
  iya_wsfed_error err;
  std::memset(&err, 0, sizeof err);
  iya_wsfed_receiver *receiver = iya_wsfed_receiver_new("http://127.0.0.1:9", c_end_ok, nullptr, 60000, c_quiet, nullptr, &err);
  expect(receiver != nullptr, err.message);
  const int people = 8;
  for (int i = 0; i < people; i++) {
    for (int k = 0; k < 3; k++) {
      std::string local = "S-" + std::to_string(i) + "-" + std::to_string(k);
      std::string person = "urn:uuid:person-" + std::to_string(i);
      iya_wsfed_receiver_track(receiver, local.c_str(), "n", "", "", person.c_str(), "");
    }
  }
  std::atomic<int> crossed{0};
  Gate gate(people);
  run_threads(people, [&](int i) {
    std::string person = "urn:uuid:person-" + std::to_string(i);
    std::string mine = "S-" + std::to_string(i) + "-";
    gate.arrive();
    for (int n = 0; n < 3000; n++) {
      if (iya_wsfed_receiver_person_count(receiver, person.c_str()) != 3) crossed++;
      char *id = iya_wsfed_receiver_person_id(receiver, person.c_str(), n % 3);
      if (!id || std::strncmp(id, mine.c_str(), mine.size()) != 0) crossed++;
      iya_wsfed_string_free(id);
      char *stream = iya_wsfed_receiver_stream_id(receiver);
      if (!stream || stream[0] != '\0') crossed++;
      iya_wsfed_string_free(stream);
    }
  });
  iya_wsfed_receiver_free(receiver);
  expect(crossed.load() == 0, std::to_string(crossed.load()) + " answers named another person's session");
}

// --- shared stores and one-time values -------------------------------------

// The session index under concurrent Track, Untrack, IsTracked and lookups:
// nothing lost, nothing left behind.
void concurrency_session_index_is_shared() {
  SignalsReceiver receiver("http://127.0.0.1:9", no_end, quiet_options(60000, false));
  const int threads = 8;
  Gate gate(threads);
  std::atomic<int> lost{0};
  run_threads(threads, [&](int i) {
    std::string person = "urn:uuid:index-" + std::to_string(i % 4);
    gate.arrive();
    for (int n = 0; n < 400; n++) {
      std::string local = "I-" + std::to_string(i) + "-" + std::to_string(n);
      receiver.Track(local, "n", "", "", person, std::to_string(i) + "@example.com");
      if (!receiver.IsTracked(local)) lost++;
      bool listed = false;
      for (const auto &id : receiver.SessionsByPerson(person)) {
        if (id == local) listed = true;
      }
      if (!listed) lost++;
      if (n % 2 == 0) receiver.Untrack(local);
    }
  });
  expect(lost.load() == 0, std::to_string(lost.load()) + " tracked sessions were not found");
  for (int i = 0; i < threads; i++) {
    for (int n = 0; n < 400; n++) {
      std::string local = "I-" + std::to_string(i) + "-" + std::to_string(n);
      if (receiver.IsTracked(local) != (n % 2 == 1)) die("session " + local + " has the wrong state");
    }
  }
}

// docs/token-cache.md: the envelope, lifetimes, the end-on option,
// redaction and the hardening helper.
void tc_envelope() {
  using namespace iya::wsfed::tokencache;
  SecretKey key = SecretKey::Random();
  SecretKey other = SecretKey::Random();
  std::string a = Seal(key, "memory", "wsfed-session", "slot-1", "secret");
  expect(a != Seal(key, "memory", "wsfed-session", "slot-1", "secret"), "two seals of one value differ");
  expect(a.find("secret") == std::string::npos, "the envelope does not carry the value");
  std::string out;
  expect(Open(key, "wsfed-session", "slot-1", a, out) && out == "secret", "the envelope opens");
  expect(!Open(key, "wsfed-session", "slot-2", a, out), "not under another slot");
  expect(!Open(key, "wsfed-replay", "slot-1", a, out), "not under another namespace");
  expect(!Open(other, "wsfed-session", "slot-1", a, out), "not under another key");
  std::string changed = a;
  changed[changed.size() - 4] = changed[changed.size() - 4] == 'A' ? 'B' : 'A';
  expect(!Open(key, "wsfed-session", "slot-1", changed, out), "a changed envelope does not open");
}

void tc_lifetimes() {
  SignalsReceiver::Options options = quiet_options(60000, false);
  options.absolute_lifetime_sec = 1;
  options.idle_timeout_sec = 0;
  SignalsReceiver receiver("http://127.0.0.1:9", no_end, options);
  receiver.Track("L-1", "n", "", "IDP-1", "urn:uuid:alice", "Alice@Example.com");
  expect(receiver.IsTracked("L-1"), "tracked");
  expect(receiver.SessionsByPerson("urn:uuid:alice") == std::vector<std::string>{"L-1"}, "found by person");
  std::this_thread::sleep_for(std::chrono::milliseconds(1100));
  expect(!receiver.IsTracked("L-1") && receiver.SessionsByPerson("urn:uuid:alice").empty(), "past the absolute lifetime");
  receiver.SetSessionLifetimes(0, 0);
  receiver.Track("L-2", "n", "", "IDP-2", "urn:uuid:alice", "");
  expect(receiver.IsTracked("L-2"), "both lifetimes off");
  SignalsReceiver defaults("http://127.0.0.1:9", no_end, quiet_options(60000, false));
  defaults.Track("L-3", "n", "", "", "urn:uuid:bob", "");
  expect(defaults.IsTracked("L-3"), "the defaults track");
}

void tc_redaction() {
  iya::wsfed::KeyPairPem pair;
  pair.private_key_pem = "-----BEGIN PRIVATE KEY-----\nsecretbytes\n-----END PRIVATE KEY-----\n";
  pair.common_name = "rp";
  std::ostringstream out;
  out << pair;
  expect(out.str().find("secretbytes") == std::string::npos && out.str().find("<redacted>") != std::string::npos, "the key is redacted");
}

void tc_hardening() {
  iya::wsfed::HardenProcess(iya::wsfed::kHardenNoCoreFiles);
  iya_wsfed_error err;
  std::memset(&err, 0, sizeof err);
  expect(iya_wsfed_harden_process(IYA_WSFED_HARDEN_NO_CORE_FILES, &err) == 0, "the C helper");
}

// Eight threads track, look up and untrack sessions of their own people for
// ten rounds started together; a lookup never names another's session.
void tc_concurrency_sealed_index() {
  for (int round = 0; round < 10; round++) {
    SignalsReceiver receiver("http://127.0.0.1:9", no_end, quiet_options(60000, false));
    const int threads = 8;
    Gate gate(threads);
    std::atomic<int> wrong{0};
    run_threads(threads, [&](int i) {
      std::string me = "p" + std::to_string(i);
      gate.arrive();
      for (int n = 0; n < 50; n++) {
        std::string local = me + "-" + std::to_string(n);
        receiver.Track(local, "n", "", me + "-idp", me, "");
        for (const auto &id : receiver.SessionsByPerson(me)) {
          if (id.compare(0, me.size() + 1, me + "-") != 0) wrong++;
        }
        if (n % 2) receiver.Untrack(local);
      }
    });
    expect(wrong.load() == 0, "a lookup named another person's session");
    for (int i = 0; i < threads; i++) {
      expect(receiver.SessionsByPerson("p" + std::to_string(i)).size() == 25, "each person keeps 25 sessions");
    }
  }
}

// The same response posted by several threads at once: exactly one sign-in,
// every other a replay.
void concurrency_one_response_signs_in_once() {
  Federation fed;
  RelyingParty party = fed.party();
  const int threads = 8;
  for (int round = 0; round < 25; round++) {
    std::string request = "req-" + std::to_string(round);
    std::string body = form(fed.wresult("alice"), "id=" + request);
    std::atomic<int> accepted{0};
    std::atomic<int> replays{0};
    std::mutex other_mu;
    std::string other;
    Gate gate(threads);
    run_threads(threads, [&](int) {
      gate.arrive();
      try {
        party.HandleReply("POST", "/wsfed", body, {request});
        accepted++;
      } catch (const iya::wsfed::failure &ex) {
        if (ex.code == "replay") {
          replays++;
        } else {
          std::lock_guard<std::mutex> lock(other_mu);
          other = ex.code + ": " + ex.what();
        }
      }
    });
    expect(accepted.load() == 1, "round " + std::to_string(round) + ": " + std::to_string(accepted.load()) + " sign-ins " + other);
    expect(replays.load() == threads - 1, "every other post is a replay");
  }
}

// --- finding: the demo -----------------------------------------------------

// A session-revoked event whose session matches no tracked sign-in (iya-sts
// names the sign-on session, not the assertion's SessionIndex) ends the
// sessions of the person it names, and nobody else's. One naming nobody
// signed in ends nothing.
void concurrency_demo_revocation_ends_only_its_subject() {
  Federation fed;
  Transmitter tx;
  DemoApp app(fed.party());
  app.StartSignals(tx.base, 20, "", "", "", false, nullptr);
  std::string alice = demo_sign_in(app, fed, "alice");
  std::string alice_again = demo_sign_in(app, fed, "alice");
  std::string bob = demo_sign_in(app, fed, "bob");
  expect(demo_signed_in(app, alice) && demo_signed_in(app, alice_again) && demo_signed_in(app, bob), "all three signed in");
  std::string nobody = tx.put(kSessionRevoked, "{\"format\":\"complex\",\"user\":{\"format\":\"email\",\"email\":\"nobody@example.com\"},"
                                               "\"session\":{\"format\":\"opaque\",\"id\":\"sso-nobody\"}}");
  expect(wait_for([&] { return demo_status(app, bob).find(nobody) != std::string::npos; }, 10000), "the first event arrives");
  expect(demo_signed_in(app, alice) && demo_signed_in(app, alice_again) && demo_signed_in(app, bob),
         "an event about nobody signed in ends nothing");
  std::string about_alice =
      tx.put(kSessionRevoked, "{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"" + tx.base +
                                  "\",\"sub\":\"urn:uuid:alice\"},\"session\":{\"format\":\"opaque\",\"id\":\"sso-alice\"}}");
  expect(wait_for([&] { return demo_status(app, bob).find(about_alice) != std::string::npos; }, 10000), "the second event arrives");
  expect(!demo_signed_in(app, alice) && !demo_signed_in(app, alice_again), "alice's sessions ended");
  expect(demo_signed_in(app, bob), "bob is still signed in after an event about alice");
  std::string bob_mail = tx.put(kSessionRevoked, "{\"format\":\"complex\",\"user\":{\"format\":\"email\",\"email\":\"BOB@example.com\"},"
                                                 "\"session\":{\"format\":\"opaque\",\"id\":\"sso-bob\"}}");
  expect(wait_for([&] { return !demo_signed_in(app, bob); }, 10000), "an event naming bob's email ends bob's session");
  (void)bob_mail;
  app.Close();
}

// Eight browsers sign in to the demo over HTTP at once, each sees only its
// own sign-in, and one signing out leaves the others signed in.
void concurrency_demo_serves_users_in_parallel() {
  Federation fed;
  DemoApp app(fed.party());
  int port = app.ListenEphemeral();
  std::string base = "http://127.0.0.1:" + std::to_string(port);
  const int users = 8;
  std::vector<std::string> cookies(users);
  Gate gate(users);
  std::atomic<int> wrong{0};
  // Built before the threads: each signs its own response.
  std::vector<std::string> results(users);
  for (int i = 0; i < users; i++) results[i] = fed.wresult("user-" + std::to_string(i));
  run_threads(users, [&](int i) {
    std::string user = "user-" + std::to_string(i);
    gate.arrive();
    HttpResponse login = iya::wsfed::HttpRequest("GET", base + "/login", "", "", "");
    std::string pending = cookie_of(login.headers, "wsfed_caep_c_pending");
    std::string wctx = query_get(header_of(login.headers, "location"), "wctx");
    HttpResponse reply = iya::wsfed::HttpRequest("POST", base + "/wsfed", "application/x-www-form-urlencoded",
                                                 form(results[i], wctx), "wsfed_caep_c_pending=" + pending);
    if (reply.status != 303) {
      wrong++;
      return;
    }
    cookies[i] = "wsfed_caep_c_sid=" + cookie_of(reply.headers, "wsfed_caep_c_sid");
    for (int n = 0; n < 5; n++) {
      HttpResponse home = iya::wsfed::HttpRequest("GET", base + "/", "", "", cookies[i]);
      if (home.body.find("Signed in as <strong>" + user + "</strong>") == std::string::npos) wrong++;
      HttpResponse status = iya::wsfed::HttpRequest("GET", base + "/live-status", "", "", cookies[i]);
      if (status.body.find("\"subject\":\"" + user + "\"") == std::string::npos) wrong++;
    }
    gate.arrive();
    if (i == 0) iya::wsfed::HttpRequest("POST", base + "/logout", "", "", cookies[i]);
    gate.arrive();
    HttpResponse after = iya::wsfed::HttpRequest("GET", base + "/live-status", "", "", cookies[i]);
    bool in = after.body.find("\"signedIn\":true") != std::string::npos;
    if (in != (i != 0)) wrong++;
  });
  app.Close();
  expect(wrong.load() == 0, std::to_string(wrong.load()) + " answers were wrong for their user");
}

// A client that connects and sends nothing holds its own connection only:
// another browser is answered at once (one accept thread used to read the
// idle connection until its 15 s timeout).
void concurrency_demo_idle_client_does_not_block_others() {
  Federation fed;
  DemoApp app(fed.party());
  int port = app.ListenEphemeral();
  int idle = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  expect(connect(idle, reinterpret_cast<sockaddr *>(&addr), sizeof addr) == 0, "connect");
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  auto start = Clock::now();
  HttpResponse health = iya::wsfed::HttpRequest("GET", "http://127.0.0.1:" + std::to_string(port) + "/healthz", "", "", "");
  long long took = elapsed_ms(start);
  close(idle);
  expect(health.status == 200, "healthz answers");
  expect(took < 3000, "healthz answered in " + std::to_string(took) + " ms beside an idle connection");
  app.Close();
}

// A transmitter answer that names a member twice is refused: Start fails on
// such a discovery document, and succeeds on the same document without the
// repeat.
void ssf_repeated_member_refused() {
  Transmitter tx;
  {
    SignalsReceiver plain(tx.base, no_end, quiet_options(60000, false));
    plain.Start();
    plain.Stop();
  }
  tx.repeat_in_discovery();
  SignalsReceiver repeated(tx.base, no_end, quiet_options(60000, false));
  bool refused = false;
  try {
    repeated.Start();
  } catch (const std::exception &) {
    refused = true;
  }
  expect(refused, "Start accepted a discovery document that names jwks_uri twice");
  repeated.Stop();
}

struct Case {
  const char *name;
  void (*run)();
};

const Case kCases[] = {
    {"concurrency_receiver_destroyed_from_its_own_handler", concurrency_receiver_destroyed_from_its_own_handler},
    {"concurrency_receiver_moved_while_starting", concurrency_receiver_moved_while_starting},
    {"concurrency_stop_waits_for_the_running_handler", concurrency_stop_waits_for_the_running_handler},
    {"concurrency_poll_versus_stop", concurrency_poll_versus_stop},
    {"concurrency_track_and_untrack_of_one_person", concurrency_track_and_untrack_of_one_person},
    {"concurrency_c_getters_return_each_caller_its_own_answer", concurrency_c_getters_return_each_caller_its_own_answer},
    {"concurrency_session_index_is_shared", concurrency_session_index_is_shared},
    {"concurrency_one_response_signs_in_once", concurrency_one_response_signs_in_once},
    {"concurrency_demo_revocation_ends_only_its_subject", concurrency_demo_revocation_ends_only_its_subject},
    {"concurrency_demo_serves_users_in_parallel", concurrency_demo_serves_users_in_parallel},
    {"concurrency_demo_idle_client_does_not_block_others", concurrency_demo_idle_client_does_not_block_others},
    {"tc_envelope", tc_envelope},
    {"tc_lifetimes", tc_lifetimes},
    {"tc_redaction", tc_redaction},
    {"tc_hardening", tc_hardening},
    {"tc_concurrency_sealed_index", tc_concurrency_sealed_index},
    {"ssf_repeated_member_refused", ssf_repeated_member_refused},
    {"ssf_tolerance_is_bounded", ssf_tolerance_is_bounded},
#ifdef IYA_WSFED_TEST_HOOKS
    {"ssf_lost_take_is_a_removal_failure", ssf_lost_take_is_a_removal_failure},
    {"ssf_redelivery_keeps_sign_in_after_first_failure", ssf_redelivery_keeps_sign_in_after_first_failure},
#endif
};

}  // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    for (const auto &c : kCases) std::printf("%s\n", c.name);
    return 2;
  }
  g_test = argv[1];
  for (const auto &c : kCases) {
    if (g_test == c.name) {
      try {
        c.run();
      } catch (const std::exception &ex) {
        die(std::string("threw: ") + ex.what());
      }
      std::printf("%s passed\n", c.name);
      return 0;
    }
  }
  std::fprintf(stderr, "unknown test %s\n", argv[1]);
  return 2;
}
