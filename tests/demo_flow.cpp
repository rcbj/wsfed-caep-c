// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// In-process demo flow. Signed-out pages, one verification event through
// SignalsReceiver::Verify, then the orders policy for an allowed person and a
// denied one. The PDP and the transmitter are one loopback stub.

#include "b64.hpp"
#include "demo.hpp"
#include "iya/wsfed.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <functional>
#include <map>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using iya::pep::J;
using iya::wsfed::DemoApp;
using iya::wsfed::RelyingParty;

const char *kVerify = "https://schemas.openid.net/secevent/ssf/event-type/verification";
const char *kAud = "wsfed-caep-demo";
const char *kRealm = "https://rp.test/";
const char *kReply = "https://rp.test/wsfed";
const char *kIdp = "https://idp.test";
const char *kPep = "pep-wsfed-c";

[[noreturn]] void Fail(const std::string &what) { throw std::runtime_error(what); }

void Expect(bool ok, const std::string &what) {
  if (!ok) Fail(what);
}

std::string Clip(const std::string &text) {
  if (text.size() <= 700) return text;
  return text.substr(0, 700);
}

std::string B64Url(const unsigned char *data, size_t n) { return iya::wsfed::b64url_encode(data, n); }

std::string B64Url(const std::string &text) {
  return B64Url(reinterpret_cast<const unsigned char *>(text.data()), text.size());
}

struct HttpReq {
  std::string method;
  std::string path;
  std::string body;
  std::map<std::string, std::string> headers;
};

struct HttpResp {
  int status = 200;
  std::string type = "application/json";
  std::vector<std::pair<std::string, std::string>> headers;
  std::string body;
};

std::string HeaderGet(const HttpReq &req, const std::string &name) {
  auto found = req.headers.find(name);
  return found == req.headers.end() ? std::string() : found->second;
}

class Server {
 public:
  ~Server() { Stop(); }

  void Start(std::function<HttpResp(const HttpReq &)> handler) {
    handler_ = std::move(handler);
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) Fail("socket");
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof addr) != 0) Fail("bind");
    socklen_t len = sizeof addr;
    if (getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len) != 0) Fail("getsockname");
    port_ = ntohs(addr.sin_port);
    if (listen(fd, 64) != 0) Fail("listen");
    // Publish the socket before the thread starts. Accept keeps this value;
    // Stop only exchanges it, so the two threads do not race on the member.
    listen_fd_.store(fd);
    stop_.store(false);
    accept_ = std::thread([this] { Accept(); });
  }

  void Stop() {
    stop_.store(true);
    int fd = listen_fd_.exchange(-1);
    if (fd >= 0) {
      ::shutdown(fd, SHUT_RDWR);
      ::close(fd);
    }
    if (accept_.joinable()) accept_.join();
    std::vector<std::thread> clients;
    {
      std::lock_guard<std::mutex> lock(mu_);
      clients.swap(clients_);
    }
    for (auto &t : clients) t.join();
  }

  int port() const { return port_; }
  std::string origin() const { return "http://127.0.0.1:" + std::to_string(port_); }

 private:
  void Accept() {
    int fd = listen_fd_.load();
    while (!stop_.load()) {
      int client = ::accept(fd, nullptr, nullptr);
      if (client < 0) {
        if (stop_.load()) return;
        continue;
      }
      std::lock_guard<std::mutex> lock(mu_);
      clients_.emplace_back([this, client] { Serve(client); });
    }
  }

  void Serve(int client) {
    std::string raw;
    char buf[4096];
    while (raw.find("\r\n\r\n") == std::string::npos) {
      ssize_t n = ::recv(client, buf, sizeof buf, 0);
      if (n <= 0) {
        ::close(client);
        return;
      }
      raw.append(buf, buf + n);
      if (raw.size() > (1 << 20)) break;
    }
    auto head_end = raw.find("\r\n\r\n");
    if (head_end == std::string::npos) {
      ::close(client);
      return;
    }
    std::string head = raw.substr(0, head_end);
    std::string rest = raw.substr(head_end + 4);
    auto line_end = head.find("\r\n");
    std::string start = line_end == std::string::npos ? head : head.substr(0, line_end);
    HttpReq req;
    auto sp1 = start.find(' ');
    auto sp2 = start.find(' ', sp1 == std::string::npos ? 0 : sp1 + 1);
    if (sp1 != std::string::npos) {
      req.method = start.substr(0, sp1);
      std::string target = sp2 == std::string::npos ? start.substr(sp1 + 1) : start.substr(sp1 + 1, sp2 - sp1 - 1);
      auto q = target.find('?');
      req.path = q == std::string::npos ? target : target.substr(0, q);
    }
    size_t content = 0;
    size_t at = line_end == std::string::npos ? head.size() : line_end + 2;
    while (at < head.size()) {
      auto next = head.find("\r\n", at);
      if (next == std::string::npos) next = head.size();
      std::string line = head.substr(at, next - at);
      auto colon = line.find(':');
      if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        for (char &c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value[0] == ' ' || value[0] == '\t')) value.erase(value.begin());
        if (name == "content-length") content = static_cast<size_t>(std::strtoul(value.c_str(), nullptr, 10));
        req.headers[name] = value;
      }
      if (next == head.size()) break;
      at = next + 2;
    }
    while (rest.size() < content && rest.size() < (1 << 20)) {
      ssize_t n = ::recv(client, buf, sizeof buf, 0);
      if (n <= 0) break;
      rest.append(buf, buf + n);
    }
    if (rest.size() > content) rest.resize(content);
    req.body = rest;
    HttpResp resp = handler_(req);
    std::ostringstream msg;
    msg << "HTTP/1.1 " << resp.status << " OK\r\n";
    msg << "Content-Type: " << resp.type << "\r\n";
    msg << "Content-Length: " << resp.body.size() << "\r\n";
    msg << "Connection: close\r\n";
    for (const auto &h : resp.headers) msg << h.first << ": " << h.second << "\r\n";
    msg << "\r\n";
    msg << resp.body;
    std::string out = msg.str();
    size_t off = 0;
    while (off < out.size()) {
      ssize_t n = ::send(client, out.data() + off, out.size() - off, MSG_NOSIGNAL);
      if (n <= 0) break;
      off += static_cast<size_t>(n);
    }
    ::close(client);
  }

  std::function<HttpResp(const HttpReq &)> handler_;
  std::atomic<int> listen_fd_{-1};
  int port_ = 0;
  std::atomic<bool> stop_{false};
  std::thread accept_;
  std::mutex mu_;
  std::vector<std::thread> clients_;
};

bool Dpop(const HttpReq &req) {
  std::string auth = HeaderGet(req, "authorization");
  return auth.compare(0, 5, "DPoP ") == 0 && !HeaderGet(req, "dpop").empty();
}

std::string PolicyXml() {
  const char *ns = "xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\"";
  const char *xs = "http://www.w3.org/2001/XMLSchema#string";
  const char *action = "urn:oasis:names:tc:xacml:3.0:attribute-category:action";
  const char *resource = "urn:oasis:names:tc:xacml:3.0:attribute-category:resource";
  const char *subject = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject";
  const char *match = "urn:oasis:names:tc:xacml:1.0:function:string-equal";
  auto equals = [&](const char *category, const char *id, const char *value) {
    return std::string("<Match MatchId=\"") + match + "\"><AttributeValue DataType=\"" + xs + "\">" + value +
           "</AttributeValue><AttributeDesignator Category=\"" + category + "\" AttributeId=\"" + id + "\" DataType=\"" + xs +
           "\" MustBePresent=\"false\"/></Match>";
  };
  std::string read_order =
      std::string("<Rule RuleId=\"readOrder\" Effect=\"Permit\"><Target><AnyOf><AllOf>") +
      equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read") +
      equals(resource, "urn:sts:xacml:authzen:resource-type", "order") +
      "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:integer-greater-than\"><Apply "
      "FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-bag-size\"><AttributeDesignator Category=\"" +
      subject + "\" AttributeId=\"urn:example:acr\" DataType=\"" + xs +
      "\" MustBePresent=\"false\"/></Apply><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#integer\">0</AttributeValue></Apply></Condition></Rule>";
  std::string read_attr =
      std::string("<Rule RuleId=\"readAttributeProtected\" Effect=\"Permit\"><Target><AnyOf><AllOf>") +
      equals(action, "urn:oasis:names:tc:xacml:1.0:action:action-id", "read") +
      equals(resource, "urn:sts:xacml:authzen:resource-type", "attribute-protected") +
      "</AllOf></AnyOf></Target><Condition><Apply FunctionId=\"urn:oasis:names:tc:xacml:1.0:function:string-is-in\"><AttributeValue DataType=\"" +
      xs + "\">abc123</AttributeValue><AttributeDesignator Category=\"" + subject +
      "\" AttributeId=\"urn:sts:xacml:attribute:attr1\" DataType=\"" + xs +
      "\" MustBePresent=\"false\"/></Apply></Condition></Rule>";
  return std::string("<Policy ") + ns +
         " PolicyId=\"urn:example:pepdemo-orders\" Version=\"1.0\" RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable\"><Target/>" +
         read_order + read_attr + "<Rule RuleId=\"otherwise\" Effect=\"Deny\"/></Policy>";
}

std::string OrdersPolicy() {
  J doc = J::obj();
  doc.set("name", J::str("orders"));
  doc.set("policyId", J::str("urn:example:pepdemo-orders"));
  doc.set("kind", J::str("Policy"));
  doc.set("version", J::str("1.0"));
  doc.set("combiningAlgId", J::str("urn:oasis:names:tc:xacml:1.0:rule-combining-algorithm:first-applicable"));
  doc.set("isRoot", J::boolean(true));
  doc.set("description", J::str(""));
  doc.set("document", J::str(PolicyXml()));
  return iya::pep::Stringify(doc);
}

std::string PoliciesBody() {
  return std::string("{\"syncToken\":\"p1\",\"root\":\"orders\",\"policies\":[") + OrdersPolicy() + "],\"withheld\":[],\"note\":\"\"}";
}

std::string CatalogueBody() {
  return "{\"syncToken\":\"c1\",\"realm\":\"demo\",\"apiObject\":null,\"rows\":[{\"object\":\"subject\",\"property\":\"acr\","
         "\"attributeId\":\"urn:example:acr\"}],\"leftOut\":0,\"settings\":{\"enabled\":true,\"resolveSubjectTypes\":[\"user\"],"
         "\"batchEnabled\":true,\"maxEvaluations\":100,\"maxBodyBytes\":65536,\"returnReasons\":false,\"obligationsProfile\":false,"
         "\"tokenExchange\":false,\"tokenExchangeDetailTypes\":[],\"tokenExchangeTokenTypes\":[]},\"note\":\"\"}";
}

std::string PipBody(const std::string &value) {
  return std::string("<?xml version=\"1.0\" encoding=\"UTF-8\"?>") +
         "<PIPResponse xmlns=\"urn:sts:xacml:pip:1.0\"><Attributes xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" "
         "Category=\"urn:oasis:names:tc:xacml:1.0:subject-category:access-subject\"><Attribute AttributeId=\"urn:sts:xacml:attribute:attr1\" "
         "IncludeInResult=\"false\"><AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">" +
         value + "</AttributeValue></Attribute></Attributes></PIPResponse>";
}

HttpResp JsonResp(int status, const std::string &body, const std::vector<std::pair<std::string, std::string>> &extra = {}) {
  HttpResp resp;
  resp.status = status;
  resp.body = body;
  resp.headers = extra;
  return resp;
}

std::string JsonArray(const std::string &body, const std::string &key) {
  auto at = body.find("\"" + key + "\"");
  if (at == std::string::npos) return "[]";
  auto lb = body.find('[', at);
  if (lb == std::string::npos) return "[]";
  int depth = 0;
  for (size_t i = lb; i < body.size(); i++) {
    if (body[i] == '[') depth++;
    else if (body[i] == ']') {
      if (--depth == 0) return body.substr(lb, i - lb + 1);
    }
  }
  return "[]";
}

std::vector<std::string> Quoted(const std::string &array) {
  std::vector<std::string> out;
  for (size_t i = 0; i < array.size(); i++) {
    if (array[i] != '"') continue;
    size_t j = array.find('"', i + 1);
    if (j == std::string::npos) break;
    out.push_back(array.substr(i + 1, j - i - 1));
    i = j;
  }
  return out;
}

class Hub {
 public:
  ~Hub() {
    server.Stop();
    if (key) EVP_PKEY_free(key);
  }

  void Start() {
    key = Generate();
    if (!key) Fail("rsa");
    jwk = PublicJwk(key);
    server.Start([this](const HttpReq &req) { return Serve(req); });
    origin = server.origin();
  }

  std::string origin;
  std::atomic<int> polls{0};

  HttpResp Serve(const HttpReq &req) {
    if (req.method == "POST" && req.path == "/oauth2/token")
      return JsonResp(200, "{\"access_token\":\"tok-xacml:pep\",\"token_type\":\"DPoP\",\"expires_in\":300}");
    if (req.path == "/.well-known/ssf-configuration" || req.path == "/jwks" || req.path == "/ssf/stream" || req.path == "/ssf/verify" ||
        req.path.compare(0, 10, "/ssf/poll/") == 0)
      return Transmit(req);
    if (!Dpop(req)) return JsonResp(401, "{\"error\":\"invalid_token\"}");
    if (req.method == "POST" && req.path == "/xacml/pep/register")
      return JsonResp(201, std::string("{\"registered\":true,\"name\":\"") + kPep + "\",\"created\":true}");
    if (req.method == "POST" && req.path == "/xacml/pep/heartbeat")
      return JsonResp(200, std::string("{\"acknowledged\":true,\"name\":\"") + kPep + "\",\"syncToken\":\"p1\",\"current\":true,\"action\":\"\"}");
    if (req.method == "GET" && req.path == "/xacml/pep/policies") {
      if (HeaderGet(req, "if-none-match") == "\"p1\"" || HeaderGet(req, "if-none-match") == "p1") {
        HttpResp resp;
        resp.status = 304;
        resp.headers.push_back({"ETag", "\"p1\""});
        return resp;
      }
      return JsonResp(200, PoliciesBody(), {{"ETag", "\"p1\""}});
    }
    if (req.method == "GET" && req.path == "/xacml/pep/authzen-catalogue") {
      if (HeaderGet(req, "if-none-match") == "\"c1\"" || HeaderGet(req, "if-none-match") == "c1") {
        HttpResp resp;
        resp.status = 304;
        resp.headers.push_back({"ETag", "\"c1\""});
        return resp;
      }
      return JsonResp(200, CatalogueBody(), {{"ETag", "\"c1\""}});
    }
    if (req.method == "POST" && req.path == "/xacml/pip") {
      std::string value = req.body.find(">wsfed-caep-c-demo-user<") == std::string::npos ? "not-abc123" : "abc123";
      HttpResp resp;
      resp.status = 200;
      resp.type = "application/xml";
      resp.body = PipBody(value);
      return resp;
    }
    if (req.method == "POST" && req.path == "/admin-api/pep-audit")
      return JsonResp(200, "{\"acknowledged\":1,\"recorded\":1,\"duplicates\":0,\"ignored\":0,\"recording\":true}");
    return JsonResp(404, "{\"error\":\"not_found\"}");
  }

 private:
  HttpResp Transmit(const HttpReq &req) {
    if (req.path == "/.well-known/ssf-configuration") {
      return JsonResp(200, "{\"issuer\":\"" + origin + "\",\"jwks_uri\":\"" + origin + "/jwks\",\"configuration_endpoint\":\"" + origin +
                               "/ssf/stream\",\"verification_endpoint\":\"" + origin +
                               "/ssf/verify\",\"delivery_methods_supported\":[\"urn:ietf:rfc:8936\"]}");
    }
    if (req.path == "/jwks") return JsonResp(200, "{\"keys\":[" + jwk + "]}");
    if (req.path == "/ssf/stream" && req.method == "GET") return JsonResp(200, "[]");
    if (req.path == "/ssf/stream" && (req.method == "POST" || req.method == "PATCH")) {
      std::string events = JsonArray(req.body, "events_requested");
      int status = req.method == "POST" ? 201 : 200;
      return JsonResp(status, "{\"stream_id\":\"ssf-demo\",\"iss\":\"" + origin + "\",\"aud\":\"" + kAud +
                                  "\",\"delivery\":{\"method\":\"urn:ietf:rfc:8936\",\"endpoint_url\":\"" + origin +
                                  "/ssf/poll/ssf-demo\"},\"events_requested\":" + events + ",\"events_delivered\":" + events + "}");
    }
    if (req.path == "/ssf/verify" && req.method == "POST") {
      Enqueue();
      HttpResp resp;
      resp.status = 204;
      resp.body.clear();
      return resp;
    }
    if (req.path.compare(0, 10, "/ssf/poll/") == 0 && req.method == "POST") {
      HttpResp resp = JsonResp(200, Poll(req.body));
      polls++;
      return resp;
    }
    return JsonResp(404, "{\"error\":\"not_found\"}");
  }

  void Enqueue() {
    unsigned char buf[16];
    if (RAND_bytes(buf, sizeof buf) != 1) Fail("rand");
    static const char *hex = "0123456789abcdef";
    std::string jti(32, '0');
    for (int i = 0; i < 16; i++) {
      jti[static_cast<size_t>(i) * 2] = hex[buf[i] >> 4];
      jti[static_cast<size_t>(i) * 2 + 1] = hex[buf[i] & 15];
    }
    std::string header = "{\"alg\":\"RS256\",\"kid\":\"k1\",\"typ\":\"secevent+jwt\"}";
    std::string payload = "{\"iss\":\"" + origin + "\",\"aud\":\"" + std::string(kAud) + "\",\"jti\":\"" + jti + "\",\"iat\":" +
                          std::to_string(std::time(nullptr)) + ",\"events\":{\"" + kVerify + "\":{\"state\":\"1\"}}}";
    std::string token = Sign(header, payload);
    std::lock_guard<std::mutex> lock(mu);
    sets[jti] = token;
    order.push_back(jti);
  }

  std::string Poll(const std::string &body) {
    std::lock_guard<std::mutex> lock(mu);
    for (const auto &jti : Quoted(JsonArray(body, "ack"))) sets.erase(jti);
    std::string out = "{\"sets\":{";
    bool first = true;
    for (const auto &jti : order) {
      auto found = sets.find(jti);
      if (found == sets.end()) continue;
      if (!first) out.push_back(',');
      first = false;
      out += "\"" + jti + "\":\"" + found->second + "\"";
    }
    out += "},\"moreAvailable\":false}";
    return out;
  }

  std::string Sign(const std::string &header, const std::string &payload) {
    std::string input = B64Url(header) + "." + B64Url(payload);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, key) != 1) Fail("sign init");
    size_t siglen = 0;
    if (EVP_DigestSign(ctx, nullptr, &siglen, reinterpret_cast<const unsigned char *>(input.data()), input.size()) != 1) Fail("sign");
    std::vector<unsigned char> sig(siglen);
    if (EVP_DigestSign(ctx, sig.data(), &siglen, reinterpret_cast<const unsigned char *>(input.data()), input.size()) != 1) Fail("sign");
    EVP_MD_CTX_free(ctx);
    sig.resize(siglen);
    return input + "." + B64Url(sig.data(), sig.size());
  }

  static EVP_PKEY *Generate() {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0) {
      if (ctx) EVP_PKEY_CTX_free(ctx);
      return nullptr;
    }
    EVP_PKEY *made = nullptr;
    if (EVP_PKEY_generate(ctx, &made) <= 0) made = nullptr;
    EVP_PKEY_CTX_free(ctx);
    return made;
  }

  static std::string Bn(const BIGNUM *bn) {
    int len = BN_num_bytes(bn);
    std::vector<unsigned char> buf(static_cast<size_t>(len));
    BN_bn2bin(bn, buf.data());
    return iya::wsfed::b64url_encode(buf.data(), buf.size());
  }

  static std::string PublicJwk(EVP_PKEY *made) {
    BIGNUM *n = nullptr;
    BIGNUM *e = nullptr;
    if (EVP_PKEY_get_bn_param(made, OSSL_PKEY_PARAM_RSA_N, &n) != 1 || EVP_PKEY_get_bn_param(made, OSSL_PKEY_PARAM_RSA_E, &e) != 1) Fail("jwk");
    std::string out = std::string("{\"kty\":\"RSA\",\"n\":\"") + Bn(n) + "\",\"e\":\"" + Bn(e) + "\",\"kid\":\"k1\",\"alg\":\"RS256\",\"use\":\"sig\"}";
    BN_free(n);
    BN_free(e);
    return out;
  }

  Server server;
  EVP_PKEY *key = nullptr;
  std::string jwk;
  std::mutex mu;
  std::map<std::string, std::string> sets;
  std::vector<std::string> order;
};

std::string Pkcs8() {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  EVP_PKEY *pkey = nullptr;
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0 ||
      EVP_PKEY_keygen(ctx, &pkey) <= 0) {
    if (ctx) EVP_PKEY_CTX_free(ctx);
    Fail("ec");
  }
  EVP_PKEY_CTX_free(ctx);
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio || PEM_write_bio_PKCS8PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) Fail("pem");
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, data + len);
  BIO_free(bio);
  EVP_PKEY_free(pkey);
  return pem;
}

void WriteFile(const std::string &path, const std::string &body) {
  std::ofstream out(path, std::ios::binary);
  if (!out) Fail("write " + path);
  out << body;
}

int CountOf(const std::string &text, const std::string &needle) {
  int n = 0;
  size_t at = 0;
  while ((at = text.find(needle, at)) != std::string::npos) {
    n++;
    at += needle.size();
  }
  return n;
}

void Need(const std::string &html, const std::string &needle, const std::string &what) {
  if (html.find(needle) == std::string::npos) Fail(what + "\n" + Clip(html));
}

void NeedCount(const std::string &html, const char *key, const char *value) {
  Need(html, std::string("<th>") + key + "</th><td>" + value + "</td>", std::string(key) + " " + value);
}

bool WaitPolls(Hub &hub, int want) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  while (hub.polls.load() < want) {
    if (std::chrono::steady_clock::now() > deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  return true;
}

std::string random_id() {
  unsigned char raw[12];
  if (RAND_bytes(raw, sizeof raw) != 1) Fail("rand");
  return iya::wsfed::b64url_encode(raw, sizeof raw);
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
    char pattern[] = "/tmp/wsfed-demo-flow-XXXXXX";
    if (!mkdtemp(pattern)) Fail("mkdtemp");
    dir = pattern;
    WriteFile(dir + "/rp.key", rp.private_key_pem);
    WriteFile(dir + "/rp.crt", rp.certificate_pem);
    WriteFile(dir + "/pep.pem", Pkcs8());
    WriteFile(dir + "/idp.xml",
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

  RelyingParty party(const std::string &pdp) const {
    J cfg = J::obj();
    cfg.set("realm", J::str(kRealm));
    cfg.set("replyUrl", J::str(kReply));
    cfg.set("privateKey", J::str(dir + "/rp.key"));
    cfg.set("certificate", J::str(dir + "/rp.crt"));
    cfg.set("idpMetadata", J::str(dir + "/idp.xml"));
    J pep = J::obj();
    pep.set("name", J::str(kPep));
    pep.set("mode", J::str("local"));
    pep.set("assertionKey", J::str(dir + "/pep.pem"));
    pep.set("pdpUrl", J::str(pdp));
    pep.set("heartbeatIntervalMs", J::integer(3600000));
    pep.set("pollIntervalMs", J::integer(3600000));
    pep.set("fallbackPollMs", J::integer(3600000));
    pep.set("timeoutMs", J::integer(5000));
    pep.set("signals", J::boolean(true));
    cfg.set("pep", pep);
    return RelyingParty::Create(iya::pep::Stringify(cfg), dir);
  }

  std::string wresult(const std::string &user) const {
    std::string id = "_" + random_id();
    std::string now = iso_at(0);
    std::string later = iso_at(300000);
    std::string claims = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims";
    std::string assertion =
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"" + id + "\" Version=\"2.0\" IssueInstant=\"" + now +
        "\"><saml:Issuer>" + kIdp +
        "</saml:Issuer><saml:Subject><saml:NameID Format=\"urn:oasis:names:tc:SAML:2.0:nameid-format:persistent\">" + user +
        "</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData "
        "Recipient=\"" +
        kReply + "\" NotOnOrAfter=\"" + later + "\"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore=\"" + iso_at(-5000) +
        "\" NotOnOrAfter=\"" + later + "\"><saml:AudienceRestriction><saml:Audience>" + kRealm +
        "</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name=\"" + claims +
        "/nameidentifier\"><saml:AttributeValue>urn:uuid:" + user + "</saml:AttributeValue></saml:Attribute><saml:Attribute Name=\"" + claims +
        "/emailaddress\" FriendlyName=\"mail\"><saml:AttributeValue>" + user +
        "@example.com</saml:AttributeValue></saml:Attribute></saml:AttributeStatement><saml:AuthnStatement AuthnInstant=\"" + iso_at(-1000) +
        "\" SessionIndex=\"" + id +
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

std::string demo_sign_in(DemoApp &app, const Federation &fed, const std::string &user) {
  auto login = app.Handle("GET", "/login", {}, "");
  Expect(login.status == 302, "login redirects");
  std::string pending = cookie_of(login.headers, "wsfed_caep_c_pending");
  std::string wctx = query_get(header_of(login.headers, "location"), "wctx");
  Expect(!pending.empty() && !wctx.empty(), "login sets the pending cookie and wctx");
  auto reply = app.Handle("POST", "/wsfed",
                          {{"cookie", "wsfed_caep_c_pending=" + pending}, {"content-type", "application/x-www-form-urlencoded"}},
                          form(fed.wresult(user), wctx));
  Expect(reply.status == 303, "the reply signs in " + user + ": " + std::to_string(reply.status) + " " + Clip(reply.body));
  std::string sid = cookie_of(reply.headers, "wsfed_caep_c_sid");
  Expect(!sid.empty(), "the reply sets sid");
  return "wsfed_caep_c_sid=" + sid;
}

DemoApp::Handled Call(DemoApp &app, const std::string &method, const std::string &target, const std::string &cookie) {
  std::vector<std::pair<std::string, std::string>> headers;
  if (!cookie.empty()) headers.push_back({"cookie", cookie});
  return app.Handle(method, target, headers, "");
}

void Run() {
  Hub hub;
  hub.Start();
  Federation fed;
  RelyingParty made = fed.party(hub.origin);
  iya::pep::Pep *pep = made.pep();
  Expect(pep != nullptr, "the relying party has a pep");
  DemoApp app(std::move(made));

  auto signed_out_attr = Call(app, "GET", "/attribute-protected", "");
  auto signed_out_order = Call(app, "GET", "/orders/42", "");
  Expect(signed_out_attr.status == 401, "signed-out attribute " + std::to_string(signed_out_attr.status));
  Expect(signed_out_order.status == 401, "signed-out order " + std::to_string(signed_out_order.status));
  Need(signed_out_attr.body, "<h1>Sign in</h1>", "signed-out attribute page");
  Need(signed_out_attr.body, "Sign in to continue.", "signed-out attribute text");
  Need(signed_out_order.body, "<h1>Sign in</h1>", "signed-out order page");

  app.StartSignals(hub.origin, 3600000, "", "", "", false, pep);
  if (!WaitPolls(hub, 1)) Fail("the receiver did not poll");
  std::string allowed = demo_sign_in(app, fed, "wsfed-caep-c-demo-user");
  std::string denied = demo_sign_in(app, fed, "wsfed-demo-denied");

  auto home = Call(app, "GET", "/", allowed);
  Expect(home.status == 200, "allowed home " + std::to_string(home.status) + "\n" + Clip(home.body));
  Need(home.body, "role=\"tablist\"", "tablist");
  Need(home.body, "Identity", "identity tab");
  Need(home.body, "CAEP &amp; RISC events", "events tab");
  Need(home.body, "Policy enforcement", "policy tab");

  auto events = Call(app, "GET", "/?tab=events", allowed);
  Need(events.body, "Request verification event", "verify button");
  Expect(CountOf(events.body, "class=\"log-item\"") == 0, "log item before verify\n" + Clip(events.body));
  auto pep0 = Call(app, "GET", "/?tab=pep", allowed);
  NeedCount(pep0.body, "Decisions", "0");
  NeedCount(pep0.body, "Allowed", "0");
  NeedCount(pep0.body, "Denied", "0");
  Need(pep0.body, "id=\"pep-decisions\"", "decisions pane");
  Need(pep0.body, "id=\"pep-cached-policy\"", "cached policy pane");
  Need(pep0.body, "id=\"pep-the-pep\"", "the pep pane");
  Need(pep0.body, "id=\"pep-control-plane\"", "control plane pane");
  Need(pep0.body, "<th>Policies held</th><td>1</td>", "one policy\n" + Clip(pep0.body));

  auto posted = Call(app, "POST", "/signals/verify", allowed);
  Expect(posted.status == 303, "verify status " + std::to_string(posted.status) + "\n" + Clip(posted.body));
  std::string location = header_of(posted.headers, "location");
  Expect(location.find("verify=sent") != std::string::npos, "verify location " + location);
  auto after = Call(app, "GET", location, allowed);
  Expect(CountOf(after.body, "class=\"log-item\"") == 1, "one log item\n" + Clip(after.body));
  Need(after.body, kVerify, "verification event");

  auto attr = Call(app, "GET", "/attribute-protected", allowed);
  Expect(attr.status == 200, "allowed attribute " + std::to_string(attr.status) + "\n" + Clip(attr.body));
  Need(attr.body, "<h1>Allowed</h1>", "allowed attribute heading");
  Need(attr.body, "abc123", "attr1");
  auto order = Call(app, "GET", "/orders/42", allowed);
  Expect(order.status == 200, "allowed order " + std::to_string(order.status) + "\n" + Clip(order.body));
  Need(order.body, "<h1>Order 42</h1>", "allowed order heading");
  auto write = Call(app, "POST", "/orders/42", allowed);
  Expect(write.status == 403, "allowed write " + std::to_string(write.status) + "\n" + Clip(write.body));
  Need(write.body, "<h1>Not allowed</h1>", "allowed write heading");
  auto pep1 = Call(app, "GET", "/?tab=pep", allowed);
  NeedCount(pep1.body, "Decisions", "3");
  NeedCount(pep1.body, "Allowed", "2");
  NeedCount(pep1.body, "Denied", "1");

  auto denied_home = Call(app, "GET", "/", denied);
  Expect(denied_home.status == 200, "denied home");
  Need(denied_home.body, "Policy enforcement", "denied policy tab");
  auto pep_same = Call(app, "GET", "/?tab=pep", denied);
  NeedCount(pep_same.body, "Decisions", "3");
  NeedCount(pep_same.body, "Allowed", "2");
  NeedCount(pep_same.body, "Denied", "1");

  auto denied_attr = Call(app, "GET", "/attribute-protected", denied);
  Expect(denied_attr.status == 403, "denied attribute " + std::to_string(denied_attr.status) + "\n" + Clip(denied_attr.body));
  Need(denied_attr.body, "<h1>Not allowed</h1>", "denied attribute heading");
  auto denied_order = Call(app, "GET", "/orders/42", denied);
  Expect(denied_order.status == 200, "denied order read " + std::to_string(denied_order.status) + "\n" + Clip(denied_order.body));
  auto denied_write = Call(app, "POST", "/orders/42", denied);
  Expect(denied_write.status == 403, "denied order write " + std::to_string(denied_write.status) + "\n" + Clip(denied_write.body));
  auto pep2 = Call(app, "GET", "/?tab=pep", denied);
  NeedCount(pep2.body, "Decisions", "6");
  NeedCount(pep2.body, "Allowed", "3");
  NeedCount(pep2.body, "Denied", "3");
}

}  // namespace

int main() {
  try {
    Run();
  } catch (const std::exception &ex) {
    std::fprintf(stderr, "FAIL demo_flow_matches_the_policy: %s\n", ex.what());
    return 1;
  }
  std::printf("ok demo_flow_matches_the_policy\n");
  return 0;
}
