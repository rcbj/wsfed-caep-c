// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "iya/wsfed.hpp"
#include "demo.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failed = 0;

void expect(bool ok, const char *what) {
  if (ok) return;
  std::cerr << "FAIL " << what << "\n";
  g_failed++;
}

void expect_has(const std::string &text, const char *needle, const char *what) {
  expect(text.find(needle) != std::string::npos, what);
}

std::string pem_body(const std::string &pem) {
  std::string out;
  bool on = false;
  std::string line;
  for (char c : pem + "\n") {
    if (c == '\n') {
      if (line.find("-----BEGIN") != std::string::npos) on = true;
      else if (line.find("-----END") != std::string::npos) on = false;
      else if (on) out += line;
      line.clear();
    } else {
      line.push_back(c);
    }
  }
  return out;
}

std::string ec_pkcs8() {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0) {
    if (ctx) EVP_PKEY_CTX_free(ctx);
    return "";
  }
  EVP_PKEY *pkey = nullptr;
  if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
    EVP_PKEY_CTX_free(ctx);
    return "";
  }
  EVP_PKEY_CTX_free(ctx);
  BIO *bio = BIO_new(BIO_s_mem());
  if (!bio || PEM_write_bio_PKCS8PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    if (bio) BIO_free(bio);
    EVP_PKEY_free(pkey);
    return "";
  }
  char *data = nullptr;
  long len = BIO_get_mem_data(bio, &data);
  std::string pem(data, data && len > 0 ? static_cast<size_t>(len) : 0);
  BIO_free(bio);
  EVP_PKEY_free(pkey);
  return pem;
}

void write_file(const std::string &path, const std::string &body) {
  FILE *f = std::fopen(path.c_str(), "w");
  if (!f) {
    expect(false, path.c_str());
    return;
  }
  std::fwrite(body.data(), 1, body.size(), f);
  std::fclose(f);
}

std::string temp_dir() {
  char pattern[] = "/tmp/wsfedpepXXXXXX";
  if (!mkdtemp(pattern)) return "";
  return pattern;
}

const char *kEntity = "https://idp.test";
const char *kRealm = "https://rp.test/";
const char *kReply = "https://rp.test/wsfed";
const char *kName = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
const char *kNameId = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier";
const char *kMethod = "http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod";

std::string metadata_xml(const std::string &cert_pem) {
  return std::string(
             "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" "
             "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" "
             "xmlns:fed=\"http://docs.oasis-open.org/wsfed/federation/200706\" "
             "xmlns:wsa=\"http://www.w3.org/2005/08/addressing\" "
             "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" entityID=\"") +
         kEntity +
         "\">"
         "<md:RoleDescriptor xsi:type=\"fed:SecurityTokenServiceType\" "
         "protocolSupportEnumeration=\"http://docs.oasis-open.org/wsfed/federation/200706\">"
         "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>" +
         pem_body(cert_pem) +
         "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"
         "<fed:TokenTypesOffered><fed:TokenType Uri=\"urn:oasis:names:tc:SAML:2.0:assertion\"/></fed:TokenTypesOffered>"
         "<fed:PassiveRequestorEndpoint><wsa:EndpointReference><wsa:Address>https://idp.test/wsfed</wsa:Address>"
         "</wsa:EndpointReference></fed:PassiveRequestorEndpoint>"
         "</md:RoleDescriptor></md:EntityDescriptor>";
}

struct Fixture {
  std::string dir;
  iya::wsfed::KeyPairPem rp;
  std::string meta;
  explicit Fixture(const std::string &name) : dir(temp_dir()), rp(iya::wsfed::CreateSelfSignedKeyPair("rp", 30, 2048)) {
    meta = dir + "/" + name;
    write_file(meta, metadata_xml(rp.certificate_pem));
  }
  std::string base_json() const {
    return std::string("{\"realm\":\"") + kRealm + "\",\"replyUrl\":\"" + kReply + "\",\"privateKey\":\"" + dir +
           "/rp.key\",\"certificate\":\"" + dir + "/rp.crt\",\"idpMetadata\":\"" + meta + "\"}";
  }
  void save_rp() const {
    write_file(dir + "/rp.key", rp.private_key_pem);
    write_file(dir + "/rp.crt", rp.certificate_pem);
  }
};

iya::wsfed::RelyingParty::LoginResult login_named(const std::string &name_id) {
  iya::wsfed::RelyingParty::LoginResult login;
  login.name_id = name_id;
  return login;
}

void add_attr(iya::wsfed::RelyingParty::LoginResult &login, const std::string &name, const std::vector<std::string> &values,
              const std::string &friendly) {
  iya::wsfed::RelyingParty::Attribute attribute;
  attribute.name = name;
  attribute.values = values;
  attribute.friendly_name = friendly;
  login.attributes.push_back(std::move(attribute));
}

const iya::pep::J *prop(const iya::pep::Subject &subject, const char *key) { return subject.properties.find(key); }

void test_subject() {
  auto login = login_named("alice");
  add_attr(login, kName, {"alice"}, "");
  add_attr(login, kNameId, {"urn:uuid:alice"}, "");
  iya::pep::Subject subject = iya::wsfed::SubjectOfLogin(login);
  expect(subject.id == "alice", "subject id is the name claim");
  expect(subject.kind == "user", "subject kind is user");
  const iya::pep::J *identifier = prop(subject, "nameidentifier");
  expect(identifier && identifier->s == "urn:uuid:alice", "nameidentifier is a property");
  expect(subject.id != (identifier ? identifier->s : ""), "nameidentifier is not the id");

  auto empty = login_named("from-nameid");
  add_attr(empty, kName, {"", "  "}, "");
  expect(iya::wsfed::SubjectOfLogin(empty).id == "from-nameid", "an empty name claim falls through");

  auto rich = login_named("alice");
  rich.authn_context_class_ref = "urn:example:acr";
  rich.authn_instant_ms = 1700000000LL * 1000;
  add_attr(rich, "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", {"alice@example.com"}, "mail");
  add_attr(rich, "urn:oid:0.9.2342.19200300.100.1.1", {"dropped"}, "");
  add_attr(rich, "http://example.test/role", {"one", "", "two"}, "");
  add_attr(rich, "http://example.test/z-first", {"later"}, "shared");
  add_attr(rich, "http://example.test/a-first", {"earlier"}, "shared");
  add_attr(rich, kMethod, {"pwd", ""}, "");
  add_attr(rich, "http://example.test/acr", {"from-attribute"}, "");
  iya::pep::Subject built = iya::wsfed::SubjectOfLogin(rich);
  const iya::pep::J *mail = prop(built, "mail");
  expect(mail && mail->s == "alice@example.com", "friendly name mail");
  expect(prop(built, "emailaddress") == nullptr, "emailaddress segment is not used when a friendly name is");
  expect(prop(built, "urn:oid:0.9.2342.19200300.100.1.1") == nullptr, "an oid is dropped");
  const iya::pep::J *role = prop(built, "role");
  expect(role && role->type == iya::pep::JType::Array && role->a.size() == 2 && role->a[0].s == "one" && role->a[1].s == "two",
         "several values are an array");
  const iya::pep::J *shared = prop(built, "shared");
  expect(shared && shared->s == "earlier", "the first attribute keeps a shared friendly name");
  const iya::pep::J *acr = prop(built, "acr");
  expect(acr && acr->s == "urn:example:acr", "acr overwrites the attribute");
  const iya::pep::J *amr = prop(built, "amr");
  expect(amr && amr->type == iya::pep::JType::Array && amr->a.size() == 1 && amr->a[0].s == "pwd", "amr is an array");
  const iya::pep::J *auth_time = prop(built, "auth_time");
  expect(auth_time && auth_time->i == 1700000000, "auth_time is epoch seconds");

  auto one = login_named("alice");
  add_attr(one, kMethod, {"pwd"}, "");
  // Kept in a local: prop points into the subject, and a temporary subject
  // would be gone before the pointer is read.
  iya::pep::Subject one_subject = iya::wsfed::SubjectOfLogin(one);
  const iya::pep::J *single = prop(one_subject, "amr");
  expect(single && single->type == iya::pep::JType::Array && single->a.size() == 1, "a single method is still an array");
}

void test_no_section_and_session() {
  Fixture fixture("idp.xml");
  fixture.save_rp();
  auto party = iya::wsfed::RelyingParty::Create(fixture.base_json(), fixture.dir);
  iya::pep::Decision missing = party.Decide(login_named("alice"), iya::pep::Access::Of("read", "order", "42"));
  expect(missing.kind == iya::pep::DecisionKind::Unavailable, "no pep section is unavailable");
  expect(missing.HttpStatus() == 403, "unavailable is 403");
  expect_has(missing.why, "no pep section is configured", "unavailable names the missing section");

  iya::wsfed::SignalsReceiver::Options options;
  iya::wsfed::SignalsReceiver receiver("http://127.0.0.1:9", [](const std::vector<std::string> &, const iya::wsfed::SignalEvent &) {},
                                       options);
  auto tracked = login_named("alice");
  receiver.Track("local", "alice", "", "", "", "");
  auto ended_login = login_named("alice");
  ended_login.session_not_on_or_after_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count() - 5000;
  iya::pep::Decision ended = party.DecideSession(receiver, "local", ended_login, iya::pep::Access::Of("read", "order", "42"));
  expect(ended.kind == iya::pep::DecisionKind::Deny && ended.HttpStatus() == 403, "an ended session is denied");
  expect_has(ended.why, "session has ended", "ended session says so");
  iya::pep::Decision untracked = party.DecideSession(receiver, "other", tracked, iya::pep::Access::Of("read", "order", "42"));
  expect(untracked.kind == iya::pep::DecisionKind::Deny, "an untracked session is denied");
  expect_has(untracked.why, "no signed-in session", "untracked session says so");
  expect(receiver.IsTracked("local"), "the ended session stays tracked");
}

void test_config_refusals(const Fixture &fixture) {
  bool object = false;
  try {
    std::string json = fixture.base_json();
    json.insert(json.size() - 1, ",\"pep\":\"local\"");
    auto party = iya::wsfed::RelyingParty::Create(json, fixture.dir);
    (void)party;
  } catch (const iya::wsfed::failure &err) {
    object = std::string(err.what()).find("pep must be an object") != std::string::npos;
  }
  expect(object, "pep must be an object");

  write_file(fixture.dir + "/same.pem", fixture.rp.private_key_pem);
  bool same = false;
  try {
    std::string json = fixture.base_json();
    json.insert(json.size() - 1, std::string(",\"pep\":{\"name\":\"pep-demo\",\"assertionKey\":\"") + fixture.dir +
                                      "/same.pem\",\"timeoutMs\":100,\"pollIntervalMs\":60000,\"fallbackPollMs\":60000,"
                                      "\"heartbeatIntervalMs\":60000}");
    auto party = iya::wsfed::RelyingParty::Create(json, fixture.dir);
    (void)party;
  } catch (const iya::wsfed::failure &err) {
    same = std::string(err.what()).find("pep.assertionKey is the relying party's privateKey") != std::string::npos;
  }
  expect(same, "the pep key must differ from the relying party key");
}

void test_defaults(const Fixture &fixture) {
  std::string key = ec_pkcs8();
  expect(!key.empty(), "an EC pep key");
  write_file(fixture.dir + "/pep.pem", key);
  write_file(fixture.dir + "/idp-ca.pem", fixture.rp.certificate_pem);
  std::string json = std::string("{\"realm\":\"") + kRealm + "\",\"replyUrl\":\"" + kReply + "\",\"privateKey\":\"" + fixture.dir +
                     "/rp.key\",\"certificate\":\"" + fixture.dir + "/rp.crt\",\"idpMetadata\":\"" + fixture.meta +
                     "\",\"idpCa\":\"" + fixture.dir +
                     "/idp-ca.pem\",\"pep\":{\"name\":\"pep-demo\",\"assertionKey\":\"" + fixture.dir +
                     "/pep.pem\",\"timeoutMs\":100,\"pollIntervalMs\":60000,\"fallbackPollMs\":60000,"
                     "\"heartbeatIntervalMs\":60000}}";
  auto party = iya::wsfed::RelyingParty::Create(json, fixture.dir);
  iya::pep::Pep *pep = party.pep();
  expect(pep != nullptr, "a section starts a pep");
  if (!pep) return;
  const iya::pep::PepConfig &section = pep->Config();
  expect(section.mode == iya::pep::Mode::Local, "a section without a mode is local");
  expect(section.pdp_url == kEntity, "pdpUrl defaults to the entityID");
  expect(section.application == kRealm, "application defaults to the realm");
  expect(section.assertion_key.size() >= 7 && section.assertion_key.compare(section.assertion_key.size() - 7, 7, "pep.pem") == 0,
         "assertionKey is the pep key path");
  expect(section.tls_ca.find("BEGIN") != std::string::npos, "tlsCa follows idpCa");
  expect(section.signals, "signals follows the library");
  expect(pep->GetStatus().running, "the pep is running");
  pep->Stop();
}

void test_receiver_refuses_its_own_key(const Fixture &fixture) {
  std::string key = ec_pkcs8();
  write_file(fixture.dir + "/shared.pem", key);
  std::string json = fixture.base_json();
  json.insert(json.size() - 1, std::string(",\"pep\":{\"name\":\"pep-demo\",\"mode\":\"central\",\"assertionKey\":\"") + fixture.dir +
                                    "/shared.pem\",\"pdpUrl\":\"http://127.0.0.1:9\",\"timeoutMs\":100,\"pollIntervalMs\":60000,"
                                    "\"fallbackPollMs\":60000,\"heartbeatIntervalMs\":60000}");
  auto party = iya::wsfed::RelyingParty::Create(json, fixture.dir);
  bool refused = false;
  try {
    iya::wsfed::SignalsReceiver::Options options;
    options.tls_key = key;
    options.tls_cert = fixture.rp.certificate_pem;
    options.pep = party.pep();
    iya::wsfed::SignalsReceiver receiver("http://127.0.0.1:9",
                                         [](const std::vector<std::string> &, const iya::wsfed::SignalEvent &) {}, options);
    (void)receiver;
  } catch (const iya::wsfed::failure &err) {
    refused = std::string(err.what()).find("the receiver's TLS client key is pep.assertionKey") != std::string::npos;
  }
  expect(refused, "the receiver refuses a TLS client key that is the pep key");
  expect(party.pep() && party.pep()->Config().mode == iya::pep::Mode::Central, "the section's mode is central");
  if (party.pep()) party.pep()->Stop();
}

const char *kReadOnly =
    "<Policy xmlns=\"urn:oasis:names:tc:xacml:3.0:core:schema:wd-17\" PolicyId=\"orders\" Version=\"1.0\" "
    "RuleCombiningAlgId=\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\">"
    "<Target/><Rule RuleId=\"read\" Effect=\"Permit\"><Target><AnyOf><AllOf>"
    "<Match MatchId=\"urn:oasis:names:tc:xacml:1.0:function:string-equal\">"
    "<AttributeValue DataType=\"http://www.w3.org/2001/XMLSchema#string\">read</AttributeValue>"
    "<AttributeDesignator Category=\"urn:oasis:names:tc:xacml:3.0:attribute-category:action\" "
    "AttributeId=\"urn:oasis:names:tc:xacml:1.0:action:action-id\" "
    "DataType=\"http://www.w3.org/2001/XMLSchema#string\" MustBePresent=\"false\"/>"
    "</Match></AllOf></AnyOf></Target></Rule></Policy>";

std::string json_escape(const std::string &text) {
  std::string out;
  for (char c : text) {
    if (c == '\\' || c == '"') {
      out.push_back('\\');
      out.push_back(c);
    } else {
      out.push_back(c);
    }
  }
  return out;
}

void test_local_mode(const Fixture &fixture) {
  std::atomic<bool> policies_up{false};
  std::atomic<int> policies{0};
  std::atomic<int> evaluations{0};
  int port = 0;
  iya::wsfed::HttpServer server(
      [&](const std::string &method, const std::string &target, const std::vector<std::pair<std::string, std::string>> &headers,
          const std::string &) {
        iya::wsfed::HttpResponse response;
        response.headers.push_back({"content-type", "application/json"});
        std::string path = target;
        auto query = path.find('?');
        if (query != std::string::npos) path = path.substr(0, query);
        std::string auth;
        for (const auto &header : headers) {
          if (header.first == "authorization") auth = header.second;
        }
        auto send = [&](int status, const std::string &body) {
          response.status = status;
          response.body = body;
        };
        if (path != "/oauth2/token" && auth.compare(0, 5, "DPoP ") != 0) {
          send(401, "{\"error\":\"invalid_token\"}");
          return response;
        }
        if (method == "POST" && path == "/oauth2/token") {
          send(200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
          return response;
        }
        if (method == "POST" && path == "/xacml/pep/register") {
          send(201, "{\"registered\":true}");
          return response;
        }
        if (method == "POST" && path == "/xacml/pep/heartbeat") {
          send(200, "{\"acknowledged\":true,\"current\":true}");
          return response;
        }
        if (method == "GET" && path == "/xacml/pep/authzen-catalogue") {
          send(200,
               "{\"syncToken\":\"c1\",\"rows\":[{\"object\":\"subject\",\"property\":\"acr\",\"attributeId\":\"urn:example:acr\"}],"
               "\"settings\":{\"obligationsProfile\":false}}");
          return response;
        }
        if (method == "GET" && path == "/xacml/pep/policies") {
          policies.fetch_add(1);
          if (!policies_up.load()) {
            send(503, "{\"error\":\"server_error\",\"error_description\":\"not now\"}");
            return response;
          }
          send(200, std::string("{\"syncToken\":\"p1\",\"root\":\"orders\",\"policies\":[{\"name\":\"orders\",\"policyId\":\"orders\","
                                "\"kind\":\"Policy\",\"version\":\"1.0\",\"isRoot\":true,\"description\":\"\","
                                "\"combiningAlgId\":\"urn:oasis:names:tc:xacml:3.0:rule-combining-algorithm:deny-unless-permit\","
                                "\"document\":\"") +
                        json_escape(kReadOnly) + "\"}],\"withheld\":[],\"note\":\"\"}");
          return response;
        }
        if (method == "POST" && path == "/admin-api/pep-audit") {
          send(200, "{\"acknowledged\":0}");
          return response;
        }
        if (method == "POST" && path == "/access/v1/evaluation") {
          evaluations.fetch_add(1);
          send(200, "{\"decision\":true}");
          return response;
        }
        send(404, "{\"error\":\"not_found\"}");
        return response;
      },
      &port);
  expect(port > 0 && port != 3000 && port != 8081 && (port < 18481 || port > 18495), "the stub binds an ephemeral port");
  std::string key = ec_pkcs8();
  write_file(fixture.dir + "/local.pem", key);
  std::string json = fixture.base_json();
  json.insert(1, "\"signals\":false,");
  json.insert(json.size() - 1, std::string(",\"pep\":{\"name\":\"pep-demo\",\"mode\":\"local\",\"signals\":false,\"pollIntervalMs\":1000,"
                                            "\"heartbeatIntervalMs\":60000,\"assertionKey\":\"") +
                                    fixture.dir + "/local.pem\",\"pdpUrl\":\"http://127.0.0.1:" + std::to_string(port) + "\"}");
  auto party = iya::wsfed::RelyingParty::Create(json, fixture.dir);
  iya::pep::Decision closed = party.Decide(login_named("alice"), iya::pep::Access::Of("read", "order", "42"));
  expect(closed.kind == iya::pep::DecisionKind::Unavailable, "local mode fails closed before a policy is held");
  policies_up.store(true);
  bool held = false;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
  while (std::chrono::steady_clock::now() < deadline) {
    if (party.pep() && party.pep()->GetStatus().holds_policy) {
      held = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  expect(held, "the local pep holds the policy");
  iya::pep::Decision read = party.Decide(login_named("alice"), iya::pep::Access::Of("read", "order", "42"));
  iya::pep::Decision write = party.Decide(login_named("alice"), iya::pep::Access::Of("write", "order", "42"));
  expect(read.IsPermit() && read.HttpStatus() == 200, "read is a permit");
  expect(write.kind == iya::pep::DecisionKind::Deny && write.HttpStatus() == 403, "write is a deny");
  expect(evaluations.load() == 0, "local mode does not call the evaluation endpoint");
  expect(policies.load() > 0, "the pep pulled the policy");
  if (party.pep()) party.pep()->Stop();
  server.Close();
}


// oidc-caep-risc's live run (#46): a stream made while the PEP was central (no
// event asked for) was found and reused by the local PEP's receiver, so
// iya-sts never sent it pep-policies-changed. A reused stream now gets the
// missing types PATCHed in, and the PEP reports the stream `requested`, or
// `excluded` when the transmitter will not.
void test_reused_stream_gets_the_policy_event(const Fixture &fixture) {
  const std::string caep = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
  std::mutex mu;
  std::vector<std::string> events = {caep};
  std::vector<std::string> patches;
  bool refuse_patch = false;
  int created = 0;
  int port = 0;
  auto stream_json = [&](bool with_delivery) {
    std::string base = "http://127.0.0.1:" + std::to_string(port);
    std::string list;
    for (const auto &event : events) list += (list.empty() ? "\"" : ",\"") + event + "\"";
    std::string out = "{\"stream_id\":\"old\",\"iss\":\"" + base + "\",\"aud\":\"my-app\",";
    if (with_delivery) {
      out += "\"delivery\":{\"method\":\"urn:ietf:rfc:8936\",\"endpoint_url\":\"" + base + "/ssf/poll/old\"},";
    }
    return out + "\"events_requested\":[" + list + "],\"events_delivered\":[" + list + "]}";
  };
  iya::wsfed::HttpServer server(
      [&](const std::string &method, const std::string &target, const std::vector<std::pair<std::string, std::string>> &,
          const std::string &body) {
        iya::wsfed::HttpResponse response;
        response.headers.push_back({"content-type", "application/json"});
        std::string path = target.substr(0, target.find('?'));
        std::string base = "http://127.0.0.1:" + std::to_string(port);
        auto send = [&](int status, const std::string &text) {
          response.status = status;
          response.body = text;
        };
        std::lock_guard<std::mutex> lock(mu);
        if (path == "/.well-known/ssf-configuration") {
          send(200, "{\"issuer\":\"" + base + "\",\"jwks_uri\":\"" + base + "/jwks\",\"configuration_endpoint\":\"" + base +
                        "/ssf/stream\",\"delivery_methods_supported\":[\"urn:ietf:rfc:8936\"]}");
        } else if (path == "/jwks") {
          send(200, "{\"keys\":[]}");
        } else if (path == "/ssf/stream" && method == "GET") {
          send(200, "[" + stream_json(true) + "]");
        } else if (path == "/ssf/stream" && method == "PATCH") {
          patches.push_back(body);
          if (refuse_patch) {
            send(405, "{\"err\":\"method_not_allowed\"}");
          } else {
            iya::pep::J parsed = iya::pep::Parse(body);
            const iya::pep::J *asked = parsed.find("events_requested");
            if (asked && asked->type == iya::pep::JType::Array) {
              events.clear();
              for (const auto &item : asked->a) events.push_back(item.s);
            }
            // An answer without delivery: the receiver keeps the one it listed.
            send(200, stream_json(false));
          }
        } else if (path == "/ssf/stream" && method == "POST") {
          created++;
          send(500, "{\"err\":\"not expected\"}");
        } else if (path.compare(0, 10, "/ssf/poll/") == 0) {
          send(200, "{\"sets\":{},\"moreAvailable\":false}");
        } else if (path == "/oauth2/token") {
          send(200, "{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
        } else if (path == "/xacml/pep/register") {
          send(201, "{\"registered\":true}");
        } else if (path == "/xacml/pep/heartbeat") {
          send(200, "{\"acknowledged\":true,\"current\":true}");
        } else if (path == "/xacml/pep/authzen-catalogue") {
          send(200, "{\"syncToken\":\"c1\",\"rows\":[],\"settings\":{\"obligationsProfile\":false}}");
        } else if (path == "/xacml/pep/policies") {
          send(503, "{\"error\":\"server_error\"}");
        } else if (path == "/admin-api/pep-audit") {
          send(200, "{\"acknowledged\":0}");
        } else {
          send(404, "{\"error\":\"not_found\"}");
        }
        return response;
      },
      &port);
  std::string key = ec_pkcs8();
  write_file(fixture.dir + "/reuse.pem", key);
  std::string json = fixture.base_json();
  json.insert(1, "\"signals\":false,");
  // The section's signals false makes the PEP start out reporting none: a
  // requested stream can only come from the receiver.
  json.insert(json.size() - 1, std::string(",\"pep\":{\"name\":\"pep-reuse\",\"mode\":\"local\",\"signals\":false,"
                                            "\"pollIntervalMs\":60000,\"heartbeatIntervalMs\":60000,\"assertionKey\":\"") +
                                    fixture.dir + "/reuse.pem\",\"pdpUrl\":\"http://127.0.0.1:" + std::to_string(port) + "\"}");
  auto party = iya::wsfed::RelyingParty::Create(json, fixture.dir);
  expect(party.pep() != nullptr, "the reuse test has a pep");
  if (!party.pep()) {
    server.Close();
    return;
  }
  std::vector<std::string> errors;
  std::vector<std::string> infos;
  std::mutex log_mu;
  auto receiver_for = [&]() {
    iya::wsfed::SignalsReceiver::Options options;
    options.poll_interval_ms = 60000;
    options.add_subjects = false;
    options.pep = party.pep();
    options.log = [&](const std::string &level, const std::string &message) {
      std::lock_guard<std::mutex> lock(log_mu);
      (level == "error" ? errors : infos).push_back(message);
    };
    return std::make_unique<iya::wsfed::SignalsReceiver>(
        "http://127.0.0.1:" + std::to_string(port), [](const std::vector<std::string> &, const iya::wsfed::SignalEvent &) {},
        options);
  };
  auto patch_count = [&]() {
    std::lock_guard<std::mutex> lock(mu);
    return patches.size();
  };
  auto receiver = receiver_for();
  receiver->Start();
  {
    std::lock_guard<std::mutex> lock(mu);
    expect(created == 0, "the stream was reused, not made again");
    expect(patches.size() == 1, "one PATCH adds the missing event types");
    if (!patches.empty()) {
      expect_has(patches[0], "\"stream_id\":\"old\"", "the PATCH names the stream");
      expect_has(patches[0], caep.c_str(), "what the stream asked for before is kept");
      expect_has(patches[0], iya::pep::kPoliciesChangedEvent, "the policy event is added");
    }
  }
  expect(receiver->StreamId() == "old", "the reused stream is the one polled");
  expect(party.pep()->GetStatus().event_stream == iya::pep::EventStream::Requested,
         "the PEP reports the stream requested once the PATCH is accepted");
  {
    std::lock_guard<std::mutex> lock(log_mu);
    expect(errors.empty(), "an accepted PATCH logs no error");
    bool kept = false;
    for (const auto &line : infos) {
      if (line.find("/ssf/poll/old") != std::string::npos) kept = true;
    }
    expect(kept, "the delivery the listing gave is kept when the PATCH answer has none");
  }
  receiver->Stop();
  receiver.reset();

  // Nothing missing: no PATCH.
  receiver = receiver_for();
  receiver->Start();
  receiver->Stop();
  receiver.reset();
  expect(patch_count() == 1, "a stream that already carries the event is left alone");

  // A transmitter that refuses: the receiver still starts, says so, and the
  // PEP reports the event excluded.
  {
    std::lock_guard<std::mutex> lock(mu);
    events = {caep};
    refuse_patch = true;
  }
  receiver = receiver_for();
  bool started = true;
  try {
    receiver->Start();
  } catch (const std::exception &) {
    started = false;
  }
  expect(started, "a refused PATCH does not stop the receiver starting");
  expect(patch_count() == 2, "the refused PATCH was sent");
  {
    std::lock_guard<std::mutex> lock(log_mu);
    bool said = false;
    for (const auto &line : errors) {
      if (line.find("answered 405") != std::string::npos) said = true;
    }
    expect(said, "the refusal goes to the log as an error");
  }
  expect(party.pep()->GetStatus().event_stream == iya::pep::EventStream::Excluded,
         "running, and the stream does not carry the event: excluded");
  receiver->Stop();
  expect(party.pep()->GetStatus().event_stream == iya::pep::EventStream::Down, "a stopped receiver hears nothing");
  receiver.reset();
  party.pep()->Stop();
  server.Close();
}

// The demo's PEP status is for a signed-in browser only, as the Rust demo has
// it: 401 to anyone else.
void test_pep_status_needs_a_sign_in(const Fixture &fixture) {
  std::string key = ec_pkcs8();
  write_file(fixture.dir + "/status.pem", key);
  std::string json = fixture.base_json();
  json.insert(1, "\"signals\":false,");
  json.insert(json.size() - 1, std::string(",\"pep\":{\"name\":\"pep-status\",\"mode\":\"central\",\"assertionKey\":\"") + fixture.dir +
                                    "/status.pem\",\"pdpUrl\":\"http://127.0.0.1:9\",\"timeoutMs\":100,\"pollIntervalMs\":60000,"
                                    "\"fallbackPollMs\":60000,\"heartbeatIntervalMs\":60000}");
  iya::wsfed::DemoApp app(iya::wsfed::RelyingParty::Create(json, fixture.dir));
  auto anonymous = app.Handle("GET", "/pep-status", {}, "");
  expect(anonymous.status == 401, "/pep-status is 401 without a sign-in");
  expect(anonymous.body.find("assertion") == std::string::npos && anonymous.body.find("{") == std::string::npos,
         "a 401 carries no status");
  auto forged = app.Handle("GET", "/pep-status", {{"cookie", "wsfed_caep_c_sid=not-a-session"}}, "");
  expect(forged.status == 401, "/pep-status is 401 for a cookie that names no session");
  app.Close();
}

}  // namespace

int main() {
  test_subject();
  Fixture fixture("meta.xml");
  fixture.save_rp();
  test_no_section_and_session();
  test_config_refusals(fixture);
  test_defaults(fixture);
  test_receiver_refuses_its_own_key(fixture);
  test_local_mode(fixture);
  test_reused_stream_gets_the_policy_event(fixture);
  test_pep_status_needs_a_sign_in(fixture);
  if (g_failed) {
    std::cerr << g_failed << " pep check(s) failed\n";
    return 1;
  }
  std::cout << "pep checks passed\n";
  return 0;
}
