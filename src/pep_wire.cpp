// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#include "detail.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <optional>

namespace iya::wsfed {
namespace {

const char *kNameClaim = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name";
const char *kMethodClaim = "http://schemas.microsoft.com/ws/2008/06/identity/claims/authenticationmethod";

bool segment_ok(const std::string &text) {
  if (text.empty() || text.size() > 64) return false;
  for (unsigned char c : text) {
    if (std::isalnum(c) || c == '_' || c == '$' || c == '@' || c == ':' || c == '-') continue;
    return false;
  }
  return true;
}

std::string last_segment(const std::string &name) {
  auto slash = name.rfind('/');
  if (slash == std::string::npos) return name;
  return name.substr(slash + 1);
}

void json_set(Json &obj, const std::string &key, Json value) {
  for (auto &kv : obj.obj) {
    if (kv.first == key) {
      kv.second = std::move(value);
      return;
    }
  }
  obj.obj.emplace_back(key, std::move(value));
}

iya::pep::J pep_value(const std::vector<std::string> &values) {
  std::vector<std::string> kept;
  for (const auto &value : values) {
    if (!value.empty()) kept.push_back(value);
  }
  if (kept.size() == 1) return iya::pep::J::str(kept[0]);
  iya::pep::J list = iya::pep::J::arr();
  for (const auto &value : kept) list.a.push_back(iya::pep::J::str(value));
  return list;
}

}  // namespace

iya::pep::Subject SubjectOfLogin(const RelyingParty::LoginResult &login) {
  iya::pep::J properties = iya::pep::J::obj();
  std::vector<const RelyingParty::Attribute *> ordered;
  for (const auto &attribute : login.attributes) ordered.push_back(&attribute);
  std::sort(ordered.begin(), ordered.end(), [](const RelyingParty::Attribute *a, const RelyingParty::Attribute *b) {
    return a->name < b->name;
  });
  for (const auto *attribute : ordered) {
    std::string key;
    if (segment_ok(attribute->friendly_name)) key = attribute->friendly_name;
    else {
      std::string last = last_segment(attribute->name);
      if (segment_ok(last)) key = last;
    }
    if (key.empty() || properties.has(key)) continue;
    bool any = false;
    for (const auto &value : attribute->values) {
      if (!value.empty()) any = true;
    }
    if (!any) continue;
    properties.set(key, pep_value(attribute->values));
  }
  if (login.authn_context_class_ref && !login.authn_context_class_ref->empty()) {
    properties.set("acr", iya::pep::J::str(*login.authn_context_class_ref));
  }
  std::vector<std::string> methods;
  for (const auto &attribute : login.attributes) {
    if (attribute.name != kMethodClaim) continue;
    for (const auto &value : attribute.values) {
      if (!value.empty()) methods.push_back(value);
    }
  }
  if (!methods.empty()) {
    iya::pep::J amr = iya::pep::J::arr();
    for (const auto &value : methods) amr.a.push_back(iya::pep::J::str(value));
    properties.set("amr", std::move(amr));
  }
  properties.set("auth_time", iya::pep::J::integer(login.authn_instant_ms / 1000));
  std::string identifier;
  for (const auto &attribute : login.attributes) {
    if (attribute.name != kNameClaim) continue;
    for (const auto &value : attribute.values) {
      std::string trimmed = trim_copy(value);
      if (!trimmed.empty()) {
        identifier = trimmed;
        break;
      }
    }
    if (!identifier.empty()) break;
  }
  if (identifier.empty()) identifier = login.name_id;
  return iya::pep::Subject::User(identifier, std::move(properties));
}

bool pep_wants_events(const iya::pep::Pep &pep) {
  const iya::pep::PepConfig &config = pep.Config();
  return config.mode == iya::pep::Mode::Local || config.permit_cache_ms > 0;
}

std::shared_ptr<iya::pep::Pep> open_pep(FullConfig &config, const std::string &issuer) {
  if (!config.has_pep) return nullptr;
  Json section = config.pep_section;
  if (!section.has("signals")) {
    json_set(section, "signals", obj_bool(!config.view.signals_set));
  }
  if (!section.has("tlsCa") && config.view.idp_ca.find("-----BEGIN") != std::string::npos) {
    json_set(section, "tlsCa", obj_string(config.view.idp_ca));
  }
  try {
    iya::pep::J body = iya::pep::Parse(json_dump(section));
    iya::pep::PepConfig pep_config = iya::pep::PepConfig::FromJson(body, issuer, config.view.realm);
    auto pep = std::make_shared<iya::pep::Pep>(iya::pep::Pep::Create(std::move(pep_config)));
    if (!config.private_key_pem.empty()) {
      std::optional<std::string> mine = iya::pep::PemThumbprint(config.private_key_pem);
      std::string theirs = pep->KeyThumbprint();
      if (mine && !mine->empty() && !theirs.empty() && *mine == theirs) {
        fail("config",
             "pep.assertionKey is the relying party's privateKey (its signing and decryption key); the PEP needs a key of its own");
      }
    }
    pep->Start();
    return pep;
  } catch (const failure &) {
    throw;
  } catch (const iya::pep::PepError &ex) {
    fail("config", ex.message.empty() ? std::string(ex.what()) : ex.message);
  } catch (const std::exception &ex) {
    fail("config", ex.what());
  }
}

iya::pep::Decision decide_login(iya::pep::Pep *pep, const RelyingParty::LoginResult &login, const iya::pep::Access &access,
                                const SignalsReceiver *receiver, const std::string &local_id) {
  try {
    if (receiver) {
      if (login.session_not_on_or_after_ms && *login.session_not_on_or_after_ms <= now_ms()) {
        return iya::pep::Decision::Deny("the identity provider's session has ended");
      }
      if (local_id.empty() || !receiver->IsTracked(local_id)) {
        return iya::pep::Decision::Deny("no signed-in session");
      }
    }
    if (!pep) return iya::pep::Decision::Unavailable("no pep section is configured");
    return pep->Decide(SubjectOfLogin(login), access);
  } catch (const std::exception &ex) {
    return iya::pep::Decision::Unavailable(ex.what());
  } catch (...) {
    return iya::pep::Decision::Unavailable("the PEP could not decide");
  }
}

Json pep_status_object(iya::pep::Pep *pep) {
  Json out;
  if (!pep) return out;
  try {
    iya::pep::Status status = pep->GetStatus();
    out.type = Json::Object;
    auto text = [&](const char *key, const std::string &value) { out.obj.emplace_back(key, obj_string(value)); };
    auto flag = [&](const char *key, bool value) { out.obj.emplace_back(key, obj_bool(value)); };
    auto count = [&](const char *key, uint64_t value) {
      out.obj.emplace_back(key, obj_number(static_cast<long long>(value)));
    };
    // A time is whole milliseconds, or null until the thing has happened.
    auto ms = [&](const char *key, const std::optional<std::chrono::milliseconds> &value) {
      out.obj.emplace_back(key, value ? obj_number(static_cast<long long>(value->count())) : Json());
    };
    text("name", status.name);
    text("mode", iya::pep::ModeName(status.mode));
    text("application", status.application);
    flag("registered", status.registered);
    flag("running", status.running);
    flag("holdsPolicy", status.holds_policy);
    count("policyCount", status.policy_count);
    text("syncToken", status.sync_token);
    count("decisions", status.decisions);
    count("allowed", status.allowed);
    count("refused", status.refused);
    count("unavailable", status.unavailable);
    count("undischargeable", status.undischargeable);
    count("recordsQueued", status.records_queued);
    text("keyThumbprint", status.key_thumbprint);
    text("lastError", status.last_error);
    text("pdpUrl", status.pdp_url);
    count("protocolVersion", status.protocol_version);
    text("eventStream", iya::pep::EventStreamName(status.event_stream));
    ms("uptime", status.uptime);
    ms("sincePolicyUpdate", status.since_policy_update);
    ms("sinceLastPull", status.since_last_pull);
    ms("untilNextPull", status.until_next_pull);
    ms("sinceLastHeartbeat", status.since_last_heartbeat);
    ms("untilNextHeartbeat", status.until_next_heartbeat);
    ms("sinceLastEvent", status.since_last_event);
    text("catalogueToken", status.catalogue_token);
    count("catalogueSubjectProperties", status.catalogue_subject_properties);
    count("pulls", status.pulls);
    count("pullsChanged", status.pulls_changed);
    count("pullFailures", status.pull_failures);
    count("heartbeats", status.heartbeats);
    count("heartbeatFailures", status.heartbeat_failures);
    count("registrations", status.registrations);
    count("eventsReceived", status.events_received);
    count("eventsIgnored", status.events_ignored);
    count("recordsShipped", status.records_shipped);
    count("recordsDropped", status.records_dropped);
    count("permitCacheEntries", status.permit_cache_entries);
    count("permitCacheHits", status.permit_cache_hits);
    count("meanDecisionMicros", status.mean_decision_micros);
    count("maxDecisionMicros", status.max_decision_micros);
  } catch (const std::exception &) {
    out.type = Json::Object;
    out.obj.clear();
    out.obj.emplace_back("error", obj_string("status could not be read"));
  }
  return out;
}

}  // namespace iya::wsfed
