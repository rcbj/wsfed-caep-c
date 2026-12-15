# Using the iya-sts Remote PEP

This library can ask iya-sts's authorization policy whether a signed-in person (the `HandleReply` result) may do something to a resource in your application, through an embedded **Remote PEP** (Policy Enforcement Point). The PEP itself is [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) at commit `31cf567c38acb220a7768c2dda0df8b81fb196f7` (`iya::pep`, header `iya/pep.hpp`). This library builds it from your configuration, turns a WS-Federation sign-in into the PEP's subject, and hands it policy-change events from its Shared Signals stream. The design is [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206).

The PEP is part of the build unless CMake is given `-DIYA_WSFED_PEP=OFF` (see *Build*). It is off unless `wsfed.json` has a `pep` object. A section that names no `mode` is `local`.

The PEP never permits by default. A decision is `Permit`, `Deny` or `Unavailable`, and `Unavailable` (no policy held yet, iya-sts unreachable or answering badly, an engine fault, or a fault while deciding, which the PEP catches) must be treated as a refusal. Every PEP failure is a 403: `Decision::HttpStatus()` is 200 for a Permit and 403 for a Deny and an `Unavailable` alike. `Decide` and `DecideSession` do not throw once the party has been created.

## Choosing a mode

| | `central` | `local` |
|---|---|---|
| Who decides | iya-sts, per request (`POST /access/v1/evaluation`) | this process, with the PEP's own XACML engine |
| Latency | one HTTPS round trip per decision | none after the first pull |
| When iya-sts is down | every decision is `Unavailable`, and a Permit cache is emptied | decisions continue with the policies held |
| Policy changes | at once | on the `pep-policies-changed` event, or the next poll |
| Decision records | written by iya-sts | sent by the PEP to iya-sts's audit log |

Pick `central` when decisions are infrequent or must reflect a change immediately, and `local` when decisions are on a hot path or must survive a short outage. Both modes give the same answer for the same request: `local` maps the request through the realm's catalogue exactly as iya-sts does, and its engine is held to iya-sts's conformance corpus.

## Before you start: set up iya-sts

You need an iya-sts release with embedded-PEP support (iya-sts #2026, #2027 and #2028). The steps below use the management API; `$API` is `https://<host>/realm/<realm>/admin-api` (or `https://<host>/admin-api` for the default realm) and `$TOKEN` a token for it with write access. Every step has a console equivalent, named after it.

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d "$2" "$API/$1"; }
```

### 1. Register the application

Register the WS-Federation relying party in iya-sts as usual; `scripts/configure_iya_sts.py` does it for the demo. Note its identifier: it is the `application` the PEP is bound to (`realm`, the wtrealm, by default).

**For the demo, one command does steps 1 to 6**: `python3 scripts/configure_iya_sts.py --pep central` (or `local`); see *The demo* below.

### 2. Create the PEP's service account

The PEP signs in as a service account of its own, never as a person or as the application:

```bash
api users/create '{"username":"pep-orders","invent":false,
  "credential":"none","serviceAccount":true,"owners":["admin-write"],
  "attributes":{"cn":"pep-orders","displayName":"pep-orders"}}'
api groups/add-member '{"group":"remote-peps","member":"pep-orders"}'
```

Console: **Users → New user** (tick **Service account**), then the `remote-peps` group's **Add member**.

### 3. Make the PEP's key, certify it and bind the PEP

Generate the key where the application runs. Only the certificate request leaves the machine. The request's CN is the PEP account name (`pep-wsfed-caep-c-demo` in the demo), not `localhost` and not another language's demo name:

```bash
openssl ecparam -name prime256v1 -genkey -noout | \
  openssl pkcs8 -topk8 -nocrypt -out pep-key.pem
openssl req -new -key pep-key.pem -subj /CN=pep-orders -out pep-key.csr
api xacml/issue-pep-credential "$(jq -n --rawfile csr pep-key.csr \
  '{name: "pep-orders", csr: $csr, application: "<application id>"}')"
```

`application` binds the PEP to the application in the same call (`POST /admin-api/xacml/set-pep-application` does it on its own). An EC P-256 key is preferred; RSA of 2048 bits or more is accepted. **The key must be the PEP's own**: this library refuses a configuration where its thumbprint is the relying party's `privateKey` or the receiver's TLS client key. The comparison is `iya::pep::PemThumbprint` (RFC 7638) against `Pep::KeyThumbprint()`. An empty or unusable thumbprint does not refuse.

Console: **Protocols → XACML → Remote PEPs**, **Certify the key**, then the PEP's Overview, **Embedded in an application**.

### 4. Declare the claims your policy reads

The PEP sends a subject's claims only through the realm's AuthZEN attribute catalogue: a claim with no catalogue row is not sent (iya-sts would refuse the whole request). Add one row per claim your policy uses, on **Protocols → XACML → AuthZEN** or with `POST /admin-api/xacml/authzen/set-attribute`. For example, to make `acr` available as `urn:example:acr`:

```bash
api xacml/authzen/set-attribute '{"object":"subject","property":"acr","attributeId":"urn:example:acr"}'
```

which is the row

| `object` | `property` | `attributeId` |
|---|---|---|
| `subject` | `acr` | `urn:example:acr` |

The same applies to `resource.properties`, `action.properties` and `context` members you put on an `Access`. iya-sts's [AuthZEN page](https://rcbj.github.io/iya-sts/v1.2.0/authzen.html), *The realm's conversion rules*, describes the rows.

### 5. Write the policy

The policy that decides is the application's own fine-grained authorization policy when the application enforces fine-grained authorization, and otherwise the realm's root policy. A `local` PEP is sent that policy and everything it references, and nothing else. The subject's id arrives as XACML's `subject-id`, the action's name as `action-id` and the resource's id as `resource-id`; anything else comes through the catalogue rows of step 4, or from iya-sts's PIP for attributes on the person's directory entry. The resource's type arrives as `urn:sts:xacml:authzen:resource-type`.

For an application that enforces no fine-grained authorization, a root that permits `read` on an `order` when the person's `acr` arrived, and denies everything else, can be written in ALFA (the console's **Policies** tab does the same):

```bash
api xacml/import-alfa "$(jq -n --arg alfa '
namespace orders {
    attribute act { category = actionCat
        id = "urn:oasis:names:tc:xacml:1.0:action:action-id" type = string }
    attribute rtype { category = resourceCat
        id = "urn:sts:xacml:authzen:resource-type" type = string }
    attribute acr { category = subjectCat id = "urn:example:acr" type = string }
    policy ordersRoot {
        id = "urn:example:orders"
        apply firstApplicable
        rule readOrder {
            permit
            target clause act == "read"
            target clause rtype == "order"
            condition integerGreaterThan(stringBagSize(acr), 0)
        }
        rule otherwise { deny }
    }
}' '{name: "orders", alfa: $alfa}')"
api xacml/set-root '{"name":"orders"}'
```

Every change to that policy, or to which policy is the root, is sent to a `local` PEP as `pep-policies-changed` (step 6).

### 6. (`local` with signals) let the event through

If the application's entry restricts its Shared Signals streams with `ssfAllowedEvents`, add `urn:iya:sts:secevent:event-type:pep-policies-changed` to it. Otherwise the PEP doesn't hear of a change until its fallback poll, and the application's page in the console warns about it.

## Build

The PEP is optional, as the Rust library's `pep` feature is. The CMake option `IYA_WSFED_PEP` (default `ON`) fetches `iya-pep-c` pinned at the commit above, never a branch, and links `iya::pep` into `iya::wsfed`; the installed package config finds `iya_pep` only then. `-DIYA_WSFED_PEP=OFF` builds without it: the C++ PEP members are left out of `iya/wsfed.hpp` (the installed `iya/wsfed_build.h` defines `IYA_WSFED_PEP` as 0), every C decision is `unavailable`, and a `pep` section is refused when the configuration is loaded:

`pep is configured, and this build has no embedded PEP (build with -DIYA_WSFED_PEP=ON)`

Conan: `-o "iya-wsfed-caep/*:pep=False"` (default `True`); `iya_pep` is in `cpp_info.libs` only when it is on. `IYA_PEP_BUILD_TESTS` is forced off so the dependency's own suite, which reads its corpus from its source tree, is not built here. The Docker `test` stage and the demo build stage install `git` and `ca-certificates` on `debian:bookworm` so that fetch can run, and both build with the PEP on. `PepSuite` (`tests/pep_tests.cpp`) and the C API's PEP cases run in `ctest` and do not skip. The `test` stage then builds the library again with `-DIYA_WSFED_PEP=OFF`, runs its suite (including `TestAPepSectionIsRefusedWithoutThePep`) and checks that its installed package names no `iya_pep`.

## Configure

Add a `pep` object to `wsfed.json`. Anything else (`"pep": "local"`, a string, a number) is refused with `pep must be an object`.

```json
"pep": {
  "name": "pep-orders",
  "mode": "local",
  "assertionKey": "pep-key.pem"
}
```

| Member | Default here | What it is |
|---|---|---|
| `name` | required | The PEP's service account (step 2). |
| `mode` | `local` | `local` (the PEP pulls its application's policies, caches them in memory and decides in process) or `central` (it asks iya-sts for every decision). |
| `assertionKey` | required | The PEP's private key file in PEM: a path (a `file:` prefix is dropped); a relative one is resolved against the configuration file's directory. An absolute path is left as written. Inline PEM is not loaded as a key. The file is re-read when it changes. |
| `pdpUrl` | the identity provider's metadata entityID. iya-sts publishes its realm's issuer there, which is the service's base with the `/realm/<id>` prefix | iya-sts, with `/realm/<id>` for a realm. |
| `application` | `realm` (the wtrealm) | The application the PEP is bound to (step 3). |
| `clientId` | `sts-remote-pep` | The client the PEP's assertion is presented through. |
| `signals` | the library's `signals` (on when that key is omitted or `true`) | Whether a signal stream hands over policy-change events. With it on, the PEP starts as `down` until the receiver reports the stream. |
| `pollIntervalMs` | 15000 | `local`: the poll period while the stream does not carry the event (no stream, `down` or `excluded`). Minimum 1000. |
| `fallbackPollMs` | 300000 | `local`: the poll period while the stream carries the event (`requested`), in case one is lost. |
| `heartbeatIntervalMs` | 30000 | How often the PEP reports to iya-sts. |
| `permitCacheMs` | 0 (off) | `central` only: reuse a Permit for this long, at most 60000. The policy-change event clears it, and so does a failed evaluation or heartbeat: none is served again until iya-sts answers an evaluation. |
| `permitCacheMaxEntries` | 10000 | `central` only: the most Permits the cache holds, 1 to 1000000. Past it the least recently used goes; an expired one is dropped on read. |
| `supportedObligations` | `[]` | The obligation types your application discharges (see *Obligations*). |
| `decisionRecords` | `true` | `local`: send each decision to iya-sts's audit log. |
| `tlsCa` | `idpCa`, when that value contains a PEM block | PEM trust anchors for iya-sts's TLS. |
| `timeoutMs` | 10000 | Per request to iya-sts. |

An unknown member is refused (`pep.X is not a setting`), so a misspelt one doesn't quietly fall back to a default. `RelyingParty::Create` and `FromFile` start the PEP. The party owns it and stops it.

`RelyingParty::Create` refuses a `pep.assertionKey` whose `PemThumbprint` equals the relying party's `privateKey`:

`pep.assertionKey is the relying party's privateKey (its signing and decryption key); the PEP needs a key of its own`

## Decide

```cpp
#include "iya/pep.hpp"
#include "iya/wsfed.hpp"

auto party = iya::wsfed::RelyingParty::FromFile("wsfed.json", "");
// party.pep() is null when there is no pep section.

auto login = party.HandleReply("POST", "/wsfed", body, {request.id});
auto access = iya::pep::Access::Of("read", "order", order_id);
iya::pep::Decision decision = party.DecideSession(*receiver, session_id, login, access);
int status = decision.HttpStatus(); // 200 for a Permit, 403 for anything else
if (decision.IsPermit()) {
  serve(decision.obligations);
} else if (decision.kind == iya::pep::DecisionKind::Deny) {
  forbidden(status, decision.why);          // 403
} else {
  forbidden(status, decision.why);          // Unavailable, 403: fail closed
}
// Without a receiver: party.Decide(login, access)
```

Answer the request with `decision.HttpStatus()` rather than your own mapping, so a failure can never become anything but a 403. Whether the person is signed in at all (a 401) is your question, asked before the PEP's.

`Access::Of(action, resource_type, resource_id)` carries the AuthZEN action and resource. Add `resource_properties`, `action_properties` or `context` members as your policy needs them, each declared in the catalogue (step 4). The PEP always sets `context.application` to the bound application, whatever you put there.

**The subject** comes from the sign-in, never from a request header. `SubjectOfLogin(login)` builds it:

- **id:** the `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name` claim when it is not blank, else the NameID. iya-sts puts the directory username in both. The `nameidentifier` claim is the opaque `sub` and is never the id.
- **properties:** each attribute keyed by its FriendlyName when that name is one to 64 characters of `[A-Za-z0-9_$@:-]`, else the last segment of its Name when that segment matches the same charset. Empty values are dropped. One value is a string; several are an array. The first key wins. Then `acr` (AuthnContextClassRef) overwrites, `amr` is the `authenticationmethod` claim as an array even when there is one, and `auth_time` is AuthnInstant in epoch seconds.

Only the properties the catalogue declares are sent.

**Ended sessions.** `DecideSession` is a Deny without asking when the session is not tracked (`no signed-in session`), or when `LoginResult::session_not_on_or_after_ms` is at or before now (`the identity provider's session has ended`). A session an event ended is untracked by the receiver, so the next decision is that Deny.

**Without a `pep` section**, every decision is `Unavailable` with `no pep section is configured` (a 403).

### From C

`include/iya_wsfed.h` has the same decisions. Each `*_json` member of `iya_wsfed_access` is a JSON object, or `NULL` for `{}`; anything else is refused with code `config`.

```c
iya_wsfed_access access = {0};
access.action = "read";
access.resource_type = "order";
access.resource_id = "42";
access.resource_properties_json = "{\"owner\":\"alice\"}";
access.context_json = "{\"ip\":\"192.0.2.7\"}";
iya_wsfed_decision decision;
iya_wsfed_error err = {0};
if (iya_wsfed_decide_session(party, receiver, session_id, login, &access, &decision, &err) == 0) {
  respond(decision.http_status);           /* 200 only for "permit" */
  /* decision.obligations_json and decision.advice_json: [{id, type, properties}] */
  iya_wsfed_decision_free(&decision);
}
```

| Function | What it does |
|---|---|
| `iya_wsfed_decide(party, login, access, out, err)` | `RelyingParty::Decide`. `login` `NULL` is a Deny (`no signed-in session`). |
| `iya_wsfed_decide_session(party, receiver, local_id, login, access, out, err)` | `RelyingParty::DecideSession`: a Deny without asking when the receiver does not track `local_id`. |
| `iya_wsfed_decision_free(decision)` | Frees `obligations_json` and `advice_json`. |
| `iya_wsfed_pep_status(party, &json, err)` | The status below as a JSON object, `{}` without a `pep` section; free with `iya_wsfed_string_free`. |
| `iya_wsfed_has_pep()` | 1 when the library was built with the PEP. |
| `iya_wsfed_receiver_options_init(&options)`, `iya_wsfed_receiver_create(&options, on_end, user, log, log_user, err)` | A receiver with `tls_ca`, `tls_cert`, `tls_key`, `description`, `add_subjects` (1 after init) and `pep_of` (the party whose PEP the stream serves). Refused when `tls_key` is that PEP's key. |
| `iya_wsfed_receiver_track_until`, `iya_wsfed_receiver_untrack`, `iya_wsfed_receiver_is_tracked` | Track a session with an expiry (Unix ms, 0 is never), stop tracking it, and ask whether it is tracked and unexpired. |
| `iya_wsfed_receiver_subjects_health(receiver, &health)` | The Add/Remove Subject counters: `added`, `removed`, `refused` (4xx), `failed` (transport or 5xx), `last_error`. |
| `iya_wsfed_ssf_client_certificate(party)`, `iya_wsfed_ssf_client_key(party)` | `ssf.clientCertificate` and `ssf.clientKey`, or `""`. |

A `kind` is `"permit"`, `"deny"` or `"unavailable"`; `http_status` is 200 only for a Permit.

### Obligations

A `Permit` can carry obligations, which your application must carry out before it grants the access (for example a `step-up` to a stronger `acr`). The PEP only hands you obligations of types you list in `supportedObligations`. A Permit carrying any other obligation is turned into a Deny, so an obligation is never silently dropped. `advice` (local mode) can be ignored.

```json
"pep": { "name": "pep-orders", "assertionKey": "pep-key.pem", "supportedObligations": ["step-up"] }
```

## Receive policy-change events

In `local` mode, and in `central` mode with a Permit cache (`permitCacheMs` greater than 0), the PEP wants to hear when the policies change. Pass it on `SignalsReceiver::Options::pep`. The constructor also refuses a PEP key that is its own TLS client key, even when the PEP does not want events:

`the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own`

```cpp
iya::wsfed::SignalsReceiver::Options options;
options.tls_cert = party.SsfClientCertificatePem(); // or the relying-party certificate
options.tls_key = party.SsfClientKeyPem();
options.pep = party.pep();
options.add_subjects = true; // the default
iya::wsfed::SignalsReceiver receiver(transmitter_url, on_end, options);
```

When the PEP wants events, the receiver asks a new stream for `urn:iya:sts:secevent:event-type:pep-policies-changed`, verifies each SET like every other one, and calls `Pep::OnPolicyEvent`. If the stream that comes back delivers the event, the PEP is told `requested`; otherwise it is told `excluded`. The event is only a hint: the PEP pulls with its own credential and never trusts the event's contents. An event naming another PEP is ignored.

The same receiver tells the transmitter which people it cares about. `add_subjects` defaults to true (`ssf.addSubjects` in the demo; a value that is not a boolean is `ssf.addSubjects must be true or false`). When a local session starts it calls Add Subject, and when a person's last local session ends (sign-out, or a session an event ended) it calls Remove Subject. The calls follow SSF 1.0 §8.1.3.2–8.1.3.3 and are made only when the transmitter publishes those endpoints. A refusal is logged once and never fails the sign-in, and it is not retried. Person add and remove run whenever `add_subjects` is on and the receiver is running, whether or not the PEP wants events.

Because iya-sts narrows a stream that names subjects to those subjects, and `pep-policies-changed` is about the application, a receiver that holds the PEP (it wants events) also adds the application (`{format: opaque, id: <application>}`) when it starts, and never removes it. Otherwise the first sign-in would stop the policy events.

The receiver keeps the PEP's view of the stream current: `requested` or `excluded` when it starts and after each poll that succeeds, `down` after a poll that fails and once `Stop()` is called. A failed report is logged (`ssf: the PEP was not told the stream state:`) and does not stop the receiver. A `local` PEP polls at `pollIntervalMs` while the stream is not `requested`, so a change still arrives while the stream cannot carry it.

## Operate it

- **Health.** `party.pep()->GetStatus()` (in C, `iya_wsfed_pep_status`, the same fields in camelCase with times in milliseconds or `null`) reports whether the PEP is registered and running, whether it holds a policy (and which sync token), its decision counters and its current problems. It holds no secret, so it is safe on a health page. The demo's `GET /pep-status` and the `pep` field of `GET /live-status` are that status.
- **In the console.** The PEP appears under **Protocols → XACML → Remote PEPs** with its kind (`embedded`), application, mode, protocol version and whether its stream carries policy-change events. The application's page lists the PEPs bound to it.
- **Rotating the key.** Generate a new key, certify it with `issue-pep-credential` (add `revokePrevious: true` to retire the old one), replace the file, and call `party.pep()->ReloadKey()` (or wait up to 30 s). The tokens bound to the old key are dropped.
- **Audit.** In `local` mode each decision becomes an audit row in iya-sts (`authzen.remote.decision`). In `central` mode iya-sts records its own.

## Credentials

### The application's own credentials

The relying party's WS-Federation key pair (`privateKey`, `certificate`) and its Shared Signals client certificate (`ssf.clientCertificate`, `ssf.clientKey`) belong to the application, not the PEP. The install script issues the Shared Signals pair with `POST /admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`, label `wsfed-caep-c demo SSF receiver`). iya-sts sets that certificate's subject from the application's implicit name. The script does not ask for `CN=localhost`. `wsfed-caep generate-keys` with no `--cn` writes `CN=wsfed-caep-c demo RP`, an organizational unit of the realm cut at 64 characters, and a URI subject alternative name of the realm. The PEP uses neither key, and the library makes sure it can't (below).

### The embedded PEP's credentials

**The service account.** The PEP signs in as a service account of its own (step 2): `pep-wsfed-caep-c-demo` in the demo (`--pep-name`), with no password (`credential: none`), owned by `admin-write`, and a member of `remote-peps`. The install script creates it only when `GET /admin-api/users?user=` says it doesn't exist. The application's display name is `wsfed-caep-c demo`.

**The key.** `pep.assertionKey`, an EC P-256 private key in PEM (RSA of 2048 bits or more is accepted). In the demo it is `generated/pep-key.pem`, made with `openssl genpkey` and created 0600. It is never printed and never in the image. Only its certificate request (`CN=<name>`) leaves the machine, to `POST /admin-api/xacml/issue-pep-credential` with `application` set to the application's identifier. That certifies the key for the account and binds the PEP to the application in one call.

**What the key authenticates.** iya-pep signs an RFC 7523 self-assertion with it, through the client `sts-remote-pep` (`clientId`), at iya-sts's token endpoint (`grant_type` `urn:ietf:params:oauth:grant-type:jwt-bearer`). It receives DPoP-bound (RFC 9449) access tokens and signs every DPoP proof with the same key. There is one token per audience:

| Scope | Resource | Calls |
|---|---|---|
| `xacml:pep` | `<pdpUrl>/xacml/pep` | registration (`/xacml/pep/register`), heartbeat (`/xacml/pep/heartbeat`), the catalogue (`/xacml/pep/authzen-catalogue`), the policy pull (`/xacml/pep/policies?scope=bound-application`, `local`), and the PIP (`POST /xacml/pip`, `local`) |
| `xacml:pep-audit` | `<pdpUrl>/admin-api` | decision records (`POST /admin-api/pep-audit`, `local`) |
| `authzen:evaluate` | `<pdpUrl>/access/v1` | the evaluation (`POST /access/v1/evaluation`, `central`) |

Each token is used until 30 s before it expires. A changed key file drops every token. iya-pep logs and returns no token, key or proof.

**Separate from the application's keys.** `RelyingParty::Create` refuses a `pep.assertionKey` that is `privateKey`, and `SignalsReceiver`'s constructor refuses one that is the receiver's TLS client key (the realm-issued `ssf.clientKey`, or `privateKey` when that is absent). Both compare `iya::pep::PemThumbprint`. The PEP's tokens are bound to its key, so a shared key would let whoever holds the application's key obtain the PEP's tokens and act as the PEP.

**Rotation.** The install script's `--pep` keeps an existing account and key and only binds them again, so it is safe to run as often as you like. To replace the key, delete `generated/pep-key.pem` and run `--pep <mode>` again (a new key is made and certified), then revoke the old certificate on **Protocols → XACML → Remote PEPs**. Done by hand, *Operate it* above has the steps (`issue-pep-credential` with `revokePrevious: true`). The PEP reads the file again when it changes (`ReloadKey()`, or within 30 s).

### Install-time only

The install script's management token comes from `sts-api-client`'s secret (`ADMIN_API_CLIENT_SECRET` or `STS_ADMIN_API_CLIENT_SECRET`, from the environment only, never stored or printed), with `admin:read admin:write`. Defining `attr1` uses a second token with `admin:read admin:security`. The PEP never sees either.

**Transaction identifiers.** In product mode iya-sts's `transactions.enforce` is `on`, and it refuses an `/admin-api` operation its index marks (`transaction: {"type":"api"}`, such as `roles/add-member` and `users/set-password`) unless the call carries an `Iya-Transaction-ID`. The install script reads `GET /admin-api` once and, before each marked call, creates a fresh identifier (`POST /admin-api/transactions` `{"operation":"<operationId>","type":"api"}`) with the same access token that makes the call, and sends it as that header; each identifier is used once and never printed. With no index, or a create iya-sts refuses (an older iya-sts answers 403 `transaction_forbidden`), the call goes without the header, which runs under `warn` or `off`. If it is then refused with `transaction_required`, the script stops and says what to do: run an iya-sts that lets a client-credentials token create an identifier (rcbj/iya-sts#2761), or set the realm's `transactions.enforce` to `warn`.

### Trust material

`pep.tlsCa` defaults to `idpCa` when that value contains a PEM block, the iya-sts listener CA chain the install script saves. The PEP verifies iya-sts's TLS with it on every call. A `local` PEP's policies, catalogue and PIP answers come over that verified connection with its own token. A `pep-policies-changed` event is only a hint, verified as a SET by the receiver, and the PEP pulls with its own credential.

### Development and product iya-sts

The PEP's credential is the same in both modes: the certified key and the `remote-peps` membership. Its TLS trust is the listener chain in `pep.tlsCa`, whatever the mode.

## Troubleshooting

| What you see | Likely cause |
|---|---|
| Every decision `Unavailable`, `GetStatus().registered` false, a problem mentioning 403 | The PEP's entry has no binding, or is bound to another application (iya-sts `STS-XACML-0338`, `0339`). Repeat step 3 with the right `application`. |
| `Unavailable` and a problem naming the token endpoint (`invalid_grant`) | The key isn't certified for this account, or the account isn't in `remote-peps` (steps 2 and 3). |
| `Unavailable` with "no policy is held yet" (`local`) | The first pull hasn't succeeded. Check `GetStatus().last_error`: a 403 on the policy pull (`STS-XACML-0343`) means the PEP isn't registered as an embedded `local` PEP bound to that application. |
| A registration refused with 400 (`STS-XACML-0340`) | The iya-sts release doesn't support this PEP's protocol version. Upgrade iya-sts or this library. |
| `Deny` saying the evaluation was refused | A resource, action or context property you sent has no catalogue row (step 4). Subject claims without a row are dropped, not refused. |
| `Deny` although the policy should permit | The policy reads a claim that has no catalogue row, so it never arrives (step 4). Or a Permit carried an obligation type missing from `supportedObligations`. |
| Policy changes take minutes to apply (`local`) | The stream is `excluded` or `down`, so only the poll brings the change. Check the console's *policy-change events* column and `ssfAllowedEvents` (step 6). |
| The configuration is refused for the assertion key | It is one of this library's own keys. The PEP needs a key of its own. |

## The demo

When `demo/wsfed.json` has a `pep` section, the demo protects two pages. Both are 401 without a sign-in (`<h1>Sign in</h1>`). With a sign-in they answer `HttpStatus()`: 200 on a Permit, and 403 on a Deny and on `Unavailable`.

- `GET /orders/<id>` is `read` on resource type `order` and id the path segment. Any other method is `write`. An empty id or an extra slash is 404. The demo policy permits `read` when the sign-in carried an `acr`.
- `GET /attribute-protected` is `read` on resource type `attribute-protected` and id `attr1`. The policy permits it when the person's directory attribute `attr1` is `abc123`, which the PEP asks iya-sts's PIP for. It is not in the assertion.

Signed in, the bar links Home, Order 42 and Attribute-protected, and the page shows the username (the `username`, `upn`, `name` or `preferred_username` claim, else the NameID). `GET /live-status` carries `GetStatus()` under `pep` when a section is configured, after `events`. `GET /pep-status` answers the same status as JSON, or `{"configured":false}`, to a signed-in browser and 401 to anyone else. Neither page carries a secret. The signed-in home page has three tabs: **Identity**, **CAEP & RISC events**, and **Policy enforcement**. On the events tab the button is **Request verification event**. The policy tab is four collapsible panes: Decisions (how many, allowed, denied, unavailable, stopped by an obligation, and the mean and slowest time), Cached policy, The PEP, and Control plane. Denied counts refusals. With no PEP configured the tab says there is no policy enforcement point.

The install script sets the demo up with its PEP in one command, after registering the relying party:

```bash
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

It does steps 2 to 6 above through the management API (a bare `--pep` is `local`): the service account `pep-wsfed-caep-c-demo` (`--pep-name` to choose another) in `remote-peps`; a P-256 key in `demo/generated/pep-key.pem` (0600, never printed, kept out of the image by `.dockerignore`), certified with `issue-pep-credential` and bound to the demo's application; the catalogue row `subject.acr` → `urn:example:acr`; the application's **own** policy, enforced, which permits `read` on an `order` when the sign-in carried an `acr`, and `read` on `attribute-protected` when the person's directory attribute `attr1` is `abc123`, and denies everything else; `pep-policies-changed` in `ssfAllowedEvents` when the application restricts its events. It never touches the realm root. Finally it writes the `pep` section (`name`, `mode`, `assertionKey: file:generated/pep-key.pem`) into `demo/wsfed.json`. `--dry-run` lists the calls.

With a test user (the default, `wsfed-caep-c-demo-user`; with or without `--pep`), the script also gives that user `attr1=abc123`. Defining the realm's custom attribute `attr1` is a Security Administrator's change, so the script makes that one call with a second token carrying `admin:security`. If that is refused and the value cannot be set, it says what to add on the console and carries on.

Run it again, for example with `--pep central` to switch modes: the account and the key are kept and the binding is set again. The application's policy is rewritten to the script's current version while its PolicyId is the script's own (`urn:example:wsfeddemo-orders`); a policy under any other PolicyId is left as it is.

`python3 scripts/live_iya_sts.py --pep` (or `LIVE_PEP=1`) runs that registration against a fresh iya-sts, signs in, and checks both pages: `GET /orders/42` is 200, `POST /orders/42` is 403, and `GET /attribute-protected` is 200 for `wsfed-caep-c-demo-user`. A second user, `wsfed-caep-c-demo-user-denied` with `attr1=not-abc123`, is 403 on the attribute page and 200 on the order. It then restarts the demo with `WSFED_CONFIG` pointing at a local-mode copy of the same file and checks the pages again, then flips the order rule to deny and requires `GET /orders/42` to become 403 because of `pep-policies-changed`. The ports stay `LIVE_STS_PORT` 18529 and `LIVE_DEMO_PORT` 18629. The printed JSON adds `pep.central` and `pep.local`. The password of the denied user is never printed. `docker build --target test` does not run this script. `tests/pep_tests.cpp` covers the subject, a missing section, an ended or untracked session, a `pep` value that is not an object, a shared key, the entityID and realm defaults, and a `local` PEP against a stub (a Permit is 200, a Deny is 403, and the evaluation endpoint is not called).

## See also

- [`iya-pep-c`](https://github.com/rcbj/iya-pep-c) at `31cf567c38acb220a7768c2dda0df8b81fb196f7`: the library's own API. `PemThumbprint` is the RFC 7638 thumbprint this relying party calls.
- iya-sts's [Remote PEP page](https://rcbj.github.io/iya-sts/v1.2.0/remote-pep.html), *An embedded PEP's application*: the service's side of the binding, registration and the scoped pull.
- iya-sts's [CAEP events page](https://rcbj.github.io/iya-sts/v1.2.0/caep-events.html): the `pep-policies-changed` event.
