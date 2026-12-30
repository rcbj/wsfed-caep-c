// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

#define _GNU_SOURCE

#include "harness.h"
#include "iya_wsfed_demo.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static char *aprintf(const char *fmt, ...) {
  va_list ap, copy;
  va_start(ap, fmt);
  va_copy(copy, ap);
  int n = vsnprintf(NULL, 0, fmt, ap);
  va_end(ap);
  if (n < 0) die("format");
  char *out = malloc((size_t)n + 1);
  if (!out) die("oom");
  vsnprintf(out, (size_t)n + 1, fmt, copy);
  va_end(copy);
  return out;
}

static char *b64url_dup(const unsigned char *data, size_t n) {
  int enc = 4 * ((int)n + 2) / 3;
  unsigned char *tmp = malloc((size_t)enc + 4);
  int out = EVP_EncodeBlock(tmp, data, (int)n);
  char *s = malloc((size_t)out + 1);
  size_t j = 0;
  for (int i = 0; i < out; i++) {
    if (tmp[i] == '+') s[j++] = '-';
    else if (tmp[i] == '/') s[j++] = '_';
    else if (tmp[i] == '=') continue;
    else s[j++] = (char)tmp[i];
  }
  s[j] = 0;
  free(tmp);
  return s;
}

static EVP_PKEY *gen_rsa(void) {
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
  EVP_PKEY *key = NULL;
  if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) <= 0 ||
      EVP_PKEY_keygen(ctx, &key) <= 0) {
    if (ctx) EVP_PKEY_CTX_free(ctx);
    die("rsa");
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

static char *jwk_of(EVP_PKEY *key) {
  BIGNUM *n = NULL;
  BIGNUM *e = NULL;
  if (EVP_PKEY_get_bn_param(key, "n", &n) != 1 || EVP_PKEY_get_bn_param(key, "e", &e) != 1) die("jwk");
  int nl = BN_num_bytes(n);
  int el = BN_num_bytes(e);
  unsigned char *nb = malloc((size_t)nl);
  unsigned char *eb = malloc((size_t)el);
  BN_bn2bin(n, nb);
  BN_bn2bin(e, eb);
  char *ns = b64url_dup(nb, (size_t)nl);
  char *es = b64url_dup(eb, (size_t)el);
  char *jwk = aprintf("{\"kty\":\"RSA\",\"kid\":\"k1\",\"alg\":\"RS256\",\"use\":\"sig\",\"n\":\"%s\",\"e\":\"%s\"}", ns, es);
  free(ns);
  free(es);
  free(nb);
  free(eb);
  BN_free(n);
  BN_free(e);
  return jwk;
}

static char *sign_jws(const char *payload, EVP_PKEY *key, const char *header) {
  if (!header) header = "{\"alg\":\"RS256\",\"kid\":\"k1\",\"typ\":\"secevent+jwt\"}";
  char *hb = b64url_dup((const unsigned char *)header, strlen(header));
  char *pb = b64url_dup((const unsigned char *)payload, strlen(payload));
  char *input = aprintf("%s.%s", hb, pb);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t siglen = 0;
  if (!ctx || EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key) != 1 ||
      EVP_DigestSignUpdate(ctx, input, strlen(input)) != 1 || EVP_DigestSignFinal(ctx, NULL, &siglen) != 1) {
    die("sign");
  }
  unsigned char *sig = malloc(siglen);
  if (EVP_DigestSignFinal(ctx, sig, &siglen) != 1) die("sign final");
  EVP_MD_CTX_free(ctx);
  char *sb = b64url_dup(sig, siglen);
  char *token = aprintf("%s.%s", input, sb);
  free(hb);
  free(pb);
  free(input);
  free(sig);
  free(sb);
  return token;
}

static void expect_verify_fail(const char *token, const char *keys, const char *pat) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  char *payload = iya_wsfed_jws_verify(token, keys, &err);
  if (payload) die("accepted");
  expect_err(1, &err, "signature", pat);
  free(payload);
}

void TestVerifiesASetAndRefusesTheWrongKey(void) {
  EVP_PKEY *key = gen_rsa();
  EVP_PKEY *other = gen_rsa();
  char *jwk = jwk_of(key);
  char *keys = aprintf("{\"keys\":[%s]}", jwk);
  char *good = sign_jws("{\"a\":1}", key, NULL);
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  char *payload = iya_wsfed_jws_verify(good, keys, &err);
  if (!payload || !strstr(payload, "\"a\":1")) die(payload ? payload : err.message);
  free(payload);
  char *wrong = sign_jws("{\"a\":1}", other, NULL);
  expect_verify_fail(wrong, keys, "does not verify");
  char *nope = sign_jws("{\"a\":1}", key, "{\"alg\":\"RS256\",\"kid\":\"nope\"}");
  expect_verify_fail(nope, keys, "no RSA signing key with kid nope");
  char *none = sign_jws("{\"a\":1}", key, "{\"alg\":\"none\"}");
  expect_verify_fail(none, keys, "does not verify");
  char *hmac = sign_jws("{\"a\":1}", key, "{\"alg\":\"HS256\",\"kid\":\"k1\"}");
  expect_verify_fail(hmac, keys, "does not verify");
  free(good);
  free(wrong);
  free(nope);
  free(none);
  free(hmac);
  free(keys);
  free(jwk);
  EVP_PKEY_free(key);
  EVP_PKEY_free(other);
}

void TestSubjects(void) {
  iya_wsfed_subject got;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  const char *complex =
      "{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"https://i\",\"sub\":\"urn:uuid:a\"},"
      "\"session\":{\"format\":\"opaque\",\"id\":\"S1\"}}";
  if (iya_wsfed_subject_of(complex, "https://i", &got, &err) != 0) die(err.message);
  if (!got.has_person || strcmp(got.person, "urn:uuid:a") != 0 || !got.has_idp_session || strcmp(got.idp_session, "S1") != 0)
    die("complex");
  memset(&got, 0, sizeof got);
  if (iya_wsfed_subject_of("{\"format\":\"iss_sub\",\"iss\":\"https://other\",\"sub\":\"urn:uuid:a\"}", "https://i", &got, &err) != 0)
    die(err.message);
  if (got.has_person || got.has_email || got.has_idp_session) die("foreign iss");
  memset(&got, 0, sizeof got);
  if (iya_wsfed_subject_of("{\"format\":\"email\",\"email\":\"A@x.com\"}", "https://i", &got, &err) != 0) die(err.message);
  if (!got.has_email || strcmp(got.email, "A@x.com") != 0) die("email");
}

#define QMAX 16

typedef struct Stub {
  pthread_mutex_t mu;
  char base[160];
  int created;
  char jwk[4096];
  char jti[QMAX][160];
  char *token[QMAX];
  int nqueue;
  char acked[32][160];
  int nacked;
  char errs[32][160];
  int nerrs;
  EVP_PKEY *key;
  EVP_PKEY *other;
  int subjects;
  char refuse[64];
} Stub;

static int stub_has_locked(char list[][160], int n, const char *jti) {
  for (int i = 0; i < n; i++) {
    if (strcmp(list[i], jti) == 0) return 1;
  }
  return 0;
}

static int stub_has(Stub *stub, int errs, const char *jti) {
  pthread_mutex_lock(&stub->mu);
  int hit = errs ? stub_has_locked(stub->errs, stub->nerrs, jti) : stub_has_locked(stub->acked, stub->nacked, jti);
  pthread_mutex_unlock(&stub->mu);
  return hit;
}

static void drop_jti(Stub *stub, const char *jti, int as_err) {
  for (int i = 0; i < stub->nqueue; i++) {
    if (strcmp(stub->jti[i], jti) != 0) continue;
    free(stub->token[i]);
    for (int k = i; k + 1 < stub->nqueue; k++) {
      memcpy(stub->jti[k], stub->jti[k + 1], sizeof stub->jti[k]);
      stub->token[k] = stub->token[k + 1];
    }
    stub->nqueue--;
    i--;
  }
  if (as_err) {
    if (stub->nerrs < 32) snprintf(stub->errs[stub->nerrs++], 160, "%s", jti);
  } else if (stub->nacked < 32) {
    snprintf(stub->acked[stub->nacked++], 160, "%s", jti);
  }
}

static int collect_quoted(const char *start, const char *end, char out[][160], int max) {
  int n = 0;
  const char *p = start;
  while (p < end && n < max) {
    if (*p != '"') {
      p++;
      continue;
    }
    p++;
    size_t j = 0;
    while (p < end && *p && *p != '"') {
      if (*p == '\\' && p + 1 < end) p++;
      if (j + 1 < 160) out[n][j++] = *p;
      p++;
    }
    out[n][j] = 0;
    if (p < end && *p == '"') p++;
    n++;
  }
  return n;
}

static int collect_keys(const char *object, char out[][160], int max) {
  const char *p = strchr(object, '{');
  if (!p) return 0;
  int depth = 0;
  int n = 0;
  while (*p && n < max) {
    if (*p == '"') {
      p++;
      char buf[160];
      size_t j = 0;
      while (*p && *p != '"') {
        if (*p == '\\' && p[1]) p++;
        if (j + 1 < sizeof buf) buf[j++] = *p;
        p++;
      }
      if (*p == '"') p++;
      buf[j] = 0;
      const char *q = p;
      while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
      if (depth == 1 && *q == ':') snprintf(out[n++], 160, "%s", buf);
      continue;
    }
    if (*p == '{') depth++;
    else if (*p == '}') {
      depth--;
      if (depth == 0) break;
    }
    p++;
  }
  return n;
}

static char *sets_json(Stub *stub) {
  size_t cap = 64;
  for (int i = 0; i < stub->nqueue; i++) cap += strlen(stub->token[i]) + strlen(stub->jti[i]) + 8;
  char *body = malloc(cap);
  strcpy(body, "{\"sets\":{");
  for (int i = 0; i < stub->nqueue; i++) {
    if (i) strcat(body, ",");
    strcat(body, "\"");
    strcat(body, stub->jti[i]);
    strcat(body, "\":\"");
    strcat(body, stub->token[i]);
    strcat(body, "\"");
  }
  strcat(body, "},\"moreAvailable\":false}");
  return body;
}

static char *stream_json(Stub *stub, const char *id) {
  return aprintf(
      "{\"stream_id\":\"%s\",\"iss\":\"%s\",\"aud\":\"my-app\",\"delivery\":{\"method\":\"urn:ietf:rfc:8936\","
      "\"endpoint_url\":\"%s/ssf/poll/%s\"},\"events_requested\":[],\"events_delivered\":[]}",
      id, stub->base, stub->base, id);
}

static void stub_handle(const char *method, const char *target, const char *body, void *user, int *status, char **response_body) {
  Stub *stub = user;
  const char *path = target ? target : "";
  const char *q = strchr(path, '?');
  char pathbuf[256];
  if (q) {
    size_t n = (size_t)(q - path);
    if (n >= sizeof pathbuf) n = sizeof pathbuf - 1;
    memcpy(pathbuf, path, n);
    pathbuf[n] = 0;
    path = pathbuf;
  }
  pthread_mutex_lock(&stub->mu);
  if (strcmp(path, "/.well-known/ssf-configuration") == 0) {
    *status = 200;
    *response_body = aprintf(
        "{\"issuer\":\"%s\",\"jwks_uri\":\"%s/jwks\",\"configuration_endpoint\":\"%s/ssf/stream\","
        "\"verification_endpoint\":\"%s/ssf/verify\",\"delivery_methods_supported\":[\"urn:ietf:rfc:8936\"]%s%s%s%s%s}",
        stub->base, stub->base, stub->base, stub->base, stub->subjects ? ",\"add_subject_endpoint\":\"" : "",
        stub->subjects ? stub->base : "", stub->subjects ? "/ssf/subjects:add\",\"remove_subject_endpoint\":\"" : "",
        stub->subjects ? stub->base : "", stub->subjects ? "/ssf/subjects:remove\"" : "");
  } else if (strcmp(path, "/jwks") == 0) {
    *status = 200;
    *response_body = aprintf("{\"keys\":[%s]}", stub->jwk);
  } else if (strcmp(path, "/ssf/stream") == 0 && method && strcmp(method, "GET") == 0) {
    *status = 200;
    if (stub->created == 0) *response_body = strdup("[]");
    else {
      char *one = stream_json(stub, "s1");
      *response_body = aprintf("[%s]", one);
      free(one);
    }
  } else if (strcmp(path, "/ssf/stream") == 0 && method && strcmp(method, "POST") == 0) {
    stub->created++;
    char id[16];
    snprintf(id, sizeof id, "s%d", stub->created);
    *status = 201;
    *response_body = stream_json(stub, id);
  } else if (stub->subjects && (strcmp(path, "/ssf/subjects:add") == 0 || strcmp(path, "/ssf/subjects:remove") == 0)) {
    if (stub->refuse[0] && body && strstr(body, stub->refuse)) {
      *status = 403;
      *response_body = strdup("{\"err\":\"no session for that subject\"}");
    } else {
      *status = 200;
      *response_body = strdup("{}");
    }
  } else if (strncmp(path, "/ssf/poll/", 10) == 0) {
    if (body && strstr(body, "\"ack\"")) {
      const char *lb = strchr(strstr(body, "\"ack\""), '[');
      const char *rb = lb ? strchr(lb, ']') : NULL;
      char names[32][160];
      int n = lb && rb ? collect_quoted(lb + 1, rb, names, 32) : 0;
      for (int i = 0; i < n; i++) drop_jti(stub, names[i], 0);
    }
    if (body && strstr(body, "\"setErrs\"")) {
      char names[32][160];
      int n = collect_keys(strstr(body, "\"setErrs\""), names, 32);
      for (int i = 0; i < n; i++) drop_jti(stub, names[i], 1);
    }
    *status = 200;
    *response_body = sets_json(stub);
  } else {
    *status = 404;
    *response_body = strdup("{\"err\":\"not found\"}");
  }
  pthread_mutex_unlock(&stub->mu);
}

static Stub *stub_open(iya_http_server **server) {
  Stub *stub = calloc(1, sizeof *stub);
  pthread_mutex_init(&stub->mu, NULL);
  stub->key = gen_rsa();
  stub->other = gen_rsa();
  char *jwk = jwk_of(stub->key);
  snprintf(stub->jwk, sizeof stub->jwk, "%s", jwk);
  free(jwk);
  int port = 0;
  *server = iya_http_serve(stub_handle, stub, &port);
  if (!*server || port <= 0) die("ssf stub");
  snprintf(stub->base, sizeof stub->base, "http://127.0.0.1:%d", port);
  return stub;
}

static void stub_close(Stub *stub, iya_http_server *server) {
  if (server) iya_http_server_close(server);
  if (!stub) return;
  for (int i = 0; i < stub->nqueue; i++) free(stub->token[i]);
  EVP_PKEY_free(stub->key);
  EVP_PKEY_free(stub->other);
  pthread_mutex_destroy(&stub->mu);
  free(stub);
}

static char *event_body(const char *fields) {
  if (!fields || !fields[0]) return strdup("{\"event_timestamp\":1}");
  return aprintf("{\"event_timestamp\":1,%s}", fields);
}

// Seconds added to now for a queued SET's iat.
static long long g_iat_offset = 0;

static char *stub_put(Stub *stub, const char *event_uri, const char *sub_json, const char *fields, EVP_PKEY *key,
                      const char *aud, const char *iss) {
  unsigned char rnd[16];
  if (RAND_bytes(rnd, sizeof rnd) != 1) die("rand");
  char *jti = b64url_dup(rnd, sizeof rnd);
  char *inner = event_body(fields);
  const char *use_aud = aud && aud[0] ? aud : "my-app";
  const char *use_iss = iss && iss[0] ? iss : stub->base;
  char *payload = aprintf("{\"iss\":\"%s\",\"aud\":\"%s\",\"jti\":\"%s\",\"iat\":%lld,\"sub_id\":%s,\"events\":{\"%s\":%s}}",
                          use_iss, use_aud, jti, (long long)time(NULL) + g_iat_offset, sub_json, event_uri, inner);
  char *token = sign_jws(payload, key ? key : stub->key, NULL);
  pthread_mutex_lock(&stub->mu);
  if (stub->nqueue >= QMAX) die("queue");
  snprintf(stub->jti[stub->nqueue], 160, "%s", jti);
  stub->token[stub->nqueue] = token;
  stub->nqueue++;
  pthread_mutex_unlock(&stub->mu);
  free(inner);
  free(payload);
  return jti;
}

typedef struct EndState {
  pthread_mutex_t mu;
  int n;
  int counts[8];
  char ids[8][8][64];
} EndState;

typedef struct SeenState {
  pthread_mutex_t mu;
  int n;
  char jti[16][160];
  int ended[16];
  int nses[16];
  char ses[16][4][64];
} SeenState;

typedef struct LogState {
  pthread_mutex_t mu;
  int n;
  char msg[16][1024];
} LogState;

static int remember_end(const iya_wsfed_event *event, void *user, char *err, size_t err_len) {
  (void)err;
  (void)err_len;
  EndState *st = user;
  pthread_mutex_lock(&st->mu);
  if (st->n < 8) {
    int c = event->session_count;
    if (c > 8) c = 8;
    st->counts[st->n] = c;
    for (int i = 0; i < c; i++) snprintf(st->ids[st->n][i], 64, "%s", event->sessions[i] ? event->sessions[i] : "");
    st->n++;
  }
  pthread_mutex_unlock(&st->mu);
  return 0;
}

static int remember_seen(const iya_wsfed_event *event, void *user, char *err, size_t err_len) {
  (void)err;
  (void)err_len;
  SeenState *st = user;
  pthread_mutex_lock(&st->mu);
  if (st->n < 16) {
    int at = st->n++;
    snprintf(st->jti[at], 160, "%s", event->jti ? event->jti : "");
    st->ended[at] = event->ended;
    int c = event->session_count;
    if (c > 4) c = 4;
    st->nses[at] = c;
    for (int i = 0; i < c; i++) snprintf(st->ses[at][i], 64, "%s", event->sessions[i] ? event->sessions[i] : "");
  }
  pthread_mutex_unlock(&st->mu);
  return 0;
}

static int end_ok(const iya_wsfed_event *event, void *user, char *err, size_t err_len) {
  (void)event;
  (void)user;
  (void)err;
  (void)err_len;
  return 0;
}

static void track_login(iya_wsfed_receiver *receiver, const char *local, const char *person, const char *session) {
  char subject[128];
  char email[128];
  snprintf(subject, sizeof subject, "urn:uuid:%s", person);
  snprintf(email, sizeof email, "%s@example.com", person);
  iya_wsfed_receiver_track(receiver, local, person, "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", session, subject,
                           email);
}

static iya_wsfed_receiver *must_receiver(const char *url, iya_wsfed_end_fn on_end, void *user, iya_wsfed_log_fn log, void *log_user) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_wsfed_receiver *receiver = iya_wsfed_receiver_new(url, on_end, user, 60000, log, log_user, &err);
  if (!receiver) die(err.message[0] ? err.message : "receiver");
  return receiver;
}

static void must_start(iya_wsfed_receiver *receiver) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_receiver_start(receiver, &err) != 0) die(err.message);
}

static void must_poll(iya_wsfed_receiver *receiver) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  int more = 0;
  if (iya_wsfed_receiver_poll(receiver, &more, &err) != 0) die(err.message[0] ? err.message : "poll");
}

static const char *ev(const char *name) {
  const char *uri = iya_wsfed_event_uri(name);
  if (!uri) die(name);
  return uri;
}

void TestPollStreamEndsTheNamedSessions(void) {
  iya_http_server *server = NULL;
  Stub *stub = stub_open(&server);
  EndState ended;
  SeenState seen;
  memset(&ended, 0, sizeof ended);
  memset(&seen, 0, sizeof seen);
  pthread_mutex_init(&ended.mu, NULL);
  pthread_mutex_init(&seen.mu, NULL);
  iya_wsfed_receiver *receiver = must_receiver(stub->base, remember_end, &ended, NULL, NULL);
  iya_wsfed_receiver_on(receiver, "*", remember_seen, &seen);
  must_start(receiver);
  iya_wsfed_receiver_stop(receiver);
  char *stream_id = iya_wsfed_receiver_stream_id(receiver);
  if (stub->created != 1 || !stream_id || strcmp(stream_id, "s1") != 0) dief("stream %d %s", stub->created, stream_id ? stream_id : "");
  iya_wsfed_string_free(stream_id);
  track_login(receiver, "L-a1", "alice", "IDP-A1");
  track_login(receiver, "L-a2", "alice", "IDP-A2");
  track_login(receiver, "L-b1", "bob", "IDP-B1");
  char *alice_session = aprintf(
      "{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:alice\"},\"session\":{\"format\":\"opaque\",\"id\":\"IDP-A1\"}}",
      stub->base);
  char *bob_user = aprintf("{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:bob\"}}", stub->base);
  char *j1 = stub_put(stub, ev("session_revoked"), alice_session, NULL, NULL, NULL, NULL);
  char *j2 = stub_put(stub, ev("credential_change"), bob_user, "\"credential_type\":\"password\",\"change_type\":\"update\"", NULL, NULL, NULL);
  must_poll(receiver);
  if (ended.n != 1 || ended.counts[0] != 1 || strcmp(ended.ids[0][0], "L-a1") != 0) dief("ended %d", ended.n);
  int change = -1;
  for (int i = 0; i < seen.n; i++) {
    if (strcmp(seen.jti[i], j2) == 0) change = i;
  }
  if (change < 0 || seen.ended[change] || seen.nses[change] != 1 || strcmp(seen.ses[change][0], "L-b1") != 0) die("credential change");
  char *alice = aprintf("{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:alice\"}", stub->base);
  char *j3 = stub_put(stub, ev("account_disabled"), alice, NULL, NULL, NULL, NULL);
  must_poll(receiver);
  if (ended.n != 2 || strcmp(ended.ids[1][0], "L-a2") != 0) die("account disabled");
  if (!stub_has(stub, 0, j1) || !stub_has(stub, 0, j2)) die("acks");
  char *bob_mail = strdup("{\"format\":\"email\",\"email\":\"BOB@example.com\"}");
  stub_put(stub, ev("credential_compromise"), bob_mail, "\"credential_type\":\"password\"", NULL, NULL, NULL);
  must_poll(receiver);
  if (ended.n < 3 || strcmp(ended.ids[2][0], "L-b1") != 0) die("compromise");
  must_poll(receiver);
  if (!stub_has(stub, 0, j3)) die("j3 ack");
  iya_wsfed_receiver *again = must_receiver(stub->base, end_ok, NULL, NULL, NULL);
  must_start(again);
  iya_wsfed_receiver_stop(again);
  char *again_id = iya_wsfed_receiver_stream_id(again);
  if (stub->created != 1 || !again_id || strcmp(again_id, "s1") != 0) dief("reattach %d %s", stub->created, again_id ? again_id : "");
  iya_wsfed_string_free(again_id);
  iya_wsfed_receiver_free(again);
  iya_wsfed_receiver_free(receiver);
  free(alice_session);
  free(bob_user);
  free(alice);
  free(bob_mail);
  free(j1);
  free(j2);
  free(j3);
  pthread_mutex_destroy(&ended.mu);
  pthread_mutex_destroy(&seen.mu);
  stub_close(stub, server);
}

/* The default ending set is unchanged (credential-change ends nothing);
   iya_wsfed_receiver_end_on opts an event in and back out; a huge lifetime
   is clamped and still tracks. */
void TestEndOnAddsAnEndingEvent(void) {
  iya_http_server *server = NULL;
  Stub *stub = stub_open(&server);
  EndState ended;
  memset(&ended, 0, sizeof ended);
  pthread_mutex_init(&ended.mu, NULL);
  iya_wsfed_receiver *receiver = must_receiver(stub->base, remember_end, &ended, NULL, NULL);
  must_start(receiver);
  iya_wsfed_receiver_stop(receiver);
  /* 18446744073709552 s is 2^64 ms and 384 ms: unclamped, the product
     wraps to 384 ms, and the row would be gone after half a second. */
  iya_wsfed_receiver_set_session_lifetimes(receiver, 18446744073709552LL, 18446744073709552LL);
  track_login(receiver, "L-d1", "dora", "IDP-D1");
  track_login(receiver, "L-e1", "eve", "IDP-E1");
  usleep(600000);
  if (!iya_wsfed_receiver_is_tracked(receiver, "L-d1")) die("a clamped lifetime did not track");
  char *dora = aprintf("{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:dora\"}", stub->base);
  const char *change = "\"credential_type\":\"password\",\"change_type\":\"update\"";
  free(stub_put(stub, ev("credential_change"), dora, change, NULL, NULL, NULL));
  must_poll(receiver);
  if (ended.n != 0 || !iya_wsfed_receiver_is_tracked(receiver, "L-d1")) die("credential-change ended a session by default");
  iya_wsfed_receiver_end_on(receiver, ev("credential_change"), 1);
  free(stub_put(stub, ev("credential_change"), dora, change, NULL, NULL, NULL));
  must_poll(receiver);
  if (ended.n != 1 || ended.counts[0] != 1 || strcmp(ended.ids[0][0], "L-d1") != 0) dief("end_on: ended %d", ended.n);
  if (iya_wsfed_receiver_is_tracked(receiver, "L-d1")) die("the ended session is still tracked");
  if (!iya_wsfed_receiver_is_tracked(receiver, "L-e1")) die("another person's session went");
  iya_wsfed_receiver_end_on(receiver, ev("credential_change"), 0);
  track_login(receiver, "L-d2", "dora", "IDP-D2");
  free(stub_put(stub, ev("credential_change"), dora, change, NULL, NULL, NULL));
  must_poll(receiver);
  if (ended.n != 1 || !iya_wsfed_receiver_is_tracked(receiver, "L-d2")) die("end_on 0 did not opt the event out");
  iya_wsfed_receiver_free(receiver);
  free(dora);
  pthread_mutex_destroy(&ended.mu);
  stub_close(stub, server);
}

/* An account-wide event whose subject is complex {user, session} ends every
   session of the user, and one naming only a session ends every session of
   that session's person; session-revoked alone narrows to the session. */
void TestAccountEventEndsEverySession(void) {
  const char *events[] = {"account_disabled", "credential_compromise", "session_revoked"};
  for (int e = 0; e < 3; e++) {
    for (int only_session = 0; only_session < 2; only_session++) {
      if (e == 2 && only_session) continue;
      iya_http_server *server = NULL;
      Stub *stub = stub_open(&server);
      EndState ended;
      memset(&ended, 0, sizeof ended);
      pthread_mutex_init(&ended.mu, NULL);
      iya_wsfed_receiver *receiver = must_receiver(stub->base, remember_end, &ended, NULL, NULL);
      must_start(receiver);
      iya_wsfed_receiver_stop(receiver);
      track_login(receiver, "L-f1", "fay", "IDP-F1");
      track_login(receiver, "L-f2", "fay", "IDP-F2");
      track_login(receiver, "L-g1", "gus", "IDP-G1");
      char *subject = only_session
                          ? strdup("{\"format\":\"complex\",\"session\":{\"format\":\"opaque\",\"id\":\"IDP-F1\"}}")
                          : aprintf("{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:fay\"},"
                                    "\"session\":{\"format\":\"opaque\",\"id\":\"IDP-F1\"}}",
                                    stub->base);
      const char *fields = e == 1 ? "\"credential_type\":\"password\"" : NULL;
      free(stub_put(stub, ev(events[e]), subject, fields, NULL, NULL, NULL));
      must_poll(receiver);
      int want = e == 2 ? 1 : 2;
      if (ended.n != 1 || ended.counts[0] != want) dief("%s/%d: ended %d of %d", events[e], only_session, ended.n ? ended.counts[0] : 0, want);
      int f1 = iya_wsfed_receiver_is_tracked(receiver, "L-f1");
      int f2 = iya_wsfed_receiver_is_tracked(receiver, "L-f2");
      if (f1 || (e == 2 ? !f2 : f2)) dief("%s/%d: wrong sessions ended", events[e], only_session);
      if (!iya_wsfed_receiver_is_tracked(receiver, "L-g1")) dief("%s/%d: another person's session went", events[e], only_session);
      iya_wsfed_receiver_free(receiver);
      free(subject);
      pthread_mutex_destroy(&ended.mu);
      stub_close(stub, server);
    }
  }
}

// A SET that arrives late ends only the sessions begun at or before its iat
// plus 60 s: a sign-in made after it stays.
void TestLateSetKeepsLaterSignIn(void) {
  iya_http_server *server = NULL;
  Stub *stub = stub_open(&server);
  EndState ended;
  memset(&ended, 0, sizeof ended);
  pthread_mutex_init(&ended.mu, NULL);
  iya_wsfed_receiver *receiver = must_receiver(stub->base, remember_end, &ended, NULL, NULL);
  must_start(receiver);
  iya_wsfed_receiver_stop(receiver);
  track_login(receiver, "L-h1", "hal", "IDP-H1");
  char *subject = aprintf("{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:hal\"}", stub->base);
  g_iat_offset = -120;
  char *late = stub_put(stub, ev("account_disabled"), subject, NULL, NULL, NULL, NULL);
  g_iat_offset = 0;
  must_poll(receiver);
  must_poll(receiver);  // the acknowledgement goes with the next poll
  if (!stub_has(stub, 0, late)) die("the late SET was not acknowledged");
  if (!iya_wsfed_receiver_is_tracked(receiver, "L-h1")) die("a late SET ended a sign-in made after it");
  if (ended.n != 0) die("on_end was called for a late SET");
  char *now = stub_put(stub, ev("account_disabled"), subject, NULL, NULL, NULL, NULL);
  must_poll(receiver);
  must_poll(receiver);
  if (!stub_has(stub, 0, now)) die("the SET was not acknowledged");
  if (iya_wsfed_receiver_is_tracked(receiver, "L-h1")) die("a SET issued after the sign-in did not end it");
  free(late);
  free(now);
  free(subject);
  iya_wsfed_receiver_free(receiver);
  pthread_mutex_destroy(&ended.mu);
  stub_close(stub, server);
}

void TestForgedSetsAreReported(void) {
  iya_http_server *server = NULL;
  Stub *stub = stub_open(&server);
  EndState ended;
  memset(&ended, 0, sizeof ended);
  pthread_mutex_init(&ended.mu, NULL);
  iya_wsfed_receiver *receiver = must_receiver(stub->base, remember_end, &ended, NULL, NULL);
  must_start(receiver);
  iya_wsfed_receiver_stop(receiver);
  track_login(receiver, "L-c1", "carol", "IDP-C1");
  char *subject = aprintf(
      "{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:carol\"},\"session\":{\"format\":\"opaque\",\"id\":\"IDP-C1\"}}",
      stub->base);
  char *forged = stub_put(stub, ev("session_revoked"), subject, NULL, stub->other, NULL, NULL);
  char *mis = stub_put(stub, ev("session_revoked"), subject, NULL, NULL, "someone-else", NULL);
  char *foreign = stub_put(stub, ev("session_revoked"), subject, NULL, NULL, NULL, "https://evil.example");
  must_poll(receiver);
  int people = iya_wsfed_receiver_person_count(receiver, "urn:uuid:carol");
  char *only = iya_wsfed_receiver_person_id(receiver, "urn:uuid:carol", 0);
  if (ended.n != 0 || people != 1 || !only || strcmp(only, "L-c1") != 0) die("session stayed");
  if (iya_wsfed_receiver_person_id(receiver, "urn:uuid:carol", 1) != NULL) die("past the end is NULL");
  iya_wsfed_string_free(only);
  must_poll(receiver);
  if (!stub_has(stub, 1, forged) || !stub_has(stub, 1, mis) || !stub_has(stub, 1, foreign)) die("setErrs");
  iya_wsfed_receiver_free(receiver);
  free(subject);
  free(forged);
  free(mis);
  free(foreign);
  pthread_mutex_destroy(&ended.mu);
  stub_close(stub, server);
}

void TestEventCatalog(void) {
  if (iya_wsfed_caep_count() != 8 || iya_wsfed_risc_count() != 14) dief("catalog %d %d", iya_wsfed_caep_count(), iya_wsfed_risc_count());
  if (!iya_wsfed_caep_has(ev("risk_level_change")) || !iya_wsfed_risc_has(ev("opt_out_effective"))) die("names");
}

static int end_down(const iya_wsfed_event *event, void *user, char *err, size_t err_len) {
  (void)event;
  (void)user;
  snprintf(err, err_len, "store down");
  return 1;
}

static int handler_bug(const iya_wsfed_event *event, void *user, char *err, size_t err_len) {
  (void)event;
  (void)user;
  snprintf(err, err_len, "handler bug");
  return 1;
}

static void capture_log(const char *level, const char *message, void *user) {
  if (!level || strcmp(level, "error") != 0) return;
  LogState *st = user;
  pthread_mutex_lock(&st->mu);
  if (st->n < 16) snprintf(st->msg[st->n++], 1024, "%s", message ? message : "");
  pthread_mutex_unlock(&st->mu);
}

void TestHandlerAndOnEndErrorsAreStillAcknowledged(void) {
  iya_http_server *server = NULL;
  Stub *stub = stub_open(&server);
  SeenState seen;
  LogState log;
  memset(&seen, 0, sizeof seen);
  memset(&log, 0, sizeof log);
  pthread_mutex_init(&seen.mu, NULL);
  pthread_mutex_init(&log.mu, NULL);
  iya_wsfed_receiver *receiver = must_receiver(stub->base, end_down, NULL, capture_log, &log);
  iya_wsfed_receiver_on(receiver, ev("credential_change"), handler_bug, NULL);
  iya_wsfed_receiver_on(receiver, "*", remember_seen, &seen);
  must_start(receiver);
  iya_wsfed_receiver_stop(receiver);
  track_login(receiver, "L-d1", "dave", "IDP-D1");
  char *user = aprintf("{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:dave\"}}", stub->base);
  char *session = aprintf(
      "{\"format\":\"complex\",\"user\":{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:dave\"},\"session\":{\"format\":\"opaque\",\"id\":\"IDP-D1\"}}",
      stub->base);
  char *j1 = stub_put(stub, ev("credential_change"), user, "\"credential_type\":\"password\",\"change_type\":\"update\"", NULL, NULL, NULL);
  char *j2 = stub_put(stub, ev("session_revoked"), session, NULL, NULL, NULL, NULL);
  for (int i = 0; i < 3; i++) must_poll(receiver);
  if (!stub_has(stub, 0, j1) || !stub_has(stub, 0, j2)) die("acks");
  if (stub_has(stub, 1, j1) || stub_has(stub, 1, j2)) die("errs");
  /* The receiver's own rows go first, whatever the callback does. */
  if (iya_wsfed_receiver_is_tracked(receiver, "L-d1")) die("a throwing onEndSessions kept the tracked row");
  int saw1 = 0, saw2 = 0;
  for (int i = 0; i < seen.n; i++) {
    if (strcmp(seen.jti[i], j1) == 0) saw1 = 1;
    if (strcmp(seen.jti[i], j2) == 0) saw2 = 1;
  }
  if (!saw1 || !saw2) die("seen");
  int handler = 0, ended = 0;
  for (int i = 0; i < log.n; i++) {
    if (strstr(log.msg[i], "handler for") && strstr(log.msg[i], "credential-change") && strstr(log.msg[i], "threw")) handler = 1;
    if (strstr(log.msg[i], "onEndSessions threw")) ended = 1;
  }
  if (!handler || !ended) die(log.n ? log.msg[0] : "no log");
  iya_wsfed_receiver_free(receiver);
  free(user);
  free(session);
  free(j1);
  free(j2);
  pthread_mutex_destroy(&seen.mu);
  pthread_mutex_destroy(&log.mu);
  stub_close(stub, server);
}

typedef struct PollJob {
  iya_wsfed_receiver *receiver;
  int rc;
} PollJob;

static void *poll_thread(void *arg) {
  PollJob *job = arg;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  int more = 0;
  job->rc = iya_wsfed_receiver_poll(job->receiver, &more, &err);
  return NULL;
}

void TestOverlappingPollsHandleASetOnce(void) {
  iya_http_server *server = NULL;
  Stub *stub = stub_open(&server);
  SeenState seen;
  memset(&seen, 0, sizeof seen);
  pthread_mutex_init(&seen.mu, NULL);
  iya_wsfed_receiver *receiver = must_receiver(stub->base, end_ok, NULL, NULL, NULL);
  iya_wsfed_receiver_on(receiver, "*", remember_seen, &seen);
  must_start(receiver);
  iya_wsfed_receiver_stop(receiver);
  char *subject = aprintf("{\"format\":\"iss_sub\",\"iss\":\"%s\",\"sub\":\"urn:uuid:erin\"}", stub->base);
  char *jti = stub_put(stub, ev("account_enabled"), subject, NULL, NULL, NULL, NULL);
  PollJob jobs[3];
  pthread_t threads[3];
  for (int i = 0; i < 3; i++) {
    jobs[i].receiver = receiver;
    jobs[i].rc = -1;
    if (pthread_create(&threads[i], NULL, poll_thread, &jobs[i]) != 0) die("thread");
  }
  for (int i = 0; i < 3; i++) pthread_join(threads[i], NULL);
  for (int i = 0; i < 3; i++) {
    if (jobs[i].rc != 0) die("overlap poll");
  }
  must_poll(receiver);
  int count = 0;
  for (int i = 0; i < seen.n; i++) {
    if (strcmp(seen.jti[i], jti) == 0) count++;
  }
  if (count != 1) dief("handled %d", count);
  iya_wsfed_receiver_free(receiver);
  free(subject);
  free(jti);
  pthread_mutex_destroy(&seen.mu);
  stub_close(stub, server);
}

/* Plain http off loopback (#14). These run inside two registered tests:
 * PlainHttpMetadataChecks() from TestReadsTheSecurityTokenServiceRole
 * (suite.c), and PlainHttpTransmitterChecks() from
 * TestRefusesATransmitterWithoutPollDelivery below. Each fetch (metadata, the
 * transmitter's configuration and JWKS) is refused before a connection is
 * opened. http://example.com names a host off this machine;
 * http://0.0.0.0:<port> is not loopback either, but Linux delivers it to a
 * socket on 127.0.0.1, so a listener there shows whether the library opened a
 * connection at all. */
typedef struct {
  int fd;
  int port;
} Tripwire;

static Tripwire tripwire_open(void) {
  Tripwire t = {-1, 0};
  t.fd = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  memset(&addr, 0, sizeof addr);
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (t.fd < 0 || bind(t.fd, (struct sockaddr *)&addr, sizeof addr) != 0 || listen(t.fd, 8) != 0) die("tripwire");
  socklen_t len = sizeof addr;
  getsockname(t.fd, (struct sockaddr *)&addr, &len);
  t.port = ntohs(addr.sin_port);
  return t;
}

/* Dies when a connection is waiting to be accepted, then closes the listener. */
static void tripwire_close_untouched(Tripwire *t) {
  fd_set fds;
  FD_ZERO(&fds);
  FD_SET(t->fd, &fds);
  struct timeval tv = {0, 200000};
  int waiting = select(t->fd + 1, &fds, NULL, NULL, &tv) > 0;
  close(t->fd);
  if (waiting) die("a connection was opened");
}

static void expect_plain_refusal(const iya_wsfed_error *err, const char *code, const char *host, const char *secret) {
  char *want = aprintf("http://%s is refused: plain http is allowed only to a loopback host", host);
  int ok = strcmp(err->code, code) == 0 && strncmp(err->message, want, strlen(want)) == 0 && msg_has(err->message, "use https");
  free(want);
  if (!ok) dief("plain http: code %s want %s: %s", err->code, code, err->message);
  if (secret && msg_has(err->message, secret)) dief("the secret is in the message: %s", err->message);
  if (msg_has(err->message, "/md") || msg_has(err->message, "/jwks") || msg_has(err->message, "?")) dief("path or query in %s", err->message);
}

static void expect_unsafe(const iya_wsfed_error *err, const char *code) {
  if (strcmp(err->code, code) != 0 || !msg_has(err->message, "whitespace or a control character")) dief("unsafe URL: %s %s", err->code, err->message);
}

/* Creates a relying party whose idpMetadata is `source` (a JSON string body) and requires it to fail. */
static void party_fails(const char *source, iya_wsfed_error *err) {
  char *json = cfg_json(source, 1, NULL);
  memset(err, 0, sizeof *err);
  iya_wsfed_party *party = iya_wsfed_party_create(json, "", err);
  free(json);
  if (party) {
    iya_wsfed_party_free(party);
    dief("metadata at %s was read", source);
  }
}

static char *read_all(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) die(path);
  fseek(f, 0, SEEK_END);
  long n = ftell(f);
  fseek(f, 0, SEEK_SET);
  char *out = malloc((size_t)n + 1);
  if (fread(out, 1, (size_t)n, f) != (size_t)n) die("read");
  out[n] = 0;
  fclose(f);
  return out;
}

static void meta_handle(const char *method, const char *target, const char *body, void *user, int *status,
                        char **response_body) {
  (void)method;
  (void)target;
  (void)body;
  *status = 200;
  *response_body = strdup((const char *)user);
}

static void metadata_over(const char *host) {
  char *xml = read_all(default_meta_path());
  int port = 0;
  iya_http_server *server = iya_http_serve(meta_handle, xml, &port);
  if (!server || port <= 0) die("metadata server");
  char *url = aprintf("http://%s:%d/md", host, port);
  char *json = cfg_json(url, 1, NULL);
  iya_wsfed_party *party = must_party(json);
  if (strcmp(iya_wsfed_party_idp_entity(party), IDP_ENTITY) != 0) dief("entity over %s", host);
  iya_wsfed_party_free(party);
  free(json);
  free(url);
  iya_http_server_close(server);
  free(xml);
}

void PlainHttpMetadataChecks(void) {
  iya_wsfed_error err;
  party_fails("http://example.com/md?x=1", &err);
  expect_plain_refusal(&err, "metadata", "example.com", NULL);
  Tripwire t = tripwire_open();
  char *url = aprintf("http://0.0.0.0:%d/md", t.port);
  char *host = aprintf("0.0.0.0:%d", t.port);
  party_fails(url, &err);
  expect_plain_refusal(&err, "metadata", host, NULL);
  free(url);
  free(host);
  /* Userinfo is never loopback, and never in the message. */
  url = aprintf("http://localhost:%d@example.com/md", t.port);
  party_fails(url, &err);
  expect_plain_refusal(&err, "metadata", "example.com", NULL);
  free(url);
  url = aprintf("http://alice:s3cret-pw@localhost:%d/md", t.port);
  host = aprintf("localhost:%d", t.port);
  party_fails(url, &err);
  expect_plain_refusal(&err, "metadata", host, "s3cret-pw");
  if (msg_has(err.message, "alice")) die("the user name is in the message");
  free(url);
  free(host);
  /* Whitespace or a control character anywhere (JSON escapes; the
   * configuration trims only the ends). */
  const char *unsafe[] = {"http://127.0.0.1:%d/m\\td", "http://127.0.0.1:%d/m\\nd", "https://127.0.0.1:%d/m d",
                          "http://127.0.0.1:%d/m\\u007fd"};
  for (size_t i = 0; i < sizeof unsafe / sizeof unsafe[0]; i++) {
    url = aprintf(unsafe[i], t.port);
    party_fails(url, &err);
    expect_unsafe(&err, "metadata");
    free(url);
  }
  tripwire_close_untouched(&t);
  /* Plain http to loopback still works: 127.0.0.1 and localhost. */
  metadata_over("127.0.0.1");
  metadata_over("localhost");
  /* https is not touched by the rule: a closed port fails as a connection
   * failure, not as a refusal of plain http. */
  party_fails("https://127.0.0.1:1/md", &err);
  if (strcmp(err.code, "metadata") != 0 || msg_has(err.message, "plain http")) dief("https: %s %s", err.code, err.message);
}

static void transmitter_refused(const char *transmitter, const char *host, const char *secret) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_wsfed_receiver *receiver = iya_wsfed_receiver_new(transmitter, end_ok, NULL, 60000, NULL, NULL, &err);
  if (!receiver) die(err.message);
  memset(&err, 0, sizeof err);
  if (iya_wsfed_receiver_start(receiver, &err) == 0) dief("the receiver started at %s", transmitter);
  if (host) expect_plain_refusal(&err, "ssf", host, secret);
  else expect_unsafe(&err, "ssf");
  iya_wsfed_receiver_free(receiver);
}

/* A loopback transmitter whose configuration names `user` as its jwks_uri. */
static void jwks_naming_handle(const char *method, const char *target, const char *body, void *user, int *status,
                               char **response_body) {
  (void)method;
  (void)body;
  *status = 200;
  if (target && strcmp(target, "/.well-known/ssf-configuration") == 0) {
    *response_body = aprintf(
        "{\"issuer\":\"http://127.0.0.1\",\"jwks_uri\":\"%s\",\"configuration_endpoint\":\"http://127.0.0.1:1/ssf/stream\","
        "\"delivery_methods_supported\":[\"urn:ietf:rfc:8936\"]}",
        (const char *)user);
  } else {
    *response_body = strdup("{}");
  }
}

static void jwks_refused(const char *jwks_uri, const char *host) {
  int port = 0;
  iya_http_server *server = iya_http_serve(jwks_naming_handle, (void *)jwks_uri, &port);
  if (!server || port <= 0) die("transmitter stub");
  char *base = aprintf("http://127.0.0.1:%d", port);
  transmitter_refused(base, host, NULL);
  free(base);
  iya_http_server_close(server);
}

static void PlainHttpTransmitterChecks(void) {
  transmitter_refused("http://example.com:8080", "example.com:8080", NULL);
  jwks_refused("http://example.com/jwks", "example.com");
  Tripwire t = tripwire_open();
  char *url = aprintf("http://0.0.0.0:%d", t.port);
  char *host = aprintf("0.0.0.0:%d", t.port);
  transmitter_refused(url, host, NULL);
  free(url);
  url = aprintf("http://0.0.0.0:%d/jwks", t.port);
  jwks_refused(url, host);
  free(url);
  free(host);
  url = aprintf("http://user:s3cret-pw@127.0.0.1:%d", t.port);
  host = aprintf("127.0.0.1:%d", t.port);
  transmitter_refused(url, host, "s3cret-pw");
  free(url);
  free(host);
  url = aprintf("http://127.0.0.1:%d/m d", t.port);
  transmitter_refused(url, NULL, NULL);
  free(url);
  tripwire_close_untouched(&t);
}

void TestRefusesATransmitterWithoutPollDelivery(void) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_wsfed_receiver *receiver = iya_wsfed_receiver_new("http://127.0.0.1:1", end_ok, NULL, 60000, NULL, NULL, &err);
  if (!receiver) die(err.message);
  memset(&err, 0, sizeof err);
  int rc = iya_wsfed_receiver_start(receiver, &err);
  expect_err(rc != 0, &err, "ssf", "");
  iya_wsfed_receiver_free(receiver);
  PlainHttpTransmitterChecks();
}

static void write_text(const char *path, const char *body) {
  FILE *f = fopen(path, "w");
  if (!f) die(path);
  fputs(body, f);
  fclose(f);
}

void TestConfigureSignalsBehavior(void) {
  char dir[] = "/tmp/wsfedcfgXXXXXX";
  if (!mkdtemp(dir)) die("mkdtemp");
  const char *base_body =
      "{\n"
      "  \"realm\": \"http://localhost:3000/\",\n"
      "  \"replyUrl\": \"http://localhost:3000/wsfed\",\n"
      "  \"privateKey\": \"generated/rp.key\",\n"
      "  \"certificate\": \"generated/rp.crt\",\n"
      "  \"idpMetadata\": \"generated/idp-metadata.xml\",\n"
      "  \"idpCa\": \"generated/idp-ca.pem\"\n"
      "}\n";
  char path[512];
  snprintf(path, sizeof path, "%s/wsfed.json", dir);
  write_text(path, base_body);
  char *with_ssf = aprintf("%s/wsfed-ssf.json", dir);
  char *off = aprintf("%s/off.json", dir);
  char *on = aprintf("%s/on.json", dir);
  char *bad = aprintf("%s/bad.json", dir);
  char *ssf_body = aprintf(
      "{\n  \"realm\": \"http://localhost:3000/\",\n  \"replyUrl\": \"http://localhost:3000/wsfed\",\n"
      "  \"privateKey\": \"generated/rp.key\",\n  \"certificate\": \"generated/rp.crt\",\n"
      "  \"idpMetadata\": \"generated/idp-metadata.xml\",\n  \"idpCa\": \"generated/idp-ca.pem\",\n"
      "  \"ssf\": {\"transmitter\": \"https://localhost:8081\"}\n}\n");
  char *off_body = aprintf(
      "{\n  \"realm\": \"http://localhost:3000/\",\n  \"replyUrl\": \"http://localhost:3000/wsfed\",\n"
      "  \"privateKey\": \"generated/rp.key\",\n  \"certificate\": \"generated/rp.crt\",\n"
      "  \"idpMetadata\": \"generated/idp-metadata.xml\",\n  \"idpCa\": \"generated/idp-ca.pem\",\n"
      "  \"signals\": false,\n  \"ssf\": {\"transmitter\": \"https://localhost:8081\"}\n}\n");
  char *on_body = aprintf(
      "{\n  \"realm\": \"http://localhost:3000/\",\n  \"replyUrl\": \"http://localhost:3000/wsfed\",\n"
      "  \"privateKey\": \"generated/rp.key\",\n  \"certificate\": \"generated/rp.crt\",\n"
      "  \"idpMetadata\": \"generated/idp-metadata.xml\",\n  \"idpCa\": \"generated/idp-ca.pem\",\n"
      "  \"signals\": true,\n  \"ssf\": {\"transmitter\": \"https://localhost:8081\"}\n}\n");
  char *bad_body = aprintf(
      "{\n  \"realm\": \"http://localhost:3000/\",\n  \"replyUrl\": \"http://localhost:3000/wsfed\",\n"
      "  \"privateKey\": \"generated/rp.key\",\n  \"certificate\": \"generated/rp.crt\",\n"
      "  \"idpMetadata\": \"generated/idp-metadata.xml\",\n  \"idpCa\": \"generated/idp-ca.pem\",\n"
      "  \"signals\": \"no\"\n}\n");
  write_text(with_ssf, ssf_body);
  write_text(off, off_body);
  write_text(on, on_body);
  write_text(bad, bad_body);
  char cwd[512];
  if (!getcwd(cwd, sizeof cwd)) die("cwd");
  char *check = aprintf("%s/check.py", dir);
  write_text(check,
             "import sys\n"
             "sys.path.insert(0, sys.argv[1])\n"
             "from configure_iya_sts import files_of, plan_for\n"
             "base, with_ssf, off, on, bad = sys.argv[2:]\n"
             "files = files_of(base)\n"
             "ssf = files_of(with_ssf)\n"
             "assert any(call[\"path\"].endswith(\"/applications/issue-tls-client-certificate\") for call in plan_for(ssf, \"https://localhost:8081\", \"\"))\n"
             "assert not any(call[\"path\"].endswith(\"/applications/add-certificate\") for call in plan_for(ssf, \"https://localhost:8081\", \"\"))\n"
             "assert not any(call[\"path\"].endswith(\"/applications/issue-tls-client-certificate\") for call in plan_for(files, \"https://localhost:8081\", \"\"))\n"
             "off_files = files_of(off)\n"
             "assert off_files[\"signals\"] is False\n"
             "assert off_files[\"ssf_transmitter\"] == \"https://localhost:8081\"\n"
             "assert off_files[\"realm\"] == \"http://localhost:3000/\"\n"
             "assert off_files[\"reply_url\"] == \"http://localhost:3000/wsfed\"\n"
             "assert not any(call[\"path\"].endswith(\"/applications/issue-tls-client-certificate\") for call in plan_for(off_files, \"https://localhost:8081\", \"\"))\n"
             "assert not any(call[\"path\"].endswith(\"/roles/add-member\") for call in plan_for(off_files, \"https://localhost:8081\", \"\"))\n"
             "assert \"signals\" not in files_of(on)\n"
             "assert any(call[\"path\"].endswith(\"/applications/issue-tls-client-certificate\") for call in plan_for(files_of(on), \"https://localhost:8081\", \"\"))\n"
             "assert not any(call[\"path\"].endswith(\"/applications/add-certificate\") for call in plan_for(files_of(on), \"https://localhost:8081\", \"\"))\n"
             "try:\n"
             "    files_of(bad)\n"
             "except ValueError as err:\n"
             "    assert str(err) == \"signals must be true or false\", str(err)\n"
             "else:\n"
             "    raise SystemExit(\"signals string was accepted\")\n"
             "print(\"ok\")\n");
  char *cmd = aprintf("python3 %s %s/scripts %s %s %s %s %s > %s/out.txt 2>&1", check, cwd, path, with_ssf, off, on, bad, dir);
  int rc = system(cmd);
  if (rc != 0) {
    FILE *out = fopen(aprintf("%s/out.txt", dir), "r");
    char buf[2048];
    buf[0] = 0;
    if (out) {
      size_t n = fread(buf, 1, sizeof buf - 1, out);
      buf[n] = 0;
      fclose(out);
    }
    dief("configure %d %s", rc, buf);
  }
  free(with_ssf);
  free(off);
  free(on);
  free(bad);
  free(ssf_body);
  free(off_body);
  free(on_body);
  free(bad_body);
  free(check);
  free(cmd);
}

static const unsigned char kSkiOid[] = {0x06, 0x03, 0x55, 0x1d, 0x0e};
static const unsigned char kAkiOid[] = {0x06, 0x03, 0x55, 0x1d, 0x23};

static int key_id_after(const unsigned char *der, int len, const unsigned char *oid, int oid_len, unsigned char out[20]) {
  for (int i = 0; i + oid_len < len; i++) {
    if (memcmp(der + i, oid, (size_t)oid_len) != 0) continue;
    const unsigned char *rest = der + i + oid_len;
    int rest_len = len - (i + oid_len);
    for (int j = 0; j + 21 <= rest_len; j++) {
      if (rest[j] == 0x14) {
        memcpy(out, rest + j + 1, 20);
        return 1;
      }
    }
    return 0;
  }
  return 0;
}

static X509 *cert_from_pem(const char *pem) {
  BIO *bio = BIO_new_mem_buf(pem, -1);
  X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (!cert) die("cert");
  return cert;
}

static void sha1_public(const char *key_pem, unsigned char out[20]) {
  BIO *bio = BIO_new_mem_buf(key_pem, -1);
  EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (!key) die("key");
  unsigned char *pkcs1 = NULL;
  int n = i2d_PublicKey(key, &pkcs1);
  EVP_PKEY_free(key);
  if (n <= 0 || !pkcs1) die("spki");
  SHA1(pkcs1, (size_t)n, out);
  OPENSSL_free(pkcs1);
}

static char *subject_rfc2253(X509 *cert) {
  BIO *bio = BIO_new(BIO_s_mem());
  X509_NAME_print_ex(bio, X509_get_subject_name(cert), 0, XN_FLAG_RFC2253);
  char *data = NULL;
  long len = BIO_get_mem_data(bio, &data);
  char *out = strndup(data && len > 0 ? data : "", len > 0 ? (size_t)len : 0);
  BIO_free(bio);
  return out;
}

static char *common_name_of(X509 *cert) {
  X509_NAME *name = X509_get_subject_name(cert);
  int idx = X509_NAME_get_index_by_NID(name, NID_commonName, -1);
  if (idx < 0) return strdup("");
  ASN1_STRING *str = X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, idx));
  unsigned char *utf = NULL;
  int n = ASN1_STRING_to_UTF8(&utf, str);
  char *out = n > 0 ? strndup((char *)utf, (size_t)n) : strdup("");
  if (utf) OPENSSL_free(utf);
  return out;
}

static void expect_key_ids(const char *key_pem, const char *cert_pem) {
  unsigned char want[20], ski[20], aki[20];
  sha1_public(key_pem, want);
  X509 *cert = cert_from_pem(cert_pem);
  unsigned char *der = NULL;
  int n = i2d_X509(cert, &der);
  X509_free(cert);
  if (n <= 0 || !der) die("der");
  if (!key_id_after(der, n, kSkiOid, (int)sizeof kSkiOid, ski) || !key_id_after(der, n, kAkiOid, (int)sizeof kAkiOid, aki) ||
      memcmp(ski, want, 20) != 0 || memcmp(aki, want, 20) != 0) {
    die("key id");
  }
  OPENSSL_free(der);
}

void TestSignsItselfAndNamesItsKey(void) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_wsfed_keypair *pair = iya_wsfed_generate_keys("rp", 30, 2048, &err);
  if (!pair) die(err.message);
  X509 *cert = cert_from_pem(iya_wsfed_keypair_cert(pair));
  EVP_PKEY *pub = X509_get_pubkey(cert);
  if (X509_verify(cert, pub) != 1) die("signature");
  EVP_PKEY_free(pub);
  X509_free(cert);
  expect_key_ids(iya_wsfed_keypair_key(pair), iya_wsfed_keypair_cert(pair));
  iya_wsfed_keypair_free(pair);
}

void TestTwoCertificatesOfOneNameHaveDifferentKeyIdentifiers(void) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_wsfed_keypair *one = iya_wsfed_generate_keys("localhost:3000", 30, 2048, &err);
  if (!one) die(err.message);
  memset(&err, 0, sizeof err);
  iya_wsfed_keypair *two = iya_wsfed_generate_keys("localhost:3000", 30, 2048, &err);
  if (!two) die(err.message);
  X509 *a = cert_from_pem(iya_wsfed_keypair_cert(one));
  X509 *b = cert_from_pem(iya_wsfed_keypair_cert(two));
  char *as = subject_rfc2253(a);
  char *bs = subject_rfc2253(b);
  char *ac = common_name_of(a);
  char *bc = common_name_of(b);
  if (strcmp(as, bs) != 0 || strcmp(ac, "localhost:3000") != 0 || strcmp(bc, "localhost:3000") != 0) dief("subject %s %s", as, bs);
  unsigned char *da = NULL;
  unsigned char *db = NULL;
  int na = i2d_X509(a, &da);
  int nb = i2d_X509(b, &db);
  unsigned char ska[20], skb[20];
  if (!key_id_after(da, na, kSkiOid, (int)sizeof kSkiOid, ska) || !key_id_after(db, nb, kSkiOid, (int)sizeof kSkiOid, skb) ||
      memcmp(ska, skb, 20) == 0) {
    die("same key id");
  }
  OPENSSL_free(da);
  OPENSSL_free(db);
  X509_free(a);
  X509_free(b);
  free(as);
  free(bs);
  free(ac);
  free(bc);
  iya_wsfed_keypair_free(one);
  iya_wsfed_keypair_free(two);
}

void TestGenerateKeysNamesTheCertificateAfterTheRealm(void) {
  char dir[] = "/tmp/wsfedkeyXXXXXX";
  if (!mkdtemp(dir)) die("mkdtemp");
  char *config = aprintf("%s/wsfed.json", dir);
  write_text(config,
             "{\"realm\":\"http://localhost:3000/\",\"replyUrl\":\"http://localhost:3000/wsfed\",\"idpMetadata\":\"x\","
             "\"privateKey\":\"k.pem\",\"certificate\":\"c.pem\"}");
  char *argv[] = {"generate-keys", "--config", config, "--bits", "2048"};
  if (iya_wsfed_cli(5, argv) != 0) die("generate-keys");
  char *cert_path = aprintf("%s/c.pem", dir);
  FILE *f = fopen(cert_path, "r");
  if (!f) die("c.pem");
  char pem[8192];
  size_t n = fread(pem, 1, sizeof pem - 1, f);
  pem[n] = 0;
  fclose(f);
  X509 *cert = cert_from_pem(pem);
  char *subject = subject_rfc2253(cert);
  char *cn = common_name_of(cert);
  const char *want = "CN=wsfed-caep-c demo RP,OU=http://localhost:3000/";
  const char *cn_want = "wsfed-caep-c demo RP";
  if (strcmp(subject, want) != 0 || strcmp(cn, cn_want) != 0) dief("subject %s cn %s", subject, cn);
  X509_free(cert);
  free(subject);
  free(cn);
  free(cert_path);
  free(config);
}

static void cookie_of(const iya_http_response *response, const char *name, char *out, size_t n) {
  out[0] = 0;
  int count = iya_http_header_count(response, "set-cookie");
  for (int i = 0; i < count; i++) {
    const char *raw = iya_http_header_at(response, "set-cookie", i);
    if (!raw) continue;
    char buf[2048];
    snprintf(buf, sizeof buf, "%s", raw);
    char *semi = strchr(buf, ';');
    if (semi) *semi = 0;
    char *eq = strchr(buf, '=');
    if (!eq) continue;
    *eq = 0;
    if (strcmp(buf, name) == 0) {
      snprintf(out, n, "%s", eq + 1);
      return;
    }
  }
}

static iya_http_response *http_must(const char *method, const char *url, const char *type, const char *body, const char *cookie) {
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_http_response *response = iya_http_call(method, url, type, body, cookie, &err);
  if (!response) die(err.message[0] ? err.message : "http");
  return response;
}

void TestSignInCleanupAndLogout(void) {
  char *json = cfg_json(default_meta_path(), 1, NULL);
  iya_wsfed_party *party = must_party(json);
  free(json);
  iya_wsfed_app *app = iya_wsfed_app_new(party);
  iya_wsfed_party_free(party);
  if (!app) die("app");
  int port = 0;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_app_listen(app, &port, &err) != 0) die(err.message);
  char *base = aprintf("http://127.0.0.1:%d", port);
  char *health_url = aprintf("%s/healthz", base);
  iya_http_response *health = http_must("GET", health_url, "", "", "");
  if (iya_http_status(health) != 200 || strcmp(iya_http_body(health), "ok") != 0) die(iya_http_body(health));
  iya_http_response_free(health);
  char *login_url = aprintf("%s/login", base);
  iya_http_response *login = http_must("GET", login_url, "", "", "");
  if (iya_http_status(login) != 302) dief("login %d", iya_http_status(login));
  const char *location = iya_http_header_at(login, "location", 0);
  if (!location || strncmp(location, "https://idp.test/wsfed?", strlen("https://idp.test/wsfed?")) != 0) die(location ? location : "location");
  char *wa = query_get(location, "wa");
  char *wctx = query_get(location, "wctx");
  if (!wa || strcmp(wa, "wsignin1.0") != 0 || !wctx) die("query");
  char pending[512];
  cookie_of(login, "wsfed_caep_c_pending", pending, sizeof pending);
  if (!pending[0]) die("pending");
  char cookie[640];
  snprintf(cookie, sizeof cookie, "wsfed_caep_c_pending=%s", pending);
  char *made = signed_assertion(NULL, NULL, 0);
  char *result = wresult_xml(made, NULL, NULL, NULL, 0, 0);
  char *form = form_body(result, wctx);
  char *reply_url = aprintf("%s/wsfed", base);
  iya_http_response *reply = http_must("POST", reply_url, "application/x-www-form-urlencoded", form, cookie);
  if (iya_http_status(reply) != 303) dief("reply %d %s", iya_http_status(reply), iya_http_body(reply));
  char sid[512];
  cookie_of(reply, "wsfed_caep_c_sid", sid, sizeof sid);
  if (!sid[0]) die("wsfed_caep_c_sid");
  char sid_cookie[640];
  snprintf(sid_cookie, sizeof sid_cookie, "wsfed_caep_c_sid=%s", sid);
  char *home_url = aprintf("%s/", base);
  iya_http_response *home = http_must("GET", home_url, "", "", sid_cookie);
  if (!contains(iya_http_body(home), "Signed in as <strong>alice-1234</strong>") || !contains(iya_http_body(home), "https://idp.test"))
    die(iya_http_body(home));
  if (!contains(iya_http_body(home), "role=\"tablist\"") || !contains(iya_http_body(home), ">Identity<") ||
      !contains(iya_http_body(home), "CAEP &amp; RISC events") || !contains(iya_http_body(home), ">Policy enforcement<"))
    die(iya_http_body(home));
  iya_http_response_free(home);
  char *clean_url = aprintf("%s/wsfed?wa=wsignoutcleanup1.0", base);
  iya_http_response *cleanup = http_must("GET", clean_url, "", "", sid_cookie);
  if (!contains(iya_http_header_at(cleanup, "content-type", 0), "image/gif")) die(iya_http_header_at(cleanup, "content-type", 0));
  iya_http_response_free(cleanup);
  home = http_must("GET", home_url, "", "", sid_cookie);
  if (!contains(iya_http_body(home), "Sign in with WS-Federation")) die(iya_http_body(home));
  iya_http_response_free(home);
  char *logout_url = aprintf("%s/logout", base);
  iya_http_response *out = http_must("POST", logout_url, "", "", "");
  const char *out_loc = iya_http_header_at(out, "location", 0);
  char *out_wa = out_loc ? query_get(out_loc, "wa") : NULL;
  if (!out_wa || strcmp(out_wa, "wsignout1.0") != 0) die(out_loc ? out_loc : "logout");
  iya_http_response_free(out);
  iya_http_response *refused = http_must("POST", reply_url, "application/x-www-form-urlencoded", "wa=wsignin1.0&wresult=x&wctx=id%3Dabc", "");
  if (iya_http_status(refused) != 400) dief("refused %d %s", iya_http_status(refused), iya_http_body(refused));
  iya_http_response_free(refused);
  iya_http_response_free(reply);
  iya_http_response_free(login);
  iya_wsfed_app_close(app);
  free(wa);
  free(wctx);
  free(made);
  free(result);
  free(form);
  free(out_wa);
  free(base);
  free(health_url);
  free(login_url);
  free(reply_url);
  free(home_url);
  free(clean_url);
  free(logout_url);
}

void TestLiveStatusReportsTheSignInWithoutTokens(void) {
  char *json = cfg_json(default_meta_path(), 1, NULL);
  iya_wsfed_party *party = must_party(json);
  free(json);
  iya_wsfed_app *app = iya_wsfed_app_new(party);
  iya_wsfed_party_free(party);
  if (!app) die("app");
  int port = 0;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_app_listen(app, &port, &err) != 0) die(err.message);
  char *base = aprintf("http://127.0.0.1:%d", port);
  char *status_url = aprintf("%s/live-status", base);
  iya_http_response *before = http_must("GET", status_url, "", "", "");
  if (iya_http_status(before) != 200 || !contains(iya_http_header_at(before, "content-type", 0), "application/json")) die("status");
  if (strcmp(iya_http_body(before), "{\"signedIn\":false,\"subject\":null,\"receiver\":\"not configured\",\"events\":[]}") != 0)
    die(iya_http_body(before));
  iya_http_response_free(before);
  char *login_url = aprintf("%s/login", base);
  iya_http_response *login = http_must("GET", login_url, "", "", "");
  const char *location = iya_http_header_at(login, "location", 0);
  char *wctx = location ? query_get(location, "wctx") : NULL;
  if (!wctx) die("wctx");
  char pending[512];
  cookie_of(login, "wsfed_caep_c_pending", pending, sizeof pending);
  char cookie[640];
  snprintf(cookie, sizeof cookie, "wsfed_caep_c_pending=%s", pending);
  char *made = signed_assertion(NULL, NULL, 0);
  char *result = wresult_xml(made, NULL, NULL, NULL, 0, 0);
  char *form = form_body(result, wctx);
  char *reply_url = aprintf("%s/wsfed", base);
  iya_http_response *reply = http_must("POST", reply_url, "application/x-www-form-urlencoded", form, cookie);
  if (iya_http_status(reply) != 303) dief("reply %d %s", iya_http_status(reply), iya_http_body(reply));
  char sid[512];
  cookie_of(reply, "wsfed_caep_c_sid", sid, sizeof sid);
  char sid_cookie[640];
  snprintf(sid_cookie, sizeof sid_cookie, "wsfed_caep_c_sid=%s", sid);
  iya_http_response *after = http_must("GET", status_url, "", "", sid_cookie);
  const char *body = iya_http_body(after);
  if (!contains(body, "\"signedIn\":true") || !contains(body, "\"subject\":\"alice-1234\"")) die(body);
  if (contains(body, "Assertion") || contains(body, "wresult") || contains(body, "token")) die(body);
  iya_http_response_free(after);
  iya_http_response *other = http_must("GET", status_url, "", "", "");
  if (!contains(iya_http_body(other), "\"signedIn\":false")) die(iya_http_body(other));
  iya_http_response_free(other);
  iya_http_response_free(reply);
  iya_http_response_free(login);
  iya_wsfed_app_close(app);
  free(wctx);
  free(made);
  free(result);
  free(form);
  free(base);
  free(status_url);
  free(login_url);
  free(reply_url);
}

/* ---- pass 2: generate-keys names, the ssf client pair, the subject index,
   and the PEP's C API ---- */

static char *san_uri_of(X509 *cert) {
  GENERAL_NAMES *names = X509_get_ext_d2i(cert, NID_subject_alt_name, NULL, NULL);
  char *out = strdup("");
  if (!names) return out;
  for (int i = 0; i < sk_GENERAL_NAME_num(names); i++) {
    const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
    if (name->type != GEN_URI) continue;
    free(out);
    out = strndup((const char *)ASN1_STRING_get0_data(name->d.uniformResourceIdentifier),
                  (size_t)ASN1_STRING_length(name->d.uniformResourceIdentifier));
    break;
  }
  GENERAL_NAMES_free(names);
  return out;
}

static X509 *cert_at(const char *path) {
  char *pem = read_all(path);
  if (!pem) dief("%s cannot be read", path);
  X509 *cert = cert_from_pem(pem);
  free(pem);
  return cert;
}

static void expect_name(const char *cert_path, const char *subject_want, const char *uri_want) {
  X509 *cert = cert_at(cert_path);
  char *subject = subject_rfc2253(cert);
  char *uri = san_uri_of(cert);
  if (strcmp(subject, subject_want) != 0 || strcmp(uri, uri_want) != 0) dief("subject %s uri %s", subject, uri);
  free(subject);
  free(uri);
  X509_free(cert);
}

// Rust cli.rs: --realm names the realm, else the configuration's moved as the
// demo moves it (--public-url or PUBLIC_URL replaces the origin, else PORT a
// loopback port), and --cn names the certificate and keeps the OU and SAN.
void TestGenerateKeysTakesARealmAPublicUrlAndKeepsTheNameWithCn(void) {
  unsetenv("PUBLIC_URL");
  unsetenv("PORT");
  char dir[] = "/tmp/wsfedkeyXXXXXX";
  if (!mkdtemp(dir)) die("mkdtemp");
  char *config = aprintf("%s/wsfed.json", dir);
  write_text(config,
             "{\"realm\":\"http://localhost:3000/\",\"replyUrl\":\"http://localhost:3000/wsfed\",\"idpMetadata\":\"x\","
             "\"privateKey\":\"k.pem\",\"certificate\":\"c.pem\"}");
  char *cert_path = aprintf("%s/c.pem", dir);
  char *argv1[] = {"generate-keys", "--config", config, "--bits", "2048", "--cn", "Orders RP", "--public-url",
                   "https://rp.example.com/"};
  if (iya_wsfed_cli(9, argv1) != 0) die("generate-keys --public-url");
  expect_name(cert_path, "CN=Orders RP,OU=https://rp.example.com/", "https://rp.example.com/");
  setenv("PORT", "8443", 1);
  char *argv2[] = {"generate-keys", "--config", config, "--bits", "2048", "--force"};
  if (iya_wsfed_cli(6, argv2) != 0) die("generate-keys PORT");
  expect_name(cert_path, "CN=wsfed-caep-c demo RP,OU=http://localhost:8443/", "http://localhost:8443/");
  setenv("PUBLIC_URL", "https://public.example.org", 1);
  if (iya_wsfed_cli(6, argv2) != 0) die("generate-keys PUBLIC_URL");
  expect_name(cert_path, "CN=wsfed-caep-c demo RP,OU=https://public.example.org/", "https://public.example.org/");
  unsetenv("PUBLIC_URL");
  unsetenv("PORT");
  char *key2 = aprintf("%s/k2.pem", dir);
  char *cert2 = aprintf("%s/c2.pem", dir);
  char *argv3[] = {"generate-keys", "--key", key2, "--cert", cert2, "--bits", "2048", "--realm", "https://r.test/", "--cn",
                   "Named"};
  if (iya_wsfed_cli(11, argv3) != 0) die("generate-keys --realm");
  expect_name(cert2, "CN=Named,OU=https://r.test/", "https://r.test/");
  char *argv4[] = {"generate-keys", "--config", config, "--bits", "2048", "--force", "--realm", "https://given.test/"};
  if (iya_wsfed_cli(8, argv4) != 0) die("generate-keys --realm over --config");
  expect_name(cert_path, "CN=wsfed-caep-c demo RP,OU=https://given.test/", "https://given.test/");
  free(key2);
  free(cert2);
  free(cert_path);
  free(config);
}

static char *json_text(const char *raw) {
  size_t n = strlen(raw);
  char *out = malloc(n * 2 + 3);
  size_t j = 0;
  out[j++] = '"';
  for (size_t i = 0; i < n; i++) {
    if (raw[i] == '\n') {
      out[j++] = '\\';
      out[j++] = 'n';
    } else {
      out[j++] = raw[i];
    }
  }
  out[j++] = '"';
  out[j] = 0;
  return out;
}

// Rust config.rs: a blank ssf.clientCertificate or ssf.clientKey is absent,
// the two go together, and they must be a TLS client identity.
void TestSsfClientIdentityIsAPairAndBlankIsAbsent(void) {
  ensure_keys();
  char *rp_cert = json_text(rp_cert_pem());
  char *rp_key = json_text(rp_key_pem());
  char *idp_cert = json_text(idp_cert_pem());
  char *extra = aprintf("\"ssf\":{\"clientCertificate\":\"\",\"clientKey\":\"   \"}");
  char *json = cfg_json(NULL, 1, extra);
  iya_wsfed_party *party = must_party(json);
  if (strcmp(iya_wsfed_ssf_client_certificate(party), "") != 0 || strcmp(iya_wsfed_ssf_client_key(party), "") != 0)
    die("blank is absent");
  iya_wsfed_party_free(party);
  free(json);
  free(extra);
  extra = aprintf("\"ssf\":{\"clientCertificate\":%s,\"clientKey\":\"\"}", rp_cert);
  json = cfg_json(NULL, 1, extra);
  must_fail_party(json, "config", "go together");
  free(json);
  free(extra);
  extra = aprintf("\"ssf\":{\"clientCertificate\":%s,\"clientKey\":%s}", idp_cert, rp_key);
  json = cfg_json(NULL, 1, extra);
  must_fail_party(json, "config", "not a TLS client identity");
  free(json);
  free(extra);
  extra = aprintf("\"ssf\":{\"clientCertificate\":%s,\"clientKey\":%s}", rp_key, rp_key);
  json = cfg_json(NULL, 1, extra);
  must_fail_party(json, "config", "not a TLS client identity");
  free(json);
  free(extra);
  extra = aprintf("\"ssf\":{\"clientCertificate\":7,\"clientKey\":%s}", rp_key);
  json = cfg_json(NULL, 1, extra);
  must_fail_party(json, "config", "must be a PEM or a file path");
  free(json);
  free(extra);
  extra = aprintf("\"ssf\":{\"clientCertificate\":%s,\"clientKey\":%s}", rp_cert, rp_key);
  json = cfg_json(NULL, 1, extra);
  party = must_party(json);
  if (!contains(iya_wsfed_ssf_client_certificate(party), "BEGIN CERTIFICATE")) die("the pair is kept");
  if (!contains(iya_wsfed_ssf_client_key(party), "PRIVATE KEY")) die("the key is kept");
  iya_wsfed_party_free(party);
  free(json);
  free(extra);
  free(rp_cert);
  free(rp_key);
  free(idp_cert);
}

// Rust receiver.rs SubjectsHealth: every Add Subject and Remove Subject call
// is counted, a 4xx as refused, and the last refusal is kept.
void TestSubjectsHealthCountsAddAndRemove(void) {
  iya_http_server *server = NULL;
  Stub *stub = stub_open(&server);
  stub->subjects = 1;
  snprintf(stub->refuse, sizeof stub->refuse, "%s", "urn:uuid:bob");
  iya_wsfed_receiver_options options;
  iya_wsfed_receiver_options_init(&options);
  options.transmitter = stub->base;
  options.poll_interval_ms = 60000;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_wsfed_receiver *receiver = iya_wsfed_receiver_create(&options, end_ok, NULL, NULL, NULL, &err);
  if (!receiver) die(err.message);
  must_start(receiver);
  track_login(receiver, "a1", "alice", "s-a1");
  track_login(receiver, "a2", "alice", "s-a2");
  track_login(receiver, "b1", "bob", "s-b1");
  iya_wsfed_subjects_health health;
  if (iya_wsfed_receiver_subjects_health(receiver, &health) != 0) die("health");
  if (health.added != 2 || health.refused != 1 || health.removed != 0 || health.failed != 0)
    dief("after adds %llu %llu %llu %llu", health.added, health.refused, health.removed, health.failed);
  if (!contains(health.last_error, "403")) die(health.last_error);
  iya_wsfed_receiver_untrack(receiver, "a1");
  if (iya_wsfed_receiver_subjects_health(receiver, &health) != 0 || health.removed != 0) die("a1 is not the last");
  iya_wsfed_receiver_untrack(receiver, "a2");
  if (iya_wsfed_receiver_subjects_health(receiver, &health) != 0 || health.removed != 1) die("a2 is the last");
  if (iya_wsfed_receiver_is_tracked(receiver, "a2")) die("a2 is untracked");
  iya_wsfed_receiver_stop(receiver);
  iya_wsfed_receiver_free(receiver);
  stub_close(stub, server);
}

// Rust session.rs: an index entry past its expiry is not tracked and is
// dropped from the lookups.
void TestAnExpiredSessionIsNotTracked(void) {
  iya_wsfed_receiver *receiver = must_receiver("http://127.0.0.1:9", end_ok, NULL, NULL, NULL);
  long long now = wall_ms();
  iya_wsfed_receiver_track_until(receiver, "gone", "carol", "", "", "urn:uuid:carol", "", now - 1000);
  iya_wsfed_receiver_track_until(receiver, "live", "dave", "", "", "urn:uuid:dave", "", now + 600000);
  iya_wsfed_receiver_track(receiver, "forever", "erin", "", "", "urn:uuid:erin", "");
  if (iya_wsfed_receiver_is_tracked(receiver, "gone")) die("an expired session is not tracked");
  if (!iya_wsfed_receiver_is_tracked(receiver, "live")) die("a live session is tracked");
  if (!iya_wsfed_receiver_is_tracked(receiver, "forever")) die("no expiry is never");
  if (iya_wsfed_receiver_person_count(receiver, "urn:uuid:carol") != 0) die("the expired session is dropped");
  if (iya_wsfed_receiver_person_count(receiver, "urn:uuid:dave") != 1) die("the live one is found");
  iya_wsfed_receiver_free(receiver);
}

static iya_wsfed_login *signed_in(iya_wsfed_party *party) {
  char *made = signed_assertion(NULL, NULL, 0);
  char *result = wresult_xml(made, NULL, NULL, NULL, 0, 0);
  const char *ids[] = {"_r"};
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  iya_wsfed_login *login = submit(party, result, "id=_r", ids, 1, &err);
  if (!login) die(err.message);
  free(made);
  free(result);
  return login;
}

static iya_wsfed_access read_order(void) {
  iya_wsfed_access access;
  memset(&access, 0, sizeof access);
  access.action = "read";
  access.resource_type = "order";
  access.resource_id = "42";
  return access;
}

static void expect_decision(const iya_wsfed_decision *got, const char *kind, int status) {
  if (strcmp(got->kind, kind) != 0 || got->http_status != status || got->permit != (status == 200))
    dief("decision %s %d (%s), want %s %d", got->kind, got->http_status, got->why, kind, status);
  if (!got->obligations_json || !got->advice_json) die("obligations and advice are always JSON");
}

// No pep section (or no PEP in this build): unavailable, 403, and the access
// members are still checked.
void TestCApiDecideWithoutAPepIsUnavailable(void) {
  if (iya_wsfed_has_pep() != IYA_WSFED_PEP_BUILT) die("iya_wsfed_has_pep names the build");
  char *json = cfg_json(NULL, 1, NULL);
  iya_wsfed_party *party = must_party(json);
  iya_wsfed_login *login = signed_in(party);
  iya_wsfed_access access = read_order();
  iya_wsfed_decision got;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_decide(party, login, &access, &got, &err) != 0) die(err.message);
  expect_decision(&got, "unavailable", 403);
  if (strcmp(got.obligations_json, "[]") != 0 || strcmp(got.advice_json, "[]") != 0) die("nothing to discharge");
  iya_wsfed_decision_free(&got);
  if (got.obligations_json || got.advice_json) die("decision_free clears");
  if (iya_wsfed_decide(party, NULL, &access, &got, &err) != 0) die(err.message);
  expect_decision(&got, IYA_WSFED_PEP_BUILT ? "deny" : "unavailable", 403);
  iya_wsfed_decision_free(&got);
  access.context_json = "[1]";
  memset(&err, 0, sizeof err);
  if (iya_wsfed_decide(party, login, &access, &got, &err) == 0) die("a context that is not an object is refused");
  expect_err(1, &err, "config", "must be a JSON object");
  access.context_json = "{not json";
  memset(&err, 0, sizeof err);
  if (iya_wsfed_decide(party, login, &access, &got, &err) == 0) die("a context that is not JSON is refused");
  expect_err(1, &err, "config", "is not JSON");
  access.context_json = NULL;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_decide(party, login, NULL, &got, &err) == 0) die("an access is required");
  iya_wsfed_receiver *receiver = must_receiver("http://127.0.0.1:9", end_ok, NULL, NULL, NULL);
  if (iya_wsfed_decide_session(party, receiver, "nobody", login, &access, &got, &err) != 0) die(err.message);
  expect_decision(&got, IYA_WSFED_PEP_BUILT ? "deny" : "unavailable", 403);
  iya_wsfed_decision_free(&got);
  char *status = NULL;
  if (iya_wsfed_pep_status(party, &status, &err) != 0) die(err.message);
  if (strcmp(status, "{}") != 0) die(status);
  iya_wsfed_string_free(status);
  iya_wsfed_receiver_free(receiver);
  iya_wsfed_login_free(login);
  iya_wsfed_party_free(party);
  free(json);
}

void TestCApiReceiverOptions(void) {
  iya_wsfed_receiver_options options;
  memset(&options, 0x5a, sizeof options);
  iya_wsfed_receiver_options_init(&options);
  if (options.add_subjects != 1 || options.transmitter || options.tls_key || options.pep_of || options.poll_interval_ms)
    die("init is the defaults");
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_receiver_create(NULL, end_ok, NULL, NULL, NULL, &err)) die("options are required");
  options.transmitter = "ftp://transmitter.test";
  memset(&err, 0, sizeof err);
  if (iya_wsfed_receiver_create(&options, end_ok, NULL, NULL, NULL, &err)) die("an http(s) transmitter");
  expect_err(1, &err, "config", "http(s)");
  char *json = cfg_json(NULL, 1, NULL);
  iya_wsfed_party *party = must_party(json);
  options.transmitter = "http://127.0.0.1:9";
  options.tls_cert = rp_cert_pem();
  options.tls_key = rp_key_pem();
  options.add_subjects = 0;
  options.pep_of = party;
  memset(&err, 0, sizeof err);
  iya_wsfed_receiver *receiver = iya_wsfed_receiver_create(&options, end_ok, NULL, NULL, NULL, &err);
  if (!receiver) die(err.message);
  iya_wsfed_receiver_free(receiver);
  iya_wsfed_party_free(party);
  free(json);
}

#if IYA_WSFED_PEP_BUILT

static char *ec_key_file(const char *dir, const char *name) {
  EVP_PKEY *key = EVP_EC_gen("P-256");
  if (!key) die("an EC key");
  char *path = aprintf("%s/%s", dir, name);
  FILE *f = fopen(path, "w");
  if (!f || PEM_write_PrivateKey(f, key, NULL, NULL, 0, NULL, NULL) != 1) die("the EC key is written");
  fclose(f);
  EVP_PKEY_free(key);
  return path;
}

typedef struct Pdp {
  pthread_mutex_t mu;
  char base[160];
  int evaluations;
  char last[4096];
} Pdp;

// A central PDP: the first evaluation answers a Permit with an obligation and
// advice, the next a Deny, and so on in turn. Everything else is accepted.
static void pdp_handle(const char *method, const char *target, const char *body, void *user, int *status,
                       char **response_body) {
  Pdp *pdp = user;
  (void)method;
  const char *path = target ? target : "";
  *status = 200;
  if (strncmp(path, "/oauth2/token", 13) == 0) {
    *response_body = strdup("{\"access_token\":\"pep-token\",\"token_type\":\"DPoP\",\"expires_in\":300}");
  } else if (strncmp(path, "/xacml/pep/register", 19) == 0) {
    *status = 201;
    *response_body = strdup("{\"registered\":true}");
  } else if (strncmp(path, "/xacml/pep/heartbeat", 20) == 0) {
    *response_body = strdup("{\"acknowledged\":true,\"current\":true}");
  } else if (strncmp(path, "/access/v1/evaluation", 21) == 0) {
    pthread_mutex_lock(&pdp->mu);
    int n = pdp->evaluations++;
    snprintf(pdp->last, sizeof pdp->last, "%s", body ? body : "");
    pthread_mutex_unlock(&pdp->mu);
    if (n % 2 == 0) {
      *response_body = strdup(
          "{\"decision\":true,\"context\":{\"obligations\":[{\"id\":\"o1\",\"type\":\"step-up\",\"properties\":"
          "{\"acr_value\":\"phr\"}}],\"advice\":[{\"id\":\"urn:example:advice:banner\",\"attributes\":"
          "[{\"id\":\"urn:example:text\",\"value\":\"be careful\"}]}]}}");
    } else {
      *response_body = strdup("{\"decision\":false,\"context\":{\"reason_admin\":{\"en\":\"not the owner\"}}}");
    }
  } else {
    *response_body = strdup("{}");
  }
}

static Pdp *pdp_open(iya_http_server **server) {
  Pdp *pdp = calloc(1, sizeof *pdp);
  pthread_mutex_init(&pdp->mu, NULL);
  int port = 0;
  *server = iya_http_serve(pdp_handle, pdp, &port);
  if (!*server || port <= 0 || port == 3000 || port == 8081 || (port >= 18481 && port <= 18495)) die("pdp stub port");
  snprintf(pdp->base, sizeof pdp->base, "http://127.0.0.1:%d", port);
  return pdp;
}

static int pdp_count(Pdp *pdp) {
  pthread_mutex_lock(&pdp->mu);
  int n = pdp->evaluations;
  pthread_mutex_unlock(&pdp->mu);
  return n;
}

static iya_wsfed_party *central_party(const Pdp *pdp, char **key_out) {
  char dir[] = "/tmp/wsfedcpepXXXXXX";
  if (!mkdtemp(dir)) die("mkdtemp");
  char *key = ec_key_file(dir, "pep.pem");
  char *extra = aprintf(
      "\"signals\":false,\"pep\":{\"name\":\"pep-c-api\",\"mode\":\"central\",\"assertionKey\":\"%s\",\"pdpUrl\":\"%s\","
      "\"application\":\"orders\",\"supportedObligations\":[\"step-up\"],\"timeoutMs\":3000,\"pollIntervalMs\":60000,"
      "\"fallbackPollMs\":60000,\"heartbeatIntervalMs\":60000}",
      key, pdp->base);
  char *json = cfg_json(NULL, 1, extra);
  iya_wsfed_party *party = must_party(json);
  free(extra);
  free(json);
  if (key_out) *key_out = key;
  else free(key);
  return party;
}

void TestCApiDecidePermitAndDenyFromAStub(void) {
  iya_http_server *server = NULL;
  Pdp *pdp = pdp_open(&server);
  iya_wsfed_party *party = central_party(pdp, NULL);
  iya_wsfed_login *login = signed_in(party);
  iya_wsfed_access access = read_order();
  access.action_properties_json = "{\"verb\":\"GET\"}";
  access.resource_properties_json = "{\"owner\":\"alice\"}";
  access.context_json = "{\"ip\":\"192.0.2.7\"}";
  iya_wsfed_decision got;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_decide(party, login, &access, &got, &err) != 0) die(err.message);
  expect_decision(&got, "permit", 200);
  if (!contains(got.obligations_json, "\"id\":\"o1\"") || !contains(got.obligations_json, "\"type\":\"step-up\"") ||
      !contains(got.obligations_json, "\"acr_value\":\"phr\""))
    die(got.obligations_json);
  if (!contains(got.advice_json, "urn:example:advice:banner") || !contains(got.advice_json, "be careful"))
    die(got.advice_json);
  iya_wsfed_decision_free(&got);
  pthread_mutex_lock(&pdp->mu);
  char sent[4096];
  snprintf(sent, sizeof sent, "%s", pdp->last);
  pthread_mutex_unlock(&pdp->mu);
  if (!contains(sent, "\"verb\":\"GET\"") || !contains(sent, "\"owner\":\"alice\"") ||
      !contains(sent, "\"ip\":\"192.0.2.7\"") || !contains(sent, "\"application\":\"orders\""))
    dief("the evaluation carries the whole access: %s", sent);
  if (iya_wsfed_decide(party, login, &access, &got, &err) != 0) die(err.message);
  expect_decision(&got, "deny", 403);
  if (!contains(got.why, "not the owner")) die(got.why);
  if (strcmp(got.obligations_json, "[]") != 0 || strcmp(got.advice_json, "[]") != 0) die("a Deny discharges nothing");
  iya_wsfed_decision_free(&got);
  if (pdp_count(pdp) != 2) dief("evaluations %d", pdp_count(pdp));
  iya_wsfed_login_free(login);
  iya_wsfed_party_free(party);
  iya_http_server_close(server);
}

void TestCApiDecideSessionDeniesAnUntrackedSession(void) {
  iya_http_server *server = NULL;
  Pdp *pdp = pdp_open(&server);
  char *key = NULL;
  iya_wsfed_party *party = central_party(pdp, &key);
  iya_wsfed_login *login = signed_in(party);
  iya_wsfed_access access = read_order();
  iya_wsfed_receiver *receiver = must_receiver("http://127.0.0.1:9", end_ok, NULL, NULL, NULL);
  iya_wsfed_decision got;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_decide_session(party, receiver, "nope", login, &access, &got, &err) != 0) die(err.message);
  expect_decision(&got, "deny", 403);
  if (!contains(got.why, "no signed-in session")) die(got.why);
  iya_wsfed_decision_free(&got);
  if (pdp_count(pdp) != 0) die("an untracked session is not asked about");
  iya_wsfed_receiver_track(receiver, "s1", "alice-1234", "", "_session1", "urn:uuid:alice", "");
  if (iya_wsfed_decide_session(party, receiver, "s1", login, &access, &got, &err) != 0) die(err.message);
  expect_decision(&got, "permit", 200);
  iya_wsfed_decision_free(&got);
  if (pdp_count(pdp) != 1) die("a tracked session is asked about");
  iya_wsfed_receiver_free(receiver);
  // The receiver's TLS client key may not be the PEP's key.
  char *pem = read_all(key);
  iya_wsfed_receiver_options options;
  iya_wsfed_receiver_options_init(&options);
  options.transmitter = "http://127.0.0.1:9";
  options.tls_key = pem;
  options.pep_of = party;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_receiver_create(&options, end_ok, NULL, NULL, NULL, &err)) die("the PEP's key is refused");
  expect_err(1, &err, "config", "pep.assertionKey");
  free(pem);
  free(key);
  iya_wsfed_login_free(login);
  iya_wsfed_party_free(party);
  iya_http_server_close(server);
}

void TestCApiPepStatus(void) {
  iya_http_server *server = NULL;
  Pdp *pdp = pdp_open(&server);
  iya_wsfed_party *party = central_party(pdp, NULL);
  char *status = NULL;
  iya_wsfed_error err;
  memset(&err, 0, sizeof err);
  if (iya_wsfed_pep_status(party, &status, &err) != 0) die(err.message);
  const char *want[] = {"\"name\":\"pep-c-api\"", "\"mode\":\"central\"", "\"application\":\"orders\"",
                        "\"keyThumbprint\":\"", "\"pdpUrl\":\"", "\"eventStream\":", "\"uptime\":",
                        "\"decisions\":0", "\"protocolVersion\":1", "\"permitCacheEntries\":"};
  for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
    if (!contains(status, want[i])) dief("status lacks %s: %s", want[i], status);
  }
  if (contains(status, "PRIVATE KEY") || contains(status, "assertionKey")) die("the status holds no secret");
  iya_wsfed_string_free(status);
  if (iya_wsfed_pep_status(NULL, &status, &err) == 0) die("a party is required");
  iya_wsfed_party_free(party);
  iya_http_server_close(server);
}

#else

// Rust config.rs: a build without the PEP refuses a pep section rather than
// running with every decision it asked for silently missing.
void TestAPepSectionIsRefusedWithoutThePep(void) {
  char *json = cfg_json(NULL, 1, "\"pep\":{\"name\":\"p\",\"assertionKey\":\"k.pem\"}");
  must_fail_party(json, "config", "no embedded PEP (build with -DIYA_WSFED_PEP=ON)");
  free(json);
  json = cfg_json(NULL, 1, "\"pep\":null");
  iya_wsfed_party *party = must_party(json);
  iya_wsfed_party_free(party);
  free(json);
}

#endif
