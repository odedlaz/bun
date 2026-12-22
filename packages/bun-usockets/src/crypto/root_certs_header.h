#pragma once

#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#ifdef __cplusplus
#include "../libusockets.h"

#include <cstdlib>
#include <memory>
#include <vector>

#define CPPDECL extern "C"

// bssl::UniquePtr, which BORINGSSL_NO_CXX (Windows) leaves out.
template <auto free_fn> struct us_deleter {
  void operator()(auto *ptr) const { free_fn(ptr); }
};
template <typename T, auto free_fn> using us_unique_ptr = std::unique_ptr<T, us_deleter<free_fn>>;

// Leaves `buffer` as it was when there is no memory.
template <typename T> bool us_grow(us_unique_ptr<T, us_free> &buffer, size_t size) {
  auto *grown = (decltype(buffer.get()))us_realloc(buffer.get(), size);
  if (!grown) return false;
  buffer.release();
  buffer.reset(grown);
  return true;
}

// The same for bytes that a peer chooses (us_malloc_bytes).
template <typename T> bool us_grow_bytes(us_unique_ptr<T, us_free> &buffer, size_t size) {
  auto *grown = (decltype(buffer.get()))us_realloc_bytes(buffer.get(), size);
  if (!grown) return false;
  buffer.release();
  buffer.reset(grown);
  return true;
}

using us_ssl_ctx_ptr = us_unique_ptr<SSL_CTX, SSL_CTX_free>;

inline void us_x509_stack_free(STACK_OF(X509) *certs) { sk_X509_pop_free(certs, X509_free); }
using us_x509_stack_ptr = us_unique_ptr<STACK_OF(X509), us_x509_stack_free>;

#ifdef BUN_GOOGLE_BORINGSSL
#include <openssl/pool.h>
// The fork indexes trust roots lazily. Google parses them when loading the set.
struct us_cert_entry {
  us_unique_ptr<CRYPTO_BUFFER, CRYPTO_BUFFER_free> der;
  us_unique_ptr<X509, X509_free> cert;
};
using X509_LAZY_CERT_SET = std::vector<us_cert_entry>;
extern "C" X509_LAZY_CERT_SET *X509_LAZY_CERT_SET_new(CRYPTO_BUFFER *const *certs, size_t count);
inline void X509_LAZY_CERT_SET_free(X509_LAZY_CERT_SET *set) { delete set; }
inline size_t X509_LAZY_CERT_SET_num(const X509_LAZY_CERT_SET *set) { return set->size(); }
inline const CRYPTO_BUFFER *X509_LAZY_CERT_SET_get0_der(const X509_LAZY_CERT_SET *set, size_t i) {
  return (*set)[i].der.get();
}
inline X509 *X509_LAZY_CERT_SET_get0(const X509_LAZY_CERT_SET *set, size_t i) { return (*set)[i].cert.get(); }
inline int X509_LAZY_CERT_SET_get0_subject(const X509_LAZY_CERT_SET *set, size_t i, const uint8_t **out, size_t *len) {
  return X509_NAME_get0_der(X509_get_subject_name(X509_LAZY_CERT_SET_get0(set, i)), out, len);
}
inline int X509_STORE_add_lazy_cert_set(X509_STORE *store, const X509_LAZY_CERT_SET *set) {
  for (const auto &entry : *set) {
    if (!X509_STORE_add_cert(store, entry.cert.get())) return 0;
  }
  return 1;
}
#endif

STACK_OF(X509) *us_get_root_extra_cert_instances();
X509_LAZY_CERT_SET *us_get_bundled_root_cert_set();

// The OS trust store. Platforms that hand us DER (Linux and other Unix) index it lazily; those whose trust evaluation
// needs the parsed certificate (macOS) or that are not yet converted (Windows) hand back parsed X509s. Either may be
// null/empty.
struct us_system_certs_t {
  X509_LAZY_CERT_SET *lazy = nullptr;
  STACK_OF(X509) *parsed = nullptr;
};
const us_system_certs_t &us_get_root_system_certs();

// What the default store takes from OpenSSL's default file and hashed directory. The certificates live as long as the process.
std::vector<X509 *> us_get_openssl_default_certs();

#else
#define CPPDECL extern
#endif

CPPDECL X509_STORE *us_get_default_ca_store();
CPPDECL X509_STORE *us_get_shared_default_ca_store();
// SHA256_DIGEST_LENGTH bytes, the same in two processes only if their default stores hold the same.
CPPDECL const uint8_t *us_get_default_ca_store_digest();

// blocked_spkis.cpp
// After X509_verify_cert: X509_V_OK, or the error of a chain that holds a blocked public key, or one distrusted for
// server certificates with this one's dates.
CPPDECL int us_x509_store_ctx_blocked_key_error(X509_STORE_CTX *ctx);
// `hash` is SHA256_DIGEST_LENGTH bytes.
CPPDECL void us_add_blocked_spki_for_testing(const uint8_t *hash);
CPPDECL void us_add_distrusted_after_spki_for_testing(const uint8_t *hash, int64_t last_not_before,
                                                      int64_t last_not_after);
CPPDECL void us_clear_blocked_spkis_for_testing();
