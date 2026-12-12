// SPDX-License-Identifier: GPL-2.0-or-later
/* BMP over TLS (draft-hmntsharma-grow-bmp-over-tls)
 */

#include <zebra.h>

#include "memory.h"

#include "bgpd/bgpd.h"
#include "bgpd/bgp_bmp.h"
#include "bgpd/bgp_bmp_tls.h"

#ifdef HAVE_BMP_TLS

#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

DEFINE_MTYPE_STATIC(BMP, BMP_TLS, "BMP TLS session");

/* TLS 1.3 AEAD suites only: the draft rules out integrity-only suites */
#define BMP_TLS_CIPHERSUITES                                                   \
	"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:"                 \
	"TLS_AES_128_GCM_SHA256"

struct bmp_tls {
	SSL *ssl;
};

bool bmp_tls_supported(void)
{
	return true;
}

static void bmp_tls_errstr(char *err, size_t errlen, const char *what)
{
	unsigned long e, last = 0;
	char ebuf[256];

	while ((e = ERR_get_error()))
		last = e;

	if (last) {
		ERR_error_string_n(last, ebuf, sizeof(ebuf));
		snprintf(err, errlen, "%s: %s", what, ebuf);
	} else
		snprintf(err, errlen, "%s", what);
}

static bool bmp_tls_is_ip(const char *name)
{
	struct in6_addr a6;
	struct in_addr a4;

	return inet_pton(AF_INET, name, &a4) == 1 ||
	       inet_pton(AF_INET6, name, &a6) == 1;
}

static SSL_CTX *bmp_tls_ctx_new(const struct bmp_tls_config *cfg,
				enum bmp_tls_role role, char *err,
				size_t errlen)
{
	SSL_CTX *ctx;

	if (!cfg->cert_file || !cfg->key_file || !cfg->ca_file) {
		snprintf(err, errlen,
			 "TLS certificate, key and CA file must be configured");
		return NULL;
	}

	ERR_clear_error();
	ctx = SSL_CTX_new(role == BMP_TLS_CLIENT ? TLS_client_method()
						 : TLS_server_method());
	if (!ctx) {
		bmp_tls_errstr(err, errlen, "cannot create TLS context");
		return NULL;
	}

	if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
	    !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
	    !SSL_CTX_set_ciphersuites(ctx, BMP_TLS_CIPHERSUITES)) {
		bmp_tls_errstr(err, errlen, "cannot restrict TLS to 1.3");
		goto fail;
	}

	if (SSL_CTX_use_certificate_chain_file(ctx, cfg->cert_file) != 1) {
		bmp_tls_errstr(err, errlen, "cannot load certificate");
		goto fail;
	}
	if (SSL_CTX_use_PrivateKey_file(ctx, cfg->key_file, SSL_FILETYPE_PEM) !=
	    1) {
		bmp_tls_errstr(err, errlen, "cannot load private key");
		goto fail;
	}
	if (SSL_CTX_check_private_key(ctx) != 1) {
		bmp_tls_errstr(err, errlen,
			       "private key does not match certificate");
		goto fail;
	}
	if (SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL) != 1) {
		bmp_tls_errstr(err, errlen, "cannot load CA file");
		goto fail;
	}

	/* mutual authentication is mandatory in both directions */
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
			   NULL);

	/* a fresh context is built per connection, so resumption could never
	 * succeed anyway; disabling it also rules out 0-RTT early data
	 */
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
	SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
	SSL_CTX_set_max_early_data(ctx, 0);

	/* pullwr may retry a short write from a resized buffer */
	SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
				      SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
	return ctx;

fail:
	SSL_CTX_free(ctx);
	return NULL;
}

struct bmp_tls *bmp_tls_new(const struct bmp_tls_config *cfg, int fd,
			    enum bmp_tls_role role, const char *peer_name,
			    char *err, size_t errlen)
{
	struct bmp_tls *tls;
	SSL_CTX *ctx;
	SSL *ssl;

	/* the context is rebuilt for every connection so that renewed
	 * certificates and CA bundles are picked up on reconnect
	 */
	ctx = bmp_tls_ctx_new(cfg, role, err, errlen);
	if (!ctx)
		return NULL;

	ssl = SSL_new(ctx);
	SSL_CTX_free(ctx);
	if (!ssl) {
		bmp_tls_errstr(err, errlen, "cannot create TLS session");
		return NULL;
	}

	if (role == BMP_TLS_CLIENT && peer_name) {
		X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
		int ok;

		if (bmp_tls_is_ip(peer_name))
			ok = X509_VERIFY_PARAM_set1_ip_asc(param, peer_name);
		else {
			X509_VERIFY_PARAM_set_hostflags(
				param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
			ok = SSL_set1_host(ssl, peer_name) &&
			     SSL_set_tlsext_host_name(ssl, peer_name);
		}
		if (!ok) {
			bmp_tls_errstr(err, errlen,
				       "cannot set expected peer identity");
			SSL_free(ssl);
			return NULL;
		}
	}

	if (SSL_set_fd(ssl, fd) != 1) {
		bmp_tls_errstr(err, errlen, "cannot attach TLS to socket");
		SSL_free(ssl);
		return NULL;
	}

	if (role == BMP_TLS_CLIENT)
		SSL_set_connect_state(ssl);
	else
		SSL_set_accept_state(ssl);

	tls = XCALLOC(MTYPE_BMP_TLS, sizeof(*tls));
	tls->ssl = ssl;
	return tls;
}

enum bmp_tls_status bmp_tls_handshake(struct bmp_tls *tls, char *err,
				      size_t errlen)
{
	long verify;
	int ret;

	ERR_clear_error();
	ret = SSL_do_handshake(tls->ssl);
	if (ret == 1)
		return BMP_TLS_OK;

	switch (SSL_get_error(tls->ssl, ret)) {
	case SSL_ERROR_WANT_READ:
		return BMP_TLS_WANT_READ;
	case SSL_ERROR_WANT_WRITE:
		return BMP_TLS_WANT_WRITE;
	case SSL_ERROR_SYSCALL:
		if (errno) {
			snprintf(err, errlen, "TLS handshake: %s",
				 safe_strerror(errno));
			return BMP_TLS_ERROR;
		}
		/* fallthrough */
	case SSL_ERROR_ZERO_RETURN:
		snprintf(err, errlen,
			 "TLS handshake: connection closed by remote");
		return BMP_TLS_ERROR;
	default:
		verify = SSL_get_verify_result(tls->ssl);
		if (verify != X509_V_OK) {
			ERR_clear_error();
			snprintf(err, errlen,
				 "TLS handshake: certificate verification failed: %s",
				 X509_verify_cert_error_string(verify));
		} else
			bmp_tls_errstr(err, errlen, "TLS handshake failed");
		return BMP_TLS_ERROR;
	}
}

static bool bmp_tls_unexpected_eof(int sslerr)
{
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
	if (sslerr == SSL_ERROR_SSL &&
	    ERR_GET_REASON(ERR_peek_last_error()) ==
		    SSL_R_UNEXPECTED_EOF_WHILE_READING)
		return true;
#endif
	return sslerr == SSL_ERROR_SYSCALL && errno == 0;
}

ssize_t bmp_tls_writev(void *arg, const struct iovec *iov, int iovcnt)
{
	struct bmp_tls *tls = arg;
	ssize_t total = 0;
	int i, sslerr;

	ERR_clear_error();
	for (i = 0; i < iovcnt; i++) {
		const char *base = iov[i].iov_base;
		size_t off = 0;

		while (off < iov[i].iov_len) {
			size_t written;

			errno = 0;
			if (SSL_write_ex(tls->ssl, base + off,
					 iov[i].iov_len - off, &written)) {
				off += written;
				total += written;
				continue;
			}

			sslerr = SSL_get_error(tls->ssl, 0);
			if (total)
				return total;

			switch (sslerr) {
			case SSL_ERROR_WANT_READ:
			case SSL_ERROR_WANT_WRITE:
				errno = EAGAIN;
				return -1;
			case SSL_ERROR_ZERO_RETURN:
				return 0;
			case SSL_ERROR_SYSCALL:
				if (errno)
					return -1;
				return 0;
			default:
				if (bmp_tls_unexpected_eof(sslerr))
					return 0;
				errno = EPROTO;
				return -1;
			}
		}
	}
	return total;
}

ssize_t bmp_tls_read(struct bmp_tls *tls, void *buf, size_t len)
{
	size_t nread;
	int sslerr;

	ERR_clear_error();
	errno = 0;
	if (SSL_read_ex(tls->ssl, buf, len, &nread))
		return nread;

	sslerr = SSL_get_error(tls->ssl, 0);
	switch (sslerr) {
	case SSL_ERROR_WANT_READ:
	case SSL_ERROR_WANT_WRITE:
		errno = EAGAIN;
		return -1;
	case SSL_ERROR_ZERO_RETURN:
		return 0;
	case SSL_ERROR_SYSCALL:
		if (errno)
			return -1;
		return 0;
	default:
		if (bmp_tls_unexpected_eof(sslerr))
			return 0;
		errno = EPROTO;
		return -1;
	}
}

void bmp_tls_describe(struct bmp_tls *tls, char *buf, size_t len)
{
	char subject[256] = "-";
	X509 *cert;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	cert = SSL_get1_peer_certificate(tls->ssl);
#else
	cert = SSL_get_peer_certificate(tls->ssl);
#endif
	if (cert) {
		X509_NAME_oneline(X509_get_subject_name(cert), subject,
				  sizeof(subject));
		X509_free(cert);
	}

	snprintf(buf, len, "%s %s peer %s", SSL_get_version(tls->ssl),
		 SSL_get_cipher_name(tls->ssl), subject);
}

void bmp_tls_free(struct bmp_tls *tls)
{
	SSL_free(tls->ssl);
	XFREE(MTYPE_BMP_TLS, tls);
}

void bmp_tls_close(struct bmp_tls *tls)
{
	ERR_clear_error();
	SSL_shutdown(tls->ssl);
	ERR_clear_error();
	bmp_tls_free(tls);
}

#else /* !HAVE_BMP_TLS */

bool bmp_tls_supported(void)
{
	return false;
}

struct bmp_tls *bmp_tls_new(const struct bmp_tls_config *cfg, int fd,
			    enum bmp_tls_role role, const char *peer_name,
			    char *err, size_t errlen)
{
	snprintf(err, errlen, "BMP over TLS support is not compiled in");
	return NULL;
}

enum bmp_tls_status bmp_tls_handshake(struct bmp_tls *tls, char *err,
				      size_t errlen)
{
	return BMP_TLS_ERROR;
}

ssize_t bmp_tls_writev(void *tls, const struct iovec *iov, int iovcnt)
{
	errno = ENOTSUP;
	return -1;
}

ssize_t bmp_tls_read(struct bmp_tls *tls, void *buf, size_t len)
{
	errno = ENOTSUP;
	return -1;
}

void bmp_tls_describe(struct bmp_tls *tls, char *buf, size_t len)
{
	snprintf(buf, len, "-");
}

void bmp_tls_close(struct bmp_tls *tls)
{
}

void bmp_tls_free(struct bmp_tls *tls)
{
}

#endif /* HAVE_BMP_TLS */
