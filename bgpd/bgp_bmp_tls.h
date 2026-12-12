// SPDX-License-Identifier: GPL-2.0-or-later
/* BMP over TLS (draft-hmntsharma-grow-bmp-over-tls)
 *
 * Mutually authenticated TLS 1.3 transport for BMP sessions.  The TLS
 * client is always the side that opened the TCP connection: the router
 * for "bmp connect", the monitoring station for "bmp listener".
 */

#ifndef _BGP_BMP_TLS_H_
#define _BGP_BMP_TLS_H_

#include <stdbool.h>
#include <sys/types.h>
#include <sys/uio.h>

struct bmp_tls;

struct bmp_tls_config {
	char *cert_file; /* PEM, may contain the full chain */
	char *key_file;	 /* PEM private key */
	char *ca_file;	 /* PEM trust anchor(s) for the remote certificate */
};

enum bmp_tls_role {
	BMP_TLS_CLIENT,
	BMP_TLS_SERVER,
};

enum bmp_tls_status {
	BMP_TLS_OK,
	BMP_TLS_WANT_READ,
	BMP_TLS_WANT_WRITE,
	BMP_TLS_ERROR,
};

extern bool bmp_tls_supported(void);

/* Creates a TLS session on a connected, non-blocking socket.  For the client
 * role, peer_name (hostname or IP address literal) is checked against the
 * server certificate; it may be NULL for the server role.  Returns NULL and
 * fills err on failure.  The socket is not closed on failure.
 */
extern struct bmp_tls *bmp_tls_new(const struct bmp_tls_config *cfg, int fd,
				   enum bmp_tls_role role,
				   const char *peer_name, char *err,
				   size_t errlen);

extern enum bmp_tls_status bmp_tls_handshake(struct bmp_tls *tls, char *err,
					     size_t errlen);

/* writev()/read() semantics, for use with pullwr_set_writev() and the
 * session read handler: 0 means the remote closed the session, -1 sets errno
 * (EAGAIN when the socket has to become ready first).
 */
extern ssize_t bmp_tls_writev(void *tls, const struct iovec *iov, int iovcnt);
extern ssize_t bmp_tls_read(struct bmp_tls *tls, void *buf, size_t len);

/* Protocol version, cipher suite and remote certificate subject. */
extern void bmp_tls_describe(struct bmp_tls *tls, char *buf, size_t len);

/* Sends close_notify (best effort, non-blocking) and frees the session. */
extern void bmp_tls_close(struct bmp_tls *tls);

/* Frees the session without sending close_notify, e.g. after a failure. */
extern void bmp_tls_free(struct bmp_tls *tls);

#endif /* _BGP_BMP_TLS_H_ */
