/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "turn_connection.h"
#include "log.h"
#include "random.h"
#include "tcp.h"
#include "udp.h"

#include <stdlib.h>
#include <string.h>

#if JUICE_ENABLE_TURN_TLS
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#ifdef _WIN32
#include <wincrypt.h>
#endif
#endif

#define MAX_QUEUED_BYTES 65536
#define FRAME_HEADER_SIZE 4
#define STUN_HEADER_SIZE 20
#define FRAME_BATCH 64

#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif

typedef struct turn_connection_frame {
	struct turn_connection_frame *next;
	size_t size;
	size_t written;
	int ds;
	char data[];
} turn_connection_frame_t;

struct turn_connection {
	socket_t sock;
	uint64_t generation;
	int send_ds;
	bool datagram;
	enum { STREAM_CONNECTING, STREAM_HANDSHAKE, STREAM_READY } state;
	short handshake_wait;
	short read_wait;
	short write_wait;
	bool buffered_input;
#if JUICE_ENABLE_TURN_TLS
	SSL *ssl;
	BIO_METHOD *bio_method;
	bool write_blocked;
#endif
	char header[FRAME_HEADER_SIZE];
	char *input;
	size_t input_capacity;
	size_t read_bytes;
	size_t message_size;
	size_t wire_size;
	turn_connection_frame_t *head;
	turn_connection_frame_t *tail;
	size_t queued_bytes;
};

static bool socket_would_block(void) {
	int error = sockerrno;
	return error == SEAGAIN || error == SEWOULDBLOCK || error == SEINTR;
}

#if JUICE_ENABLE_TURN_TLS
// OpenSSL's socket BIO has no per-write MSG_NOSIGNAL and takes an int socket
// descriptor. Keep the native descriptor and use the same socket I/O as TCP.
static int turn_bio_read(BIO *bio, char *buffer, int size) {
	turn_connection_t *connection = BIO_get_data(bio);
	BIO_clear_retry_flags(bio);
	int ret = recv(connection->sock, buffer, size, 0);
	if (ret < 0 && socket_would_block())
		BIO_set_retry_read(bio);
	return ret;
}

static int turn_bio_write(BIO *bio, const char *buffer, int size) {
	turn_connection_t *connection = BIO_get_data(bio);
	BIO_clear_retry_flags(bio);
	int ret = send(connection->sock, buffer, size, SEND_FLAGS);
	if (ret < 0 && socket_would_block())
		BIO_set_retry_write(bio);
	return ret;
}

static long turn_bio_ctrl(BIO *bio, int cmd, long arg, void *ptr) {
	(void)bio;
	(void)arg;
	(void)ptr;
	return cmd == BIO_CTRL_FLUSH;
}

static int turn_connection_load_trust(SSL_CTX *ctx) {
	int result = SSL_CTX_set_default_verify_paths(ctx);
	if (getenv(X509_get_default_cert_file_env()) || getenv(X509_get_default_cert_dir_env()))
		return result;

	// Packaged OpenSSL can have build-time paths that do not exist on the
	// host running the ICE agent. Also load the platform's usual trust store.
#ifdef _WIN32
	HCERTSTORE roots = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
	                               CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG |
	                                   CERT_STORE_READONLY_FLAG,
	                               L"ROOT");
	if (roots) {
		X509_STORE *store = SSL_CTX_get_cert_store(ctx);
		PCCERT_CONTEXT cert = NULL;
		while ((cert = CertEnumCertificatesInStore(roots, cert)) != NULL) {
			const unsigned char *data = cert->pbCertEncoded;
			X509 *root = d2i_X509(NULL, &data, cert->cbCertEncoded);
			if (root && X509_STORE_add_cert(store, root) == 1)
				result = 1;
			X509_free(root);
		}
		CertCloseStore(roots, 0);
	}
#else
	const char *bundles[] = {
		"/etc/ssl/cert.pem",
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/usr/local/share/certs/ca-root-nss.crt",
	};
	for (size_t i = 0; i < sizeof(bundles) / sizeof(bundles[0]); ++i) {
		if (access(bundles[i], R_OK) == 0 && SSL_CTX_load_verify_locations(ctx, bundles[i], NULL) == 1) {
			result = 1;
			break;
		}
	}
#endif
	ERR_clear_error();
	return result;
}

static int turn_connection_setup_tls(turn_connection_t *connection, const char *host) {
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	if (!ctx)
		return -1;
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) == 1 &&
	    turn_connection_load_trust(ctx) == 1)
		connection->ssl = SSL_new(ctx);
	SSL_CTX_free(ctx);
	if (!connection->ssl)
		return -1;

	X509_VERIFY_PARAM *param = SSL_get0_param(connection->ssl);
	if (addr_is_numeric_hostname(host)) {
		if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1)
			return -1;
	} else {
		X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
		if (SSL_set_tlsext_host_name(connection->ssl, host) != 1 ||
		    SSL_set1_host(connection->ssl, host) != 1)
			return -1;
	}

	connection->bio_method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "TURN TLS socket");
	if (!connection->bio_method || BIO_meth_set_read(connection->bio_method, turn_bio_read) != 1 ||
	    BIO_meth_set_write(connection->bio_method, turn_bio_write) != 1 ||
	    BIO_meth_set_ctrl(connection->bio_method, turn_bio_ctrl) != 1)
		return -1;

	BIO *bio = BIO_new(connection->bio_method);
	if (!bio)
		return -1;
	BIO_set_data(bio, connection);
	BIO_set_init(bio, 1);
	SSL_set_bio(connection->ssl, bio, bio);
	return 0;
}

static int turn_connection_tls_result(turn_connection_t *connection, int result, short *wait) {
	switch (SSL_get_error(connection->ssl, result)) {
	case SSL_ERROR_WANT_READ:
		*wait = POLLIN;
		return 0;
	case SSL_ERROR_WANT_WRITE:
		*wait = POLLOUT;
		return 0;
	default:
		return -1;
	}
}
#endif

static socket_t turn_connect_udp(const addr_record_t *remote) {
	socket_t sock = socket(remote->addr.ss_family, SOCK_DGRAM, IPPROTO_UDP);
	if (sock == INVALID_SOCKET)
		return INVALID_SOCKET;

	ctl_t nonblocking = 1;
	if (ioctlsocket(sock, FIONBIO, &nonblocking) != 0 ||
	    (connect(sock, (const struct sockaddr *)&remote->addr, remote->len) != 0 &&
	     sockerrno != SEINPROGRESS && sockerrno != SEWOULDBLOCK)) {
		closesocket(sock);
		return INVALID_SOCKET;
	}
	return sock;
}

turn_connection_t *turn_connection_open(const addr_record_t *remote, const char *host,
                                juice_turn_transport_t transport) {
	turn_connection_t *connection = calloc(1, sizeof(*connection));
	if (!connection)
		return NULL;
	connection->datagram = transport == JUICE_TURN_TRANSPORT_UDP;
	connection->sock = connection->datagram ? turn_connect_udp(remote) : tcp_create_socket(remote);
	if (connection->sock == INVALID_SOCKET)
		goto error;

	juice_random(&connection->generation, sizeof(connection->generation));
	connection->read_wait = POLLIN;
	connection->write_wait = POLLOUT;

	const int enabled = 1;
	if (!connection->datagram)
		setsockopt(connection->sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&enabled, sizeof(enabled));
#if defined(SO_NOSIGPIPE)
	if (setsockopt(connection->sock, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&enabled, sizeof(enabled)))
		goto error;
#endif
#if JUICE_ENABLE_TURN_TLS
	if (transport == JUICE_TURN_TRANSPORT_TLS && turn_connection_setup_tls(connection, host) < 0) {
		JLOG_WARN("Failed to configure TURN TLS verification for %s", host);
		goto error;
	}
#else
	(void)host;
	if (transport == JUICE_TURN_TRANSPORT_TLS)
		goto error;
#endif
	return connection;

error:
	turn_connection_close(connection);
	return NULL;
}

void turn_connection_close(turn_connection_t *connection) {
	if (!connection)
		return;
#if JUICE_ENABLE_TURN_TLS
	SSL_free(connection->ssl);
	BIO_meth_free(connection->bio_method);
#endif
	if (connection->sock != INVALID_SOCKET)
		closesocket(connection->sock);
	while (connection->head) {
		turn_connection_frame_t *frame = connection->head;
		connection->head = frame->next;
		free(frame);
	}
	free(connection->input);
	free(connection);
}

void turn_connection_release_udp(turn_connection_t *connection, const char *data, size_t size) {
	if (turn_connection_ready(connection) && connection->datagram) {
		// Release is best effort. The socket stays nonblocking during teardown.
		(void)send(connection->sock, data, (int)size, SEND_FLAGS);
	}
}

bool turn_connection_ready(const turn_connection_t *connection) {
	return connection && connection->state == STREAM_READY;
}

bool turn_connection_has_output(const turn_connection_t *connection) {
	return connection && connection->head;
}

bool turn_connection_has_buffered_input(const turn_connection_t *connection) {
	if (!connection || connection->read_wait != POLLIN)
		return false;
#if JUICE_ENABLE_TURN_TLS
	if (connection->write_blocked)
		return false;
#endif
	return connection->buffered_input;
}

int turn_connection_send(turn_connection_t *connection, const char *data, size_t size, int ds) {
	if (!turn_connection_ready(connection) || size < FRAME_HEADER_SIZE)
		return -1;

	// On a byte stream, ChannelData carries zero padding through the next
	// four-byte boundary. The length field excludes the padding.
	size_t wire_size = size;
	if (!connection->datagram && ((unsigned char)data[0] & 0xc0) == 0x40)
		wire_size = (size + 3) & ~(size_t)3;
	if (wire_size > MAX_QUEUED_BYTES - connection->queued_bytes)
		return -SEAGAIN;

	turn_connection_frame_t *frame = malloc(sizeof(*frame) + wire_size);
	if (!frame)
		return -1;
	frame->next = NULL;
	frame->size = wire_size;
	frame->written = 0;
	frame->ds = ds;
	memcpy(frame->data, data, size);
	memset(frame->data + size, 0, wire_size - size);

	if (connection->tail)
		connection->tail->next = frame;
	else
		connection->head = frame;
	connection->tail = frame;
	connection->queued_bytes += wire_size;
	return (int)size;
}

bool turn_connection_pollfd(const turn_connection_t *connection, struct pollfd *pfd, uint64_t *generation) {
	if (!connection)
		return false;
	pfd->fd = connection->sock;
	pfd->revents = 0;
	*generation = connection->generation;
	if (connection->state == STREAM_CONNECTING)
		pfd->events = POLLOUT;
	else if (connection->state == STREAM_HANDSHAKE)
		pfd->events = connection->handshake_wait;
#if JUICE_ENABLE_TURN_TLS
	else if (connection->write_blocked)
		pfd->events = connection->write_wait;
#endif
	else if (connection->read_wait == POLLOUT)
		pfd->events = POLLOUT;
	else
		pfd->events = POLLIN | (connection->head ? POLLOUT : 0);
	return true;
}

static int turn_connection_write(turn_connection_t *connection) {
	for (int i = 0; i < FRAME_BATCH && connection->head; ++i) {
		turn_connection_frame_t *frame = connection->head;
		int size = (int)(frame->size - frame->written);
		const char *data = frame->data + frame->written;
		if (connection->send_ds != frame->ds && connection->send_ds >= 0 && frame->written == 0) {
			connection->send_ds = udp_set_diffserv(connection->sock, frame->ds) == 0 ? frame->ds : -1;
		}
		int ret;
#if JUICE_ENABLE_TURN_TLS
		if (connection->ssl) {
			ERR_clear_error();
			ret = SSL_write(connection->ssl, data, size);
			connection->write_blocked = ret <= 0;
			if (connection->write_blocked)
				return turn_connection_tls_result(connection, ret, &connection->write_wait);
		} else
#endif
		{
			ret = send(connection->sock, data, size, SEND_FLAGS);
			if (ret <= 0)
				return ret < 0 && socket_would_block() ? 0 : -1;
			if (connection->datagram && ret != size)
				return -1;
		}
		connection->write_wait = POLLOUT;
		frame->written += (size_t)ret;
		if (frame->written == frame->size) {
			connection->head = frame->next;
			if (!connection->head)
				connection->tail = NULL;
			connection->queued_bytes -= frame->size;
			free(frame);
		}
	}
	return 0;
}

static int turn_connection_read_datagrams(turn_connection_t *connection, turn_connection_recv_t recv_frame,
                                          void *user_ptr) {
	char buffer[UINT16_MAX];
	for (int i = 0; i < FRAME_BATCH; ++i) {
		int ret = recv(connection->sock, buffer, sizeof(buffer), 0);
		if (ret < 0)
			return socket_would_block() ? 0 : -1;
		if (ret > 0 && !recv_frame(buffer, (size_t)ret, user_ptr))
			return 0;
	}
	return 1;
}

static int turn_connection_read(turn_connection_t *connection, turn_connection_recv_t recv_frame, void *user_ptr) {
	if (connection->datagram)
		return turn_connection_read_datagrams(connection, recv_frame, user_ptr);

	int frames = 0;
	while (frames < FRAME_BATCH) {
		char *buffer = connection->wire_size ? connection->input : connection->header;
		size_t target = connection->wire_size ? connection->wire_size : FRAME_HEADER_SIZE;
		int size = (int)(target - connection->read_bytes);
		int ret;
#if JUICE_ENABLE_TURN_TLS
		if (connection->ssl) {
			ERR_clear_error();
			ret = SSL_read(connection->ssl, buffer + connection->read_bytes, size);
			if (ret <= 0)
				return turn_connection_tls_result(connection, ret, &connection->read_wait);
		} else
#endif
		{
			ret = recv(connection->sock, buffer + connection->read_bytes, size, 0);
			if (ret <= 0)
				return ret < 0 && socket_would_block() ? 0 : -1;
		}
		connection->read_wait = POLLIN;
		connection->read_bytes += (size_t)ret;
		if (connection->read_bytes < target)
			continue;

		if (!connection->wire_size) {
			const unsigned char *header = (const unsigned char *)connection->header;
			size_t length = (size_t)header[2] << 8 | header[3];
			switch (header[0] & 0xc0) {
			case 0x00:
				if (length & 3)
					return -1;
				connection->message_size = STUN_HEADER_SIZE + length;
				connection->wire_size = connection->message_size;
				break;
			case 0x40:
				connection->message_size = FRAME_HEADER_SIZE + length;
				connection->wire_size = (connection->message_size + 3) & ~(size_t)3;
				break;
			default:
				return -1;
			}

			if (connection->input_capacity < connection->wire_size) {
				char *input = realloc(connection->input, connection->wire_size);
				if (!input)
					return -1;
				connection->input = input;
				connection->input_capacity = connection->wire_size;
			}
			memcpy(connection->input, header, FRAME_HEADER_SIZE);
			if (connection->read_bytes < connection->wire_size)
				continue;
		}

		size_t message_size = connection->message_size;
		connection->read_bytes = 0;
		connection->wire_size = 0;
		if (!recv_frame(connection->input, message_size, user_ptr))
			return 0;
		++frames;
	}
	return 1; // resume even if TLS already buffered the remaining frames
}

int turn_connection_process(turn_connection_t *connection, short events, turn_connection_recv_t recv_frame,
                        void *user_ptr) {
	if (events & (POLLERR | POLLNVAL))
		return -1;

	if (connection->state == STREAM_CONNECTING) {
		sockopt_t error;
		socklen_t length = sizeof(error);
		if (getsockopt(connection->sock, SOL_SOCKET, SO_ERROR, (char *)&error, &length) || error ||
		    (events & POLLHUP))
			return -1;
#if JUICE_ENABLE_TURN_TLS
		connection->state = connection->ssl ? STREAM_HANDSHAKE : STREAM_READY;
#else
		connection->state = STREAM_READY;
#endif
	}

#if JUICE_ENABLE_TURN_TLS
	if (connection->state == STREAM_HANDSHAKE) {
		ERR_clear_error();
		int ret = SSL_connect(connection->ssl);
		if (ret != 1) {
			if (turn_connection_tls_result(connection, ret, &connection->handshake_wait) < 0 ||
			    (events & POLLHUP)) {
				JLOG_WARN("TURN TLS handshake failed (certificate verification result: %ld)",
				          SSL_get_verify_result(connection->ssl));
				return -1;
			}
			return 0;
		}
		connection->state = STREAM_READY;
	}
#endif

	// A blocked TLS operation can require readiness in the opposite
	// direction. Repeat it with the same buffer before starting new I/O.
	if (connection->read_wait == POLLOUT) {
		if (!(events & POLLOUT))
			return (events & POLLHUP) ? -1 : 0;
		int ret = turn_connection_read(connection, recv_frame, user_ptr);
		if (ret || connection->read_wait == POLLOUT) {
			connection->buffered_input = ret > 0;
			return ret;
		}
	}
	if (connection->head && (events & connection->write_wait) && turn_connection_write(connection) < 0)
		return -1;
#if JUICE_ENABLE_TURN_TLS
	if (connection->write_blocked)
		return (events & POLLHUP) ? -1 : 0;
	if (connection->ssl && SSL_pending(connection->ssl) > 0)
		connection->buffered_input = true;
#endif
	if ((events & (POLLIN | POLLHUP)) || connection->buffered_input) {
		int ret = turn_connection_read(connection, recv_frame, user_ptr);
		connection->buffered_input = ret > 0;
		return ret;
	}
	return 0;
}
