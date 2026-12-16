/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "juice/juice.h"
#include "socket.h"
#include "thread.h"
#include "timestamp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char message_a[] = { 'a', 0, 'b', (char)0xff, 'c' };
static const char message_b[] = { 'x', 0, (char)0x80 };

typedef struct peer {
	char candidate[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
	const char *kind;
	const char *expected;
	size_t expected_size;
	unsigned int candidates_count;
	atomic(bool) gathered;
	atomic(bool) received;
} peer_t;

static void on_candidate(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	(void)agent;
	peer_t *peer = user_ptr;
	if (strstr(sdp, peer->kind)) {
		++peer->candidates_count;
		if (!peer->candidate[0])
			snprintf(peer->candidate, sizeof(peer->candidate), "%s", sdp);
	}
}

static void on_done(juice_agent_t *agent, void *user_ptr) {
	(void)agent;
	peer_t *peer = user_ptr;
	atomic_store(&peer->gathered, true);
}

static void on_recv(juice_agent_t *agent, const char *data, size_t size, void *user_ptr) {
	(void)agent;
	peer_t *peer = user_ptr;
	if (size == peer->expected_size && memcmp(data, peer->expected, size) == 0)
		atomic_store(&peer->received, true);
}

static void pause_test(void) {
#ifdef _WIN32
	Sleep(10);
#else
	usleep(10000);
#endif
}

static int wait_for(atomic(bool) *done) {
	timestamp_t deadline = current_timestamp() + 10000;
	while (!atomic_load(done) && current_timestamp() < deadline)
		pause_test();
	return atomic_load(done) ? 0 : -1;
}

static void on_pending(const juice_mux_pending_request_t *request, void *user_ptr) {
	(void)request;
	(void)user_ptr;
}

static uint16_t reserve_test_port(void) {
#ifdef _WIN32
	WSADATA data;
	if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
		return 0;
#endif
	socket_t socket_fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
	uint16_t port = 0;
	if (socket_fd != INVALID_SOCKET) {
		struct sockaddr_in6 address = {0};
		address.sin6_family = AF_INET6;
		address.sin6_addr = in6addr_loopback;
		socklen_t len = sizeof(address);
		if (bind(socket_fd, (struct sockaddr *)&address, len) == 0 &&
		    getsockname(socket_fd, (struct sockaddr *)&address, &len) == 0)
			port = ntohs(address.sin6_port);
		closesocket(socket_fd);
	}
#ifdef _WIN32
	WSACleanup();
#endif
	return port;
}

static int gather(juice_agent_t *agent, peer_t *peer) {
	return juice_gather_candidates(agent) == 0 && wait_for(&peer->gathered) == 0 ? 0 : -1;
}

static int transfer(juice_agent_t *a, juice_agent_t *b, peer_t *peer_a, peer_t *peer_b,
                    bool require_relay) {
	timestamp_t deadline = current_timestamp() + 10000;
	while (current_timestamp() < deadline &&
	       (juice_get_state(a) != JUICE_STATE_COMPLETED ||
	        juice_get_state(b) != JUICE_STATE_COMPLETED))
		pause_test();

	char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
	if (juice_get_state(a) != JUICE_STATE_COMPLETED ||
	    juice_get_state(b) != JUICE_STATE_COMPLETED ||
	    juice_get_selected_candidates(a, local, sizeof(local), NULL, 0) != 0 ||
	    (require_relay && !strstr(local, " typ relay"))) {
		fprintf(stderr, "No nominated local TURN candidate\n");
		return -1;
	}
	for (int round = 0; round < 2; ++round) {
		atomic_store(&peer_a->received, false);
		atomic_store(&peer_b->received, false);
		if (juice_send(a, message_a, sizeof(message_a)) != 0 ||
		    juice_send(b, message_b, sizeof(message_b)) != 0 ||
		    wait_for(&peer_a->received) != 0 || wait_for(&peer_b->received) != 0) {
			fprintf(stderr, "The peers did not exchange both datagrams\n");
			return -1;
		}
		// After the first packet has passed through a new TURN channel, the
		// next packet from the peer also arrives in a ChannelData frame.
		const char *delay = getenv("JUICE_TURN_TEST_REFRESH_MS");
		if (round == 0 && delay) {
			timestamp_t until = current_timestamp() + atoi(delay);
			while (current_timestamp() < until)
				pause_test();
		}
	}
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 7) {
		fprintf(stderr,
		        "usage: %s udp|tcp|tls host port poll|mux|thread accept|reject|proxy log-level\n",
		        argv[0]);
		return 2;
	}
	juice_turn_transport_t transport;
	if (strcmp(argv[1], "udp") == 0)
		transport = JUICE_TURN_TRANSPORT_UDP;
	else if (strcmp(argv[1], "tcp") == 0)
		transport = JUICE_TURN_TRANSPORT_TCP;
	else if (strcmp(argv[1], "tls") == 0)
		transport = JUICE_TURN_TRANSPORT_TLS;
	else
		return 2;

	juice_concurrency_mode_t mode;
	if (strcmp(argv[4], "mux") == 0)
		mode = JUICE_CONCURRENCY_MODE_MUX;
	else if (strcmp(argv[4], "thread") == 0)
		mode = JUICE_CONCURRENCY_MODE_THREAD;
	else if (strcmp(argv[4], "poll") == 0)
		mode = JUICE_CONCURRENCY_MODE_POLL;
	else
		return 2;
	bool proxy = strcmp(argv[5], "proxy") == 0;
	bool reject = proxy || strcmp(argv[5], "reject") == 0;
	if (proxy && mode != JUICE_CONCURRENCY_MODE_MUX)
		return 2;
	juice_set_log_level((juice_log_level_t)atoi(argv[6]));

	peer_t peer_a = { .kind = " typ relay", .expected = message_b, .expected_size = sizeof(message_b) };
	peer_t peer_b = { .kind = " typ host", .expected = message_a, .expected_size = sizeof(message_a) };
	peer_t peer_other = { .kind = " typ relay" };
	juice_config_t config = {
		.concurrency_mode = mode,
		.bind_address = transport == JUICE_TURN_TRANSPORT_UDP && mode != JUICE_CONCURRENCY_MODE_MUX
		                    ? "127.0.0.1" : "::1",
		.cb_candidate = on_candidate,
		.cb_gathering_done = on_done,
		.cb_recv = on_recv,
		.user_ptr = &peer_a,
		.mux_direct = true,
	};
	juice_agent_t *a = NULL, *b = NULL, *other = NULL;
	uint16_t mux_port = 0;
	bool listening = false;
	int result = 1;

	if (mode == JUICE_CONCURRENCY_MODE_MUX) {
		mux_port = reserve_test_port();
		juice_mux_pending_config_t pending = { .shared_endpoint = true };
		if (!mux_port || juice_mux_listen_pending(NULL, mux_port, &pending, on_pending, NULL) != 0)
			goto done;
		listening = true;
		// Only a UDP/IPv6 host socket is shared. The TURN allocations have
		// their own IPv4 sockets and can talk to the IPv4 peer.
		if (juice_mux_bind_endpoint(mux_port, "::1", NULL, 0) != 0)
			goto done;
		config.bind_address = NULL;
		config.local_port_range_begin = mux_port;
		config.local_port_range_end = mux_port;
		if (proxy) {
			const char *proxies[] = { "::1" };
			if (juice_mux_set_proxy_protocol(NULL, mux_port, proxies, 1) != 0)
				goto done;
		}
	}

	a = juice_create(&config);
	if (!a)
		goto done;

	juice_turn_server_t server = {
		.host = argv[2],
		.port = (uint16_t)atoi(argv[3]),
		.username = "juice",
		.password = "relay-test",
	};
	const char *tls_port = getenv("JUICE_TURN_TEST_TLS_PORT");
	if (juice_add_turn_server_with_transport(a, &server, transport) != 0)
		goto done;
	if (tls_port) {
		juice_turn_server_t secure = server;
		secure.port = (uint16_t)atoi(tls_port);
		if (transport != JUICE_TURN_TRANSPORT_UDP ||
		    juice_add_turn_server_with_transport(a, &server, JUICE_TURN_TRANSPORT_TCP) != 0 ||
		    juice_add_turn_server_with_transport(a, &secure, JUICE_TURN_TRANSPORT_TLS) != 0)
			goto done;
	}
	if (gather(a, &peer_a) != 0) {
		fprintf(stderr, "TURN candidate gathering failed to finish\n");
		goto done;
	}
	if (!!peer_a.candidate[0] == reject) {
		fprintf(stderr, "%s TURN relay candidate\n", reject ? "Unexpected" : "Missing");
		goto done;
	}
	if (tls_port && peer_a.candidates_count != 3) {
		fprintf(stderr, "Expected one relay candidate per TURN transport, got %u\n",
		        peer_a.candidates_count);
		goto done;
	}
	if (reject || (transport == JUICE_TURN_TRANSPORT_UDP && mode != JUICE_CONCURRENCY_MODE_MUX)) {
		result = 0;
		goto done;
	}

	if (mode == JUICE_CONCURRENCY_MODE_MUX) {
		config.user_ptr = &peer_other;
		other = juice_create(&config);
		juice_mux_stats_t stats;
		if (!other || juice_add_turn_server_with_transport(other, &server, transport) != 0 ||
		    gather(other, &peer_other) != 0 || !peer_other.candidate[0] ||
		    strcmp(peer_a.candidate, peer_other.candidate) == 0 ||
		    juice_mux_get_stats(NULL, mux_port, &stats) != 0 || stats.agents != 2) {
			fprintf(stderr, "Shared mux peers did not get independent TURN allocations\n");
			goto done;
		}
		juice_destroy(other);
		other = NULL;
	}

	config.concurrency_mode = JUICE_CONCURRENCY_MODE_POLL;
	config.bind_address = "127.0.0.1";
	config.local_port_range_begin = config.local_port_range_end = 0;
	config.user_ptr = &peer_b;
	b = juice_create(&config);
	if (!b)
		goto done;

	// Exchange credentials using the gathered descriptions with candidate lines
	// withheld. Advertise only the relay towards the IPv4 peer and only the
	// IPv4 peer towards the relay client, whose UDP socket is bound to ::1.
	char sdp_a[JUICE_MAX_SDP_STRING_LEN], sdp_b[JUICE_MAX_SDP_STRING_LEN];
	if (juice_get_local_description(a, sdp_a, sizeof(sdp_a)) != 0 ||
	    juice_get_local_description(b, sdp_b, sizeof(sdp_b)) != 0)
		goto done;
	char *candidates = strstr(sdp_a, "a=candidate:");
	if (candidates)
		*candidates = '\0';

	if (juice_set_remote_description(a, sdp_b) != 0 ||
	    juice_set_remote_description(b, sdp_a) != 0 ||
	    gather(b, &peer_b) != 0 || !peer_b.candidate[0] ||
	    juice_add_remote_candidate(a, peer_b.candidate) != 0 ||
	    juice_add_remote_candidate(b, peer_a.candidate) != 0)
		goto done;
	juice_set_remote_gathering_done(a);
	juice_set_remote_gathering_done(b);
	result = transfer(a, b, &peer_a, &peer_b, true) != 0;

done:
	juice_destroy(other);
	juice_destroy(b);
	juice_destroy(a);
	if (proxy && listening)
		juice_mux_set_proxy_protocol(NULL, mux_port, NULL, 0);
	if (listening)
		juice_mux_listen_pending(NULL, mux_port, NULL, NULL, NULL);
	return result;
}
