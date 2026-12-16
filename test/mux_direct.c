/* SPDX-License-Identifier: MPL-2.0 */
#include "mux_test_helpers.h"
#include "ice.h"
#include <stdlib.h>

static atomic_uint calls, unexpected;
static atomic_uint_fast64_t last_id;
static const char *expected_ufrag;

static void incoming(const juice_mux_pending_request_t *request, void *ptr) {
	(void)ptr;
	if (strcmp(request->binding.local_ufrag, expected_ufrag) != 0)
		atomic_fetch_add(&unexpected, 1);
	atomic_store(&last_id, request->request_id);
	atomic_fetch_add(&calls, 1);
}

static uint64_t await_calls(unsigned int count) {
	for (int i = 0; i < 400 && atomic_load(&calls) < count; ++i) usleep(5000);
	assert(atomic_load(&calls) == count && atomic_load(&unexpected) == 0);
	return atomic_load(&last_id);
}

static bool established(juice_agent_t *agent) {
	juice_state_t state = juice_get_state(agent);
	return state == JUICE_STATE_CONNECTED || state == JUICE_STATE_COMPLETED;
}

// A direct agent completes ICE next to a pending listener; unknown ufrags still reach admission.
static void connectivity(void) {
	atomic_store(&calls, 0);
	expected_ufrag = "unknown";
	uint16_t port = test_port(), source;
	int fd = test_socket(&source);
	assert(juice_mux_listen_pending("127.0.0.1", port, NULL, incoming, NULL) == 0);
	juice_agent_t *direct = test_mux_agent(port, true);
	juice_config_t config = {0};
	config.bind_address = "127.0.0.1";
	juice_agent_t *remote = juice_create(&config);
	assert(remote);
	assert(juice_set_local_ice_attributes(remote, "peer", test_password) == 0);
	char sdp[JUICE_MAX_SDP_STRING_LEN];
	// The remote offers first and controls, like a joining client.
	assert(juice_get_local_description(remote, sdp, sizeof(sdp)) == 0);
	assert(juice_get_local_description(direct, sdp, sizeof(sdp)) == 0);
	assert(juice_set_remote_description(remote, sdp) == 0);
	assert(juice_gather_candidates(remote) == 0);
	for (int i = 0; i < 1000 && !(established(remote) && established(direct)); ++i) usleep(5000);
	assert(established(remote) && established(direct));
	assert(atomic_load(&calls) == 0);
	test_send(fd, port, "unknown", "peer", test_password);
	uint64_t id = await_calls(1);
	juice_mux_stats_t stats;
	assert(juice_mux_get_stats("127.0.0.1", port, &stats) == 0);
	assert(stats.pending == 1 && stats.notifications == 1 && stats.mapped_tuples >= 1);
	assert(juice_mux_reject_request("127.0.0.1", port, id) == 0);
	juice_destroy(remote);
	juice_destroy(direct);
	assert(juice_mux_listen_pending("127.0.0.1", port, NULL, NULL, NULL) == 0);
	close(fd);
}

// Checks that arrive before the direct agent is gathered are held for admission. A retransmission
// then reaches the agent by ufrag; the held requests can neither map that source again nor attach.
static void deferred_before_ready(void) {
	atomic_store(&calls, 0);
	expected_ufrag = "host";
	uint16_t port = test_port(), source, other_source;
	int fd = test_socket(&source), other = test_socket(&other_source);
	assert(juice_mux_listen_pending("127.0.0.1", port, NULL, incoming, NULL) == 0);
	test_send(fd, port, "host", "peer", test_password);
	uint64_t retransmitted = await_calls(1);
	test_send(other, port, "host", "peer", test_password);
	uint64_t held = await_calls(2);
	juice_agent_t *direct = test_mux_agent(port, true);
	test_send(fd, port, "host", "peer", test_password);
	test_response(fd);
	juice_mux_stats_t stats = test_received(port, 3);
	assert(stats.mapped_tuples == 1 && stats.pending == 2 && stats.duplicates == 0);
	assert(juice_mux_verify_request("127.0.0.1", port, retransmitted, test_password) == JUICE_ERR_FAILED);
	assert(juice_mux_verify_request("127.0.0.1", port, held, test_password) == 0);
	assert(juice_mux_attach_request("127.0.0.1", port, held, direct) == JUICE_ERR_INVALID);
	assert(juice_mux_reject_request("127.0.0.1", port, held) == 0);
	assert(juice_mux_get_stats("127.0.0.1", port, &stats) == 0);
	assert(stats.pending == 0 && stats.mapped_tuples == 1 && stats.notifications == 2);
	juice_destroy(direct);
	assert(juice_mux_listen_pending("127.0.0.1", port, NULL, NULL, NULL) == 0);
	close(other);
	close(fd);
}

// Generated ufrags are four characters, so live agents can share one. The password decides which
// agent a request is for, behind a pending listener and in plain mux mode alike. One no agent's
// password signs is held for the listener, whose own client may share the ufrag.
static void shared_ufrag(bool pending) {
	static const char other_password[] = "abcdefghijabcdefghijabcdefghij";
	atomic_store(&calls, 0);
	uint16_t port = test_port(), source, wrong_source;
	int fd = test_socket(&source), wrong = test_socket(&wrong_source);
	if (pending) assert(juice_mux_listen_pending("127.0.0.1", port, NULL, incoming, NULL) == 0);
	juice_agent_t *first = test_mux_agent_with(port, pending, test_password);
	juice_agent_t *second = test_mux_agent_with(port, pending, other_password);
	test_send(fd, port, "host", "peer", other_password);
	test_response_for(fd, other_password);
	test_send(wrong, port, "host", "peer", "wrongwrongwrongwrongwrongwrong");
	assert(!test_answered(wrong));
	juice_mux_stats_t stats = test_received(port, 2);
	assert(stats.mapped_tuples == 1);
	if (pending)
		assert(juice_mux_reject_request("127.0.0.1", port, await_calls(1)) == 0);
	else
		assert(stats.rejected == 1 && atomic_load(&calls) == 0);
	juice_destroy(second);
	juice_destroy(first);
	if (pending) assert(juice_mux_listen_pending("127.0.0.1", port, NULL, NULL, NULL) == 0);
	close(wrong);
	close(fd);
}

// The listener's own client may share a direct agent's ufrag. The direct agent's peer still goes straight
// to it, and a request only the client's password signs is held, verified, attached and answered.
static void listener_client_shares_a_direct_ufrag(void) {
	static const char listener_password[] = "abcdefghijabcdefghijabcdefghij";
	atomic_store(&calls, 0);
	uint16_t port = test_port(), direct_source, listener_source;
	int direct_fd = test_socket(&direct_source), listener_fd = test_socket(&listener_source);
	assert(juice_mux_listen_pending("127.0.0.1", port, NULL, incoming, NULL) == 0);
	juice_agent_t *direct = test_mux_agent_with(port, true, test_password);
	juice_agent_t *client = test_mux_agent_with(port, false, listener_password);

	test_send(direct_fd, port, "host", "peer", test_password);
	test_response_for(direct_fd, test_password);
	assert(atomic_load(&calls) == 0);

	test_send(listener_fd, port, "host", "peer", listener_password);
	uint64_t id = await_calls(1);
	assert(juice_mux_verify_request("127.0.0.1", port, id, test_password) == JUICE_ERR_FAILED);
	test_send(listener_fd, port, "host", "peer", listener_password);
	id = await_calls(2);
	assert(juice_mux_verify_request("127.0.0.1", port, id, listener_password) == 0);
	assert(juice_mux_attach_request("127.0.0.1", port, id, direct) == JUICE_ERR_INVALID);
	assert(juice_mux_attach_request("127.0.0.1", port, id, client) == 0);
	test_response_for(listener_fd, listener_password);

	juice_mux_stats_t stats;
	assert(juice_mux_get_stats("127.0.0.1", port, &stats) == 0);
	assert(stats.mapped_tuples == 2 && stats.pending == 0);
	juice_destroy(client);
	juice_destroy(direct);
	assert(juice_mux_listen_pending("127.0.0.1", port, NULL, NULL, NULL) == 0);
	close(listener_fd);
	close(direct_fd);
}

// An agent checks no more remote addresses than its candidate limit, so no more map to it, however
// many its password signs for
static void caps_mapped_addresses(void) {
	enum { SOURCES = ICE_MAX_CANDIDATES_COUNT + 10 };
	uint16_t port = test_port(), source;
	int fds[SOURCES];
	juice_agent_t *agent = test_mux_agent(port, true);
	for (int i = 0; i < SOURCES; ++i) {
		fds[i] = test_socket(&source);
		test_send(fds[i], port, "host", "peer", test_password);
	}
	juice_mux_stats_t stats = test_received(port, SOURCES);
	assert(stats.mapped_tuples == ICE_MAX_CANDIDATES_COUNT);
	assert(stats.rejected == SOURCES - ICE_MAX_CANDIDATES_COUNT);
	juice_destroy(agent);
	for (int i = 0; i < SOURCES; ++i) close(fds[i]);
}

// A shared endpoint advertises each socket and replays the original authenticated check
// when the matching peer starts, without waiting for a STUN retransmission.
static void shared_endpoint_replays(void) {
	atomic_store(&calls, 0);
	expected_ufrag = "host";
	uint16_t port = test_port(), source;
	int fd = test_socket(&source);
	juice_mux_pending_config_t options = {.shared_endpoint = true};
	assert(juice_mux_listen_pending(NULL, port, &options, incoming, NULL) == 0);
	assert(juice_mux_bind_endpoint(port, "127.0.0.1", NULL, 0) == 0);
	assert(juice_mux_bind_endpoint(port, "::1", NULL, 0) == 0);
	assert(juice_mux_configure_endpoint(port, 8, 1000, true) == 0);
	test_send(fd, port, "host", "peer", test_password);
	await_calls(1);

	juice_config_t config = {0};
	config.concurrency_mode = JUICE_CONCURRENCY_MODE_MUX;
	config.mux_direct = true;
	config.local_port_range_begin = config.local_port_range_end = port;
	juice_agent_t *agent = juice_create(&config);
	assert(agent);
	assert(juice_set_local_ice_attributes(agent, "host", test_password) == 0);
	assert(juice_set_remote_description(agent,
	    "a=ice-ufrag:peer\r\na=ice-pwd:012345678901234567890123456789\r\n") == 0);
	assert(juice_gather_candidates(agent) == 0);
	test_response(fd);

	char sdp[JUICE_MAX_SDP_STRING_LEN];
	assert(juice_get_local_description(agent, sdp, sizeof(sdp)) == 0);
	assert(strstr(sdp, "127.0.0.1 ") && strstr(sdp, "::1 "));
	juice_mux_stats_t stats;
	assert(juice_mux_get_stats(NULL, port, &stats) == 0);
	assert(stats.pending == 0 && stats.replayed == 1 && stats.bytes_sent > 0);
	juice_destroy(agent);
	assert(juice_mux_listen_pending(NULL, port, NULL, NULL, NULL) == 0);
	close(fd);
}

static void send_binding(int fd, const struct sockaddr_in *destination, stun_message_t *message) {
	char buffer[512];
	int size = _juice_stun_write(buffer, sizeof(buffer), message, test_password);
	assert(size > 0);
	assert(sendto(fd, buffer, size, 0, (const struct sockaddr *)destination,
	              sizeof(*destination)) == size);
}

static int read_binding(int fd, struct sockaddr_in *sender, stun_message_t *message) {
	struct pollfd pfd = {.fd = fd, .events = POLLIN};
	assert(poll(&pfd, 1, 50) >= 0);
	if (!(pfd.revents & POLLIN)) return 0;
	char buffer[512];
	socklen_t length = sizeof(*sender);
	int size = (int)recvfrom(fd, buffer, sizeof(buffer), 0, (struct sockaddr *)sender, &length);
	assert(size > 0 && _juice_stun_read(buffer, size, message) > 0);
	assert(_juice_stun_check_integrity(buffer, size, message, test_password));
	return 1;
}

static void await_binding_success_on(int fd, const struct sockaddr_in *destination,
                                     const stun_message_t *request) {
	for (int i = 0; i < 40; ++i) {
		struct sockaddr_in sender;
		stun_message_t message;
		if (read_binding(fd, &sender, &message) && message.msg_class == STUN_CLASS_RESP_SUCCESS &&
		    memcmp(message.transaction_id, request->transaction_id, STUN_TRANSACTION_ID_SIZE) == 0) {
			assert(sender.sin_addr.s_addr == destination->sin_addr.s_addr);
			return;
		}
	}
	assert(!"No symmetric Binding response");
}

static void await_check_on(int fd, const struct sockaddr_in *destination, stun_message_t *check) {
	for (int i = 0; i < 40; ++i) {
		struct sockaddr_in sender;
		if (read_binding(fd, &sender, check) && check->msg_class == STUN_CLASS_REQUEST &&
		    sender.sin_addr.s_addr == destination->sin_addr.s_addr)
			return;
	}
	assert(!"No Binding check from nominated socket");
}

static void assert_data_from(juice_agent_t *agent, int fd, const struct sockaddr_in *expected) {
	assert(juice_send(agent, "data", 4) == 0);
	for (int i = 0; i < 40; ++i) {
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		assert(poll(&pfd, 1, 50) >= 0);
		if (!(pfd.revents & POLLIN))
			continue;
		struct sockaddr_in sender;
		socklen_t length = sizeof(sender);
		char bytes[512];
		ssize_t size = recvfrom(fd, bytes, sizeof(bytes), 0, (struct sockaddr *)&sender, &length);
		assert(size > 0);
		if (size == 4 && memcmp(bytes, "data", 4) == 0) {
			assert(sender.sin_addr.s_addr == expected->sin_addr.s_addr);
			return;
		}
	}
	assert(!"No application data received");
}

static void shared_endpoint_keeps_nominated_socket(bool nominate_another_socket) {
	const char *second_address = getenv("JUICE_TEST_SECOND_LOCAL_ADDRESS");
	if (!second_address) second_address = "127.0.0.2";
	uint16_t port = test_port(), source;
	int fd = test_socket(&source);
	juice_mux_pending_config_t options = {.shared_endpoint = true};
	assert(juice_mux_listen_pending(NULL, port, &options, incoming, NULL) == 0);
	assert(juice_mux_bind_endpoint(port, "127.0.0.1", NULL, 0) == 0);
	assert(juice_mux_bind_endpoint(port, second_address, NULL, 0) == 0);

	struct sockaddr_in first = {.sin_family = AF_INET, .sin_port = htons(port)};
	struct sockaddr_in second = first;
	assert(inet_pton(AF_INET, "127.0.0.1", &first.sin_addr) == 1);
	assert(inet_pton(AF_INET, second_address, &second.sin_addr) == 1);
	assert(first.sin_addr.s_addr != second.sin_addr.s_addr);

	juice_config_t config = {.concurrency_mode = JUICE_CONCURRENCY_MODE_MUX, .mux_direct = true,
	                        .local_port_range_begin = port, .local_port_range_end = port};
	juice_agent_t *agent = juice_create(&config);
	assert(agent && juice_set_local_ice_attributes(agent, "host", test_password) == 0);
	char sdp[512];
	snprintf(sdp, sizeof(sdp), "a=ice-ufrag:peer\r\na=ice-pwd:%s\r\n"
	         "a=candidate:1 1 UDP 2122260223 127.0.0.1 %hu typ host\r\n", test_password, source);
	assert(juice_set_remote_description(agent, sdp) == 0);
	assert(juice_gather_candidates(agent) == 0);

	// Answer only on the second path, even though the first is preferred initially.
	struct sockaddr_in sender;
	stun_message_t check;
	bool checked_first = false, checked_second = false;
	for (int i = 0; i < 80 && !checked_second; ++i) {
		if (!read_binding(fd, &sender, &check)) continue;
		assert(check.msg_class == STUN_CLASS_REQUEST);
		checked_first |= sender.sin_addr.s_addr == first.sin_addr.s_addr;
		checked_second = sender.sin_addr.s_addr == second.sin_addr.s_addr;
	}
	assert(checked_first && checked_second);
	stun_message_t response = {.msg_class = STUN_CLASS_RESP_SUCCESS, .msg_method = STUN_METHOD_BINDING};
	memcpy(response.transaction_id, check.transaction_id, STUN_TRANSACTION_ID_SIZE);
	memcpy(&response.mapped.addr, &second, sizeof(second));
	response.mapped.len = sizeof(second);
	send_binding(fd, &second, &response);
	for (int i = 0; i < 400 && !established(agent); ++i) usleep(5000);
	assert(established(agent));

	stun_message_t nomination = {.msg_class = STUN_CLASS_REQUEST, .msg_method = STUN_METHOD_BINDING,
	                            .priority = 123456, .has_ice_controlling = true,
	                            .ice_controlling = 123456789, .use_candidate = true};
	const struct sockaddr_in *nominated = nominate_another_socket ? &first : &second;
	const struct sockaddr_in *alternate = nominate_another_socket ? &second : &first;
	strcpy(nomination.credentials.username, "host:peer");
	memcpy(nomination.transaction_id, "nominate-one", STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, nominated, &nomination);
	if (nominate_another_socket) {
		await_check_on(fd, nominated, &check);
		assert(juice_get_state(agent) != JUICE_STATE_COMPLETED);
		memcpy(response.transaction_id, check.transaction_id, STUN_TRANSACTION_ID_SIZE);
		memcpy(&response.mapped.addr, nominated, sizeof(*nominated));
		send_binding(fd, nominated, &response);
	}
	for (int i = 0; i < 400 && juice_get_state(agent) != JUICE_STATE_COMPLETED; ++i) usleep(5000);
	assert(juice_get_state(agent) == JUICE_STATE_COMPLETED);

	// A later check to the other address needs a symmetric response and leaves data on the nominated one.
	nomination.use_candidate = false;
	memcpy(nomination.transaction_id, "other-socket", STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, alternate, &nomination);
	await_binding_success_on(fd, alternate, &nomination);
	char local[JUICE_MAX_ADDRESS_STRING_LEN];
	assert(juice_get_selected_addresses(agent, local, sizeof(local), NULL, 0) == 0);
	const char *nominated_address = nominate_another_socket ? "127.0.0.1" : second_address;
	assert(strstr(local, nominated_address) == local);

	assert_data_from(agent, fd, nominated);

	// A new nomination must be checked on its own socket before moving established traffic.
	nomination.use_candidate = true;
	memcpy(nomination.transaction_id, "nominate-two", STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, alternate, &nomination);
	await_check_on(fd, alternate, &check);
	assert(juice_get_state(agent) == JUICE_STATE_COMPLETED);
	memcpy(response.transaction_id, check.transaction_id, STUN_TRANSACTION_ID_SIZE);
	memcpy(&response.mapped.addr, alternate, sizeof(*alternate));

	// A matching transaction on the old socket cannot verify the proposed route.
	send_binding(fd, nominated, &response);
	stun_message_t regular = nomination;
	regular.use_candidate = false;
	memcpy(regular.transaction_id, "other-check1", STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, nominated, &regular);
	await_binding_success_on(fd, nominated, &regular);
	assert_data_from(agent, fd, nominated);

	// A failed check on the new socket leaves the old route active.
	stun_message_t error = {.msg_class = STUN_CLASS_RESP_ERROR, .msg_method = STUN_METHOD_BINDING,
	                        .error_code = 400};
	memcpy(error.transaction_id, check.transaction_id, STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, alternate, &error);
	memcpy(regular.transaction_id, "other-check2", STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, alternate, &regular);
	await_binding_success_on(fd, alternate, &regular);
	assert(juice_get_state(agent) == JUICE_STATE_COMPLETED);
	assert_data_from(agent, fd, nominated);

	// A fresh nomination succeeds after the alternate socket answers its own check.
	memcpy(nomination.transaction_id, "nominate-new", STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, alternate, &nomination);
	await_check_on(fd, alternate, &check);
	assert(memcmp(response.transaction_id, check.transaction_id, STUN_TRANSACTION_ID_SIZE) != 0);
	memcpy(response.transaction_id, check.transaction_id, STUN_TRANSACTION_ID_SIZE);
	send_binding(fd, alternate, &response);
	const char *alternate_address = nominate_another_socket ? second_address : "127.0.0.1";
	char expected[JUICE_MAX_ADDRESS_STRING_LEN];
	snprintf(expected, sizeof(expected), "%s:%hu", alternate_address, port);
	for (int i = 0; i < 400; ++i) {
		assert(juice_get_selected_addresses(agent, local, sizeof(local), NULL, 0) == 0);
		if (strcmp(local, expected) == 0)
			break;
		usleep(5000);
	}
	assert(strcmp(local, expected) == 0);
	assert(juice_get_state(agent) == JUICE_STATE_COMPLETED);
	assert_data_from(agent, fd, alternate);

	juice_destroy(agent);
	assert(juice_mux_listen_pending(NULL, port, NULL, NULL, NULL) == 0);
	close(fd);
}

static void shared_endpoint_updates_held_limits(void) {
	atomic_store(&calls, 0);
	expected_ufrag = "host";
	uint16_t port = test_port(), source;
	int first = test_socket(&source), second = test_socket(&source);
	juice_mux_pending_config_t options = {.shared_endpoint = true};
	assert(juice_mux_listen_pending(NULL, port, &options, incoming, NULL) == 0);
	assert(juice_mux_bind_endpoint(port, "127.0.0.1", NULL, 0) == 0);
	assert(juice_mux_configure_endpoint(port, 2, 3000, true) == 0);
	test_send(first, port, "host", "peer", test_password);
	test_send(second, port, "host", "peer", test_password);
	await_calls(2);

	assert(juice_mux_configure_endpoint(port, 1, 3000, true) == 0);
	juice_mux_stats_t stats;
	assert(juice_mux_get_stats(NULL, port, &stats) == 0);
	assert(stats.pending == 1 && stats.pending_dropped == 1);

	usleep(5000);
	assert(juice_mux_configure_endpoint(port, 1, 1, true) == 0);
	assert(juice_mux_get_stats(NULL, port, &stats) == 0);
	assert(stats.pending == 0 && stats.expired == 1);

	assert(juice_mux_listen_pending(NULL, port, NULL, NULL, NULL) == 0);
	close(first);
	close(second);
}

static void shared_endpoint_discards_oversized_datagrams(void) {
	atomic_store(&calls, 0);
	expected_ufrag = "host";
	uint16_t port = test_port(), source;
	int fd = test_socket(&source);
	juice_mux_pending_config_t options = {.shared_endpoint = true};
	assert(juice_mux_listen_pending(NULL, port, &options, incoming, NULL) == 0);
	assert(juice_mux_bind_endpoint(port, "127.0.0.1", NULL, 0) == 0);
	assert(juice_mux_configure_endpoint(port, 8, 1000, true) == 0);

	struct sockaddr_in destination = {.sin_family = AF_INET, .sin_port = htons(port)};
	assert(inet_pton(AF_INET, "127.0.0.1", &destination.sin_addr) == 1);
	char oversized[8192] = {0};
	assert(sendto(fd, oversized, sizeof(oversized), 0, (const struct sockaddr *)&destination,
	              sizeof(destination)) == sizeof(oversized));
	test_send(fd, port, "host", "peer", test_password);
	await_calls(1);
	juice_mux_stats_t stats;
	assert(juice_mux_get_stats(NULL, port, &stats) == 0);
	assert(stats.received == 2 && stats.rejected == 1 && stats.bytes_received > sizeof(oversized));

	assert(juice_mux_listen_pending(NULL, port, NULL, NULL, NULL) == 0);
	close(fd);
}

#ifdef __linux__
static void shared_endpoint_filters_candidates_before_limiting_count(void) {
	uint16_t port = test_port();
	juice_mux_pending_config_t options = {.shared_endpoint = true};
	assert(juice_mux_listen_pending(NULL, port, &options, incoming, NULL) == 0);
	char address[32];
	for (int i = 1; i <= ICE_MAX_CANDIDATES_COUNT; ++i) {
		snprintf(address, sizeof(address), "127.0.0.%d", i);
		assert(juice_mux_bind_endpoint(port, address, NULL, 0) == 0);
	}
	juice_config_t config = {.concurrency_mode = JUICE_CONCURRENCY_MODE_MUX, .mux_direct = true,
	                        .local_port_range_begin = port, .local_port_range_end = port};
	juice_agent_t *agent = juice_create(&config);
	assert(agent);
	const char *allowed = address;
	assert(juice_set_candidate_addresses(agent, false, &allowed, 1) == 0);
	assert(juice_gather_candidates(agent) == 0);

	char sdp[JUICE_MAX_SDP_STRING_LEN], candidate[40];
	snprintf(candidate, sizeof(candidate), " %s %hu typ host", address, port);
	assert(juice_get_local_description(agent, sdp, sizeof(sdp)) == 0);
	assert(strstr(sdp, candidate));
	juice_destroy(agent);
	assert(juice_mux_listen_pending(NULL, port, NULL, NULL, NULL) == 0);
}
#endif

static void shared_endpoint_authenticates_derived_passwords(void) {
	atomic_store(&calls, 0);
	expected_ufrag = "host";
	uint16_t port = test_port(), source;
	int fd = test_socket(&source);
	juice_mux_pending_config_t options = {.shared_endpoint = true};
	assert(juice_mux_listen_pending(NULL, port, &options, incoming, NULL) == 0);
	assert(juice_mux_bind_endpoint(port, "127.0.0.1", NULL, 0) == 0);
	assert(juice_mux_configure_endpoint(port, 8, 1000, true) == 0);
	const char context[] = "grouped endpoint";
	char secret[80];
	memset(secret, 'a', sizeof(secret));
	const juice_mux_admission_key_t key = {"ho", secret, sizeof(secret)};
	const juice_mux_admission_t admission = {context, sizeof(context) - 1, &key, 1};
	assert(juice_mux_set_admission(NULL, port, &admission) == 0);

	test_send(fd, port, "host", "peer", test_password);
	test_send(fd, port, "host", "peer", "J/GgSZs1pEll6r0cETNg4aV4LCvNqSEj");
	uint64_t request = await_calls(1);
	juice_mux_stats_t stats;
	assert(juice_mux_get_stats(NULL, port, &stats) == 0);
	assert(stats.pending == 1 && stats.unauthenticated == 1);
	assert(juice_mux_reject_request(NULL, port, request) == 0);
	assert(juice_mux_get_stats(NULL, port, &stats) == 0);
	assert(stats.pending == 0 && stats.application_rejected == 1);

	assert(juice_mux_listen_pending(NULL, port, NULL, NULL, NULL) == 0);
	close(fd);
}

int main(void) {
	juice_set_log_level(JUICE_LOG_LEVEL_FATAL);
	connectivity();
	shared_endpoint_replays();
	shared_endpoint_keeps_nominated_socket(false);
	shared_endpoint_keeps_nominated_socket(true);
	shared_endpoint_updates_held_limits();
	shared_endpoint_discards_oversized_datagrams();
#ifdef __linux__
	shared_endpoint_filters_candidates_before_limiting_count();
#endif
	shared_endpoint_authenticates_derived_passwords();
	deferred_before_ready();
	shared_ufrag(true);
	shared_ufrag(false);
	listener_client_shares_a_direct_ufrag();
	caps_mapped_addresses();
	puts("direct mux agents: ufrag routing beside a pending listener, held requests stay "
	     "admission-only, shared ufrags, a listener client sharing a direct ufrag, mapped "
	     "addresses capped, shared endpoint replay, nomination, limits and admission PASS");
}
