/**
 * Copyright (c) 2026
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "agent.h"

#include <stdio.h>
#include <string.h>

// Reproduces a valid incoming check before SDP: the learned public remote
// peer-reflexive endpoint must remain attached to its active candidate pair.
int test_remote_description_early_stun(void) {
	juice_config_t config = {0};
	juice_agent_t *agent = juice_create(&config);
	if (!agent)
		return -1;

	// Process an authenticated STUN check without opening a network socket.
	agent->state = JUICE_STATE_CONNECTING;
	agent->mode = AGENT_MODE_CONTROLLED;

	stun_message_t request = {0};
	request.msg_class = STUN_CLASS_REQUEST;
	request.msg_method = STUN_METHOD_BINDING;
	request.priority = 123456789;
	request.has_ice_controlling = true;
	request.ice_controlling = 1;
	snprintf(request.credentials.username, sizeof(request.credentials.username), "%s:%s",
	         agent->local.ice_ufrag, "remote");

	char packet[512];
	int const size = stun_write(packet, sizeof(packet), &request, agent->local.ice_pwd);
	if (size <= 0) {
		juice_destroy(agent);
		return -1;
	}

	struct sockaddr_in address = {0};
	address.sin_family = AF_INET;
	address.sin_port = htons(17212);
	if (inet_pton(AF_INET, "79.127.184.208", &address.sin_addr) != 1) {
		juice_destroy(agent);
		return -1;
	}
	addr_record_t source = {0};
	memcpy(&source.addr, &address, sizeof(address));
	source.len = sizeof(address);
	source.socktype = SOCK_DGRAM;

	(void)agent_input(agent, packet, (size_t)size, &source, NULL, INVALID_SOCKET);
	bool const learned = agent->remote.candidates_count == 1 &&
	                     agent->candidate_pairs_count == 1 && agent->entries_count == 1 &&
	                     agent->remote.candidates[0].type == ICE_CANDIDATE_TYPE_PEER_REFLEXIVE &&
	                     agent->remote.candidates[0].priority == request.priority &&
	                     agent->candidate_pairs[0].remote == &agent->remote.candidates[0] &&
	                     agent->entries[0].pair == &agent->candidate_pairs[0] &&
	                     addr_record_is_equal(&agent->entries[0].record, &source, true);
	if (!learned) {
		fprintf(stderr, "Early STUN check failed to create a peer-reflexive pair\n");
		juice_destroy(agent);
		return -1;
	}

	ice_candidate_pair_t *pair = &agent->candidate_pairs[0];
	agent_stun_entry_t *entry = &agent->entries[0];
	uint32_t const original_priority = pair->remote->priority;
	uint64_t const original_pair_priority = pair->priority;

	// Simulate the pair already being selected; SDP must not disturb it.
	pair->state = ICE_CANDIDATE_PAIR_STATE_SUCCEEDED;
	pair->nominated = true;
	agent->selected_pair = pair;
	atomic_store(&agent->selected_entry, entry);

	char const sdp[] =
	    "a=ice-ufrag:remote\r\n"
	    "a=ice-pwd:0123456789012345678901\r\n"
	    "a=candidate:1 1 UDP 2100000000 172.18.0.6 51029 typ host\r\n"
	    "a=candidate:2 1 UDP 2114000000 79.127.184.208 17212 typ srflx\r\n";
	bool ok = juice_set_remote_description(agent, sdp) == JUICE_ERR_SUCCESS;

	// Keep the STUN-learned pair intact while accepting separately signaled
	// candidates, including a server-reflexive candidate for the same endpoint.
	ice_candidate_t *signaled = ice_find_candidate_from_addr(
	    &agent->remote, &source, ICE_CANDIDATE_TYPE_SERVER_REFLEXIVE);
	ok &= pair->remote == &agent->remote.candidates[0] &&
	      pair->remote->type == ICE_CANDIDATE_TYPE_PEER_REFLEXIVE &&
	      pair->remote->priority == original_priority &&
	      pair->priority == original_pair_priority &&
	      addr_record_is_equal(&pair->remote->resolved, &source, true) &&
	      addr_record_is_equal(&entry->record, &source, true) &&
	      pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED && pair->nominated &&
	      agent->selected_pair == pair &&
	      signaled && signaled != pair->remote && signaled->priority == 2114000000;

	// The application must still see the public endpoint, not the private
	// host candidate advertised in the late SDP.
	char remote_address[JUICE_MAX_ADDRESS_STRING_LEN] = {0};
	ok &= juice_get_selected_addresses(agent, NULL, 0, remote_address,
	                                 sizeof(remote_address)) == JUICE_ERR_SUCCESS &&
	      strcmp(remote_address, "79.127.184.208:17212") == 0;

	// A subsequent same-address trickle must not displace the selected pair.
	char const matching_trickle[] =
	    "a=candidate:4 1 UDP 2116000000 79.127.184.208 17212 typ srflx";
	ok &= juice_add_remote_candidate(agent, matching_trickle) == JUICE_ERR_SUCCESS &&
	      pair->remote == &agent->remote.candidates[0] &&
	      addr_record_is_equal(&pair->remote->resolved, &source, true) &&
	      pair->state == ICE_CANDIDATE_PAIR_STATE_SUCCEEDED &&
	      agent->selected_pair == pair;

	if (!ok)
		fprintf(stderr, "Early peer-reflexive candidate or selected path changed after signaling\n");

	juice_destroy(agent);
	return ok ? 0 : -1;
}

typedef struct selected_pair_report {
	unsigned int count;
	char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
	char remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
} selected_pair_report_t;

static void on_selected_pair(juice_agent_t *agent, const char *local, const char *remote,
                             void *user_ptr) {
	(void)agent;
	selected_pair_report_t *report = user_ptr;
	++report->count;
	snprintf(report->local, sizeof(report->local), "%s", local);
	snprintf(report->remote, sizeof(report->remote), "%s", remote);
}

int test_selected_local_candidate(void) {
	selected_pair_report_t report = {0};
	juice_config_t config = {.cb_selected_pair_changed = on_selected_pair, .user_ptr = &report};
	juice_agent_t *agent = juice_create(&config);
	if (!agent)
		return -1;

	const char local_sdp[] = "a=candidate:1 1 UDP 2122260223 192.0.2.1 5000 typ host";
	const char remote_sdp[] = "a=ice-ufrag:peer\r\na=ice-pwd:012345678901234567890123456789\r\n"
	                          "a=candidate:1 1 UDP 2122260223 192.0.2.2 5001 typ host\r\n";
	ice_candidate_t candidate;
	bool ok = ice_parse_candidate_sdp(local_sdp, &candidate) == 0 &&
	          ice_add_candidate(&candidate, &agent->local) == 0 &&
	          juice_set_remote_description(agent, remote_sdp) == JUICE_ERR_SUCCESS &&
	          agent->entries_count == 1;

	if (ok) {
		// Process a check response before its local address is known, then one that supplies it.
		agent->state = JUICE_STATE_CONNECTING;
		agent_stun_entry_t *entry = agent->entries;
		stun_message_t response = {.msg_class = STUN_CLASS_RESP_SUCCESS,
		                           .msg_method = STUN_METHOD_BINDING};
		char local[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
		char remote[JUICE_MAX_CANDIDATE_SDP_STRING_LEN];
		timestamp_t next;
		ok = agent_process_stun_binding(agent, &response, entry, &entry->record, NULL,
		                                INVALID_SOCKET) == 0 &&
		     agent_bookkeeping(agent, &next) == 0 &&
		     juice_get_selected_candidates(agent, local, sizeof(local), remote, sizeof(remote)) == 0 &&
		     !local[0] && strstr(remote, " 192.0.2.2 5001 typ host") &&
		     report.count == 1 && !report.local[0] && strcmp(report.remote, remote) == 0 &&
		     juice_get_selected_addresses(agent, local, sizeof(local), NULL, 0) == JUICE_ERR_NOT_AVAIL;
		if (!ok)
			fprintf(stderr, "The unknown local candidate must be empty in the getter and callback\n");

		response.mapped = candidate.resolved;
		bool refined = agent_process_stun_binding(agent, &response, entry, &entry->record, NULL,
		                                          INVALID_SOCKET) == 0 &&
		               agent_bookkeeping(agent, &next) == 0 &&
		               juice_get_selected_candidates(agent, local, sizeof(local), remote,
		                                             sizeof(remote)) == 0 &&
		               strstr(local, " 192.0.2.1 5000 typ host") &&
		               report.count == 2 && strcmp(report.local, local) == 0 &&
		               strcmp(report.remote, remote) == 0 &&
		               agent_bookkeeping(agent, &next) == 0 && report.count == 2;
		if (!refined)
			fprintf(stderr, "The learned local candidate must be reported exactly once\n");
		ok = ok && refined;
	}

	juice_destroy(agent);
	return ok ? 0 : -1;
}
