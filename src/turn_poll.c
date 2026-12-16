/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "turn_poll.h"
#include "agent.h"

#include <stdlib.h>

static bool reserve_pollfds(turn_poll_set_t *set, nfds_t count) {
	if (set->capacity >= count)
		return true;
	nfds_t capacity = set->capacity * 2;
	if (capacity < count)
		capacity = count;
	struct pollfd *pfds = realloc(set->pfds, sizeof(*pfds) * capacity);
	if (!pfds)
		return false;
	set->pfds = pfds;
	set->capacity = capacity;
	return true;
}

bool turn_poll_set_prepare(turn_poll_set_t *set, nfds_t prefix) {
	if (!reserve_pollfds(set, prefix))
		return false;
	set->prefix = prefix;
	set->size = prefix;
	return true;
}

bool turn_poll_set_add(turn_poll_set_t *set, juice_agent_t *agent, int agent_index,
                       timestamp_t *next_timestamp) {
	for (int i = 0; i < agent->turn_connections_count; ++i) {
		turn_connection_t *connection = agent->turn_connections[i]->turn->connection;
		struct pollfd pfd;
		uint64_t generation;
		if (!turn_connection_pollfd(connection, &pfd, &generation))
			continue;

		nfds_t offset = set->size - set->prefix;
		if (offset >= set->watch_capacity) {
			nfds_t capacity = set->watch_capacity ? set->watch_capacity * 2 : 4;
			turn_poll_watch_t *watches = realloc(set->watches, sizeof(*watches) * capacity);
			if (!watches)
				return false;
			set->watches = watches;
			set->watch_capacity = capacity;
		}
		if (!reserve_pollfds(set, set->size + 1))
			return false;

		set->watches[offset] = (turn_poll_watch_t){ agent_index, i, generation };
		set->pfds[set->size++] = pfd;
		if (turn_connection_has_buffered_input(connection))
			*next_timestamp = current_timestamp();
	}
	return true;
}

void turn_poll_set_process(const turn_poll_set_t *set, conn_registry_t *registry,
                           juice_agent_t *single_agent, void (*updated)(juice_agent_t *agent)) {
	for (nfds_t i = set->prefix; i < set->size; ++i) {
		const turn_poll_watch_t *watch = set->watches + i - set->prefix;
		juice_agent_t *agent = single_agent;
		if (registry) {
			if (watch->agent_index >= registry->agents_size)
				continue;
			agent = registry->agents[watch->agent_index];
		}
		if (agent && agent->conn_impl &&
		    agent_turn_connection_process(agent, watch->stream_index, watch->generation,
		                              set->pfds[i].revents))
			updated(agent);
	}
}

void turn_poll_set_cleanup(turn_poll_set_t *set) {
	free(set->pfds);
	free(set->watches);
}
