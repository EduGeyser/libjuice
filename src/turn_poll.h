/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_TURN_POLL_H
#define JUICE_TURN_POLL_H

#include "conn.h"

typedef struct turn_poll_watch {
	int agent_index;
	int stream_index;
	uint64_t generation;
} turn_poll_watch_t;

typedef struct turn_poll_set {
	struct pollfd *pfds;
	turn_poll_watch_t *watches;
	nfds_t size;
	nfds_t prefix;
	nfds_t capacity;
	nfds_t watch_capacity;
} turn_poll_set_t;

// Connection modes own the first 'prefix' poll descriptors.
bool turn_poll_set_prepare(turn_poll_set_t *set, nfds_t prefix);
bool turn_poll_set_add(turn_poll_set_t *set, juice_agent_t *agent, int agent_index,
                       timestamp_t *next_timestamp);
void turn_poll_set_process(const turn_poll_set_t *set, conn_registry_t *registry,
                           juice_agent_t *single_agent, void (*updated)(juice_agent_t *agent));
void turn_poll_set_cleanup(turn_poll_set_t *set);

#endif
