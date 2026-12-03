/**
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_TURN_CONNECTION_H
#define JUICE_TURN_CONNECTION_H

#include "addr.h"
#include "juice.h"

typedef struct turn_connection turn_connection_t;
typedef bool (*turn_connection_recv_t)(char *data, size_t size, void *user_ptr);

turn_connection_t *turn_connection_open(const addr_record_t *remote, const char *host,
                                juice_turn_transport_t transport);
void turn_connection_close(turn_connection_t *connection);
void turn_connection_release_udp(turn_connection_t *connection, const char *data, size_t size);
bool turn_connection_ready(const turn_connection_t *connection);
bool turn_connection_has_output(const turn_connection_t *connection);
bool turn_connection_has_buffered_input(const turn_connection_t *connection);
int turn_connection_send(turn_connection_t *connection, const char *data, size_t size, int ds);
bool turn_connection_pollfd(const turn_connection_t *connection, struct pollfd *pfd, uint64_t *generation);
int turn_connection_process(turn_connection_t *connection, short events, turn_connection_recv_t recv_frame,
                        void *user_ptr);

#endif
