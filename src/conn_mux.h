/**
 * Copyright (c) 2022 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_CONN_MUX_H
#define JUICE_CONN_MUX_H

#include "addr.h"
#include "conn.h"
#include "thread.h"
#include "timestamp.h"

#include <stdbool.h>
#include <stdint.h>

int conn_mux_registry_init(conn_registry_t *registry, udp_socket_config_t *config);
void conn_mux_registry_cleanup(conn_registry_t *registry);

int conn_mux_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config);
void conn_mux_cleanup(juice_agent_t *agent);
void conn_mux_lock(juice_agent_t *agent);
void conn_mux_unlock(juice_agent_t *agent);
bool conn_mux_has_proxy(const juice_agent_t *agent);
int conn_mux_interrupt_registry(conn_registry_t *registry);
int conn_mux_interrupt(juice_agent_t *agent);
int conn_mux_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                        int ds);
int conn_mux_send_from(juice_agent_t *agent, socket_t source, const addr_record_t *dst,
                       const char *data, size_t size, int ds);
socket_t conn_mux_check_socket(juice_agent_t *agent, const addr_record_t *dst, socket_t previous);
int conn_mux_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size);
int conn_mux_listen(conn_registry_t *registry, juice_cb_mux_incoming_t cb, void *user_ptr);
int conn_mux_listen_pending(conn_registry_t *registry, const juice_mux_pending_config_t *config,
                           juice_cb_mux_pending_t cb, void *user_ptr);
int conn_mux_begin_stop_pending(conn_registry_t *registry);
void conn_mux_wait_pending_callbacks(conn_registry_t *registry);
void conn_mux_finish_stop_pending(conn_registry_t *registry);
int conn_mux_verify_request(conn_registry_t *registry, uint64_t id, const char *password);
int conn_mux_attach_request(conn_registry_t *registry, uint64_t id, juice_agent_t *agent);
int conn_mux_reject_request(conn_registry_t *registry, uint64_t id);
int conn_mux_bind_endpoint(conn_registry_t *registry, const char *address,
                           char *reason, size_t reason_size);
int conn_mux_configure_endpoint(conn_registry_t *registry, unsigned int max_pending,
                                uint64_t timeout_ms, bool hold_unknown);
bool conn_mux_get_local_address(juice_agent_t *agent, socket_t socket, addr_record_t *local);
void conn_mux_get_stats(conn_registry_t *registry, juice_mux_stats_t *stats);
int conn_mux_set_admission(conn_registry_t *registry, const juice_mux_admission_t *admission);
int conn_mux_set_proxy_protocol(conn_registry_t *registry, const char *const *proxies,
                                size_t count);
int conn_mux_get_proxy_relay(conn_registry_t *registry, const addr_record_t *client,
                             addr_record_t *relay);
conn_registry_t *conn_mux_get_registry(udp_socket_config_t *config);
bool conn_mux_can_release_registry(conn_registry_t *registry);

#endif
