/**
 * Copyright (c) 2022 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "conn_mux.h"
#include "agent.h"
#include "base64.h"
#include "log.h"
#include "mux_proxy.h"
#include "socket.h"
#include "stun.h"
#include "thread.h"
#include "turn_poll.h"
#include "udp.h"

#include <assert.h>
#include <string.h>
#include <stdio.h>

#define MAX_MUX_DATAGRAM_SIZE 4096
#define INITIAL_MAP_SIZE 16
#define MAX_PENDING_PACKET_SIZE 2048
#define MAX_NOTIFICATIONS_PER_TICK 64
#define ICE_CHARACTERS "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
#define MAX_ADMISSION_CONTEXT 1024
#define MAX_ADMISSION_KEYS 8
#define MAX_ADMISSION_PREFIX 16
#define MAX_ADMISSION_SECRET 64
#define ADMISSION_DIGEST_SIZE 24

typedef struct admission_key {
	char *prefix;
	size_t prefix_size, secret_size;
	uint8_t *secret;
} admission_key_t;

typedef struct admission {
	size_t context_size;
	uint8_t *input; // Context followed by space for the received ufrag
	int keys_count;
	admission_key_t keys[];
} admission_t;

typedef struct pending_request {
	struct pending_request *next;
	struct pending_request *previous;
	struct pending_request *hash_next;
	struct pending_request *id_next;
	struct pending_request *expiry_next, *expiry_previous;
	struct pending_request *work_next, *work_previous;
	uint64_t id;
	timestamp_t received_at, deadline;
	addr_record_t src;
	socket_t socket;
	// The PROXY protocol relay that brought it, which routes src once the request is attached
	addr_record_t relay;
	bool relayed;
	char local_ufrag[257];
	char remote_ufrag[257];
	char password[257];
	bool notified;
	bool verified;
	juice_agent_t *agent;
	size_t size;
	char data[MAX_PENDING_PACKET_SIZE];
} pending_request_t;

static mutex_t request_id_mutex = MUTEX_INITIALIZER;
static uint64_t next_request_id = 1;

typedef enum map_entry_type {
	MAP_ENTRY_TYPE_EMPTY = 0,
	MAP_ENTRY_TYPE_DELETED,
	MAP_ENTRY_TYPE_FULL
} map_entry_type_t;

typedef struct map_entry {
	map_entry_type_t type;
	juice_agent_t *agent;
	addr_record_t record;
	socket_t socket;
} map_entry_t;

typedef struct mux_socket {
	socket_t socket;
	addr_record_t local;
	int send_ds;
} mux_socket_t;

typedef struct registry_impl {
	int conn_mux_registries_index;
	uint16_t port;
	char bind_address[ADDR_MAX_NUMERICHOST_LEN];
	thread_t thread;
	socket_t sock;
	int sock_family;
	mutex_t send_mutex;
	int send_ds;
	bool shared, shared_open, hold_unknown;
	mux_socket_t *sockets;
	nfds_t sockets_count;
	map_entry_t *map;
	int map_size;
	int map_count;
	juice_cb_mux_incoming_t cb_mux_incoming;
	juice_cb_mux_pending_t cb_mux_pending;
	void *mux_pending_user_ptr;
	bool pending_required;
	bool pending_closing;
	mutex_t callback_mutex;
	unsigned int max_pending;
	uint64_t pending_timeout_ms;
	unsigned int pending_count;
	unsigned int pending_bucket_count;
	pending_request_t **pending_buckets;
	pending_request_t **pending_ids;
	pending_request_t *pending_head;
	pending_request_t *pending_tail;
	pending_request_t *expiry_head, *expiry_tail;
	pending_request_t *notify_head, *notify_tail;
	pending_request_t *ready_head, *ready_tail;
	admission_t *admission;
	uint64_t received;
	uint64_t rejected;
	uint64_t notifications;
	uint64_t duplicates;
	uint64_t bytes_received, sent, bytes_sent;
	uint64_t unroutable, unauthenticated, pending_dropped, replayed, expired;
	uint64_t application_rejected, relay_dropped, relay_filtered;
	void *mux_incoming_user_ptr;
	// Swapped under both the registry lock and send_mutex. Sends route through it under send_mutex
	mux_proxy_t *proxy;
} registry_impl_t;

typedef struct conn_impl {
	conn_registry_t *registry;
	timestamp_t next_timestamp;
	bool finished;
	bool replay_checked;
	int mapped; // source addresses mapped to the agent
} conn_impl_t;

static conn_registry_t **conn_mux_registries;
static int conn_mux_registries_size;
static int conn_mux_registries_count;

conn_registry_t *conn_mux_get_registry(udp_socket_config_t *config) {
	for (int i = 0; i < conn_mux_registries_size; i++) {
		if (!conn_mux_registries[i]) {
			continue;
		}

		conn_registry_t *registry = conn_mux_registries[i];
		registry_impl_t *impl = registry->impl;

		if (strcmp(impl->bind_address, config->bind_address ? config->bind_address : "") == 0 &&
            impl->port >= config->port_begin && (config->port_end == 0 || impl->port <= config->port_end)) {
			return registry;
		}
	}

	return NULL;
}

static int conn_mux_add_registry(conn_registry_t *registry) {
	int i = 0;
		while (i < conn_mux_registries_size && conn_mux_registries[i])
			++i;

	if (i == conn_mux_registries_size) {
		int new_size = conn_mux_registries_size * 2;

		if (new_size == 0) {
			new_size = 1;
		}

		JLOG_DEBUG("Reallocating registries array, new_size=%d", new_size);
		assert(new_size > 0);

		conn_registry_t **new_registries =
				realloc(conn_mux_registries, new_size * sizeof(conn_registry_t *));
		if (!new_registries) {
			JLOG_FATAL("Memory reallocation failed for registries array");
			return -1;
		}

		conn_mux_registries = new_registries;
		conn_mux_registries_size = new_size;
		memset(conn_mux_registries + i, 0, (new_size - i) * sizeof(conn_registry_t *));
	}

	conn_mux_registries[i] = registry;
	++conn_mux_registries_count;

	registry_impl_t *impl = registry->impl;
	impl->conn_mux_registries_index = i;

	return 0;
}

static bool is_ready(const juice_agent_t *agent) {
	if (!agent)
		return false;

	conn_impl_t *conn_impl = agent->conn_impl;
	if (!conn_impl || conn_impl->finished)
		return false;

	return true;
}

static map_entry_t *find_map_entry(registry_impl_t *impl, const addr_record_t *record,
                                   bool allow_deleted);
static int insert_map_entry(registry_impl_t *impl, const addr_record_t *record,
                            juice_agent_t *agent, socket_t socket);
static int remove_map_entries(registry_impl_t *impl, juice_agent_t *agent);
static int grow_map(registry_impl_t *impl, int new_size);

static map_entry_t *find_map_entry(registry_impl_t *impl, const addr_record_t *record,
                                   bool allow_deleted) {
	unsigned long key = addr_record_hash(record, false) % impl->map_size;
	unsigned long pos = key;
	while (true) {
		map_entry_t *entry = impl->map + pos;
		if (entry->type == MAP_ENTRY_TYPE_EMPTY ||
		    addr_record_is_equal(&entry->record, record, true)) // compare ports
			break;

		if (entry->type == MAP_ENTRY_TYPE_DELETED && allow_deleted)
			break;

		pos = (pos + 1) % impl->map_size;
		if (pos == key)
			return NULL;
	}
	return impl->map + pos;
}

static int insert_map_entry(registry_impl_t *impl, const addr_record_t *record,
                            juice_agent_t *agent, socket_t socket) {

	map_entry_t *entry = find_map_entry(impl, record, true); // allow deleted
	if (!entry || (entry->type != MAP_ENTRY_TYPE_FULL && impl->map_count * 2 >= impl->map_size)) {
		if (grow_map(impl, impl->map_size * 2) != 0)
			return -1;
		return insert_map_entry(impl, record, agent, socket);
	}

	if (entry->type != MAP_ENTRY_TYPE_FULL)
		++impl->map_count;

	entry->type = MAP_ENTRY_TYPE_FULL;
	entry->agent = agent;
	entry->record = *record;
	entry->socket = socket;

	JLOG_VERBOSE("Added map entry, count=%d", impl->map_count);
	return 0;
}

static int remove_map_entries(registry_impl_t *impl, juice_agent_t *agent) {
	int count = 0;
	for (int i = 0; i < impl->map_size; ++i) {
		map_entry_t *entry = impl->map + i;
		if (entry->type == MAP_ENTRY_TYPE_FULL && entry->agent == agent) {
			entry->type = MAP_ENTRY_TYPE_DELETED;
			entry->agent = NULL;
			++count;
		}
	}

	assert(impl->map_count >= count);
	impl->map_count -= count;

	JLOG_VERBOSE("Removed %d map entries, count=%d", count, impl->map_count);
	return 0;
}

static int grow_map(registry_impl_t *impl, int new_size) {
	if (new_size <= impl->map_size)
		return 0;

	JLOG_DEBUG("Growing map, new_size=%d", new_size);

	map_entry_t *new_map = calloc(1, new_size * sizeof(map_entry_t));
	if (!new_map) {
		JLOG_FATAL("Memory allocation failed for map");
		return -1;
	}

	map_entry_t *old_map = impl->map;
	int old_size = impl->map_size;
	impl->map = new_map;
	impl->map_size = new_size;
	impl->map_count = 0;

	for (int i = 0; i < old_size; ++i) {
		map_entry_t *old_entry = old_map + i;
		if (old_entry->type == MAP_ENTRY_TYPE_FULL)
			insert_map_entry(impl, &old_entry->record, old_entry->agent, old_entry->socket);
	}

	free(old_map);
	return 0;
}

int conn_mux_prepare(conn_registry_t *registry, turn_poll_set_t *set, timestamp_t *next_timestamp);
int conn_mux_process(conn_registry_t *registry, turn_poll_set_t *set);
static int conn_mux_recv(socket_t socket, char *buffer, size_t size, addr_record_t *src);
static nfds_t conn_mux_udp_pollfds(conn_registry_t *registry, struct pollfd *pfd, nfds_t size);
static void conn_mux_process_pending(conn_registry_t *registry, timestamp_t now);
static int conn_mux_process_udp(conn_registry_t *registry, struct pollfd *pfd,
                                nfds_t udp_count, timestamp_t now);
void conn_mux_fail(conn_registry_t *registry);
int conn_mux_run(conn_registry_t *registry);

static thread_return_t THREAD_CALL conn_mux_thread_entry(void *arg) {
	thread_set_name_self("juice mux");
	conn_registry_t *registry = (conn_registry_t *)arg;
	conn_mux_run(registry);
	return (thread_return_t)0;
}

int conn_mux_registry_init(conn_registry_t *registry, udp_socket_config_t *config) {
    if (config->bind_address && strlen(config->bind_address) >= ADDR_MAX_NUMERICHOST_LEN) return -1;
	registry_impl_t *registry_impl = calloc(1, sizeof(registry_impl_t));
	if (!registry_impl) {
		JLOG_FATAL("Memory allocation failed for connections registry impl");
		return -1;
	}

    if (config->bind_address) strcpy(registry_impl->bind_address, config->bind_address);
	registry_impl->map = calloc(INITIAL_MAP_SIZE, sizeof(map_entry_t));
	if (!registry_impl->map) {
		JLOG_FATAL("Memory allocation failed for map");
		free(registry_impl);
		return -1;
	}
	registry_impl->map_size = INITIAL_MAP_SIZE;
	registry_impl->map_count = 0;

	registry_impl->shared = config->shared_endpoint;
	registry_impl->shared_open = config->shared_endpoint;
	// A separately bound wake socket leaves application addresses lazy.
	udp_socket_config_t wake_config = {.bind_address = "127.0.0.1"};
	registry_impl->sock = udp_create_socket(config->shared_endpoint ? &wake_config : config);
	if (registry_impl->sock == INVALID_SOCKET) {
		JLOG_FATAL("UDP socket creation failed");
		free(registry_impl->map);
		free(registry_impl);
		return -1;
	}
	registry_impl->sock_family = udp_get_family(registry_impl->sock);

	registry_impl->port = config->shared_endpoint ? config->port_begin : udp_get_port(registry_impl->sock);

	mutex_init(&registry_impl->send_mutex, 0);
	mutex_init(&registry_impl->callback_mutex, 0);
	registry->impl = registry_impl;

	if (conn_mux_add_registry(registry)) {
		JLOG_FATAL("Could not add registry");
		goto error;
	}
	JLOG_DEBUG("Starting connections thread");
	int ret = thread_init(&registry_impl->thread, conn_mux_thread_entry, registry);
	if (ret) {
		JLOG_FATAL("Thread creation failed, error=%d", ret);
		conn_mux_registries[registry_impl->conn_mux_registries_index] = NULL;
		--conn_mux_registries_count;
		goto error;
	}

	return 0;

error:
	mutex_destroy(&registry_impl->callback_mutex);
	mutex_destroy(&registry_impl->send_mutex);
	closesocket(registry_impl->sock);
	free(registry_impl->map);
	free(registry_impl);
	registry->impl = NULL;
	return -1;
}

static unsigned long pending_hash(const addr_record_t *src, const char *local,
                                  const char *remote) {
	unsigned long hash = addr_record_hash(src, true);
	for (const unsigned char *p = (const unsigned char *)local; *p; ++p)
		hash = hash * 33 + *p;
	hash = hash * 33 + ':';
	for (const unsigned char *p = (const unsigned char *)remote; *p; ++p)
		hash = hash * 33 + *p;
	return hash;
}

static void remove_expiry(registry_impl_t *impl, pending_request_t *request) {
	if (request->expiry_previous) request->expiry_previous->expiry_next = request->expiry_next;
	else impl->expiry_head = request->expiry_next;
	if (request->expiry_next) request->expiry_next->expiry_previous = request->expiry_previous;
	else impl->expiry_tail = request->expiry_previous;
	request->expiry_next = request->expiry_previous = NULL;
}

static void remove_work(pending_request_t **head, pending_request_t **tail,
                        pending_request_t *request) {
	if (request->work_previous) request->work_previous->work_next = request->work_next;
	else *head = request->work_next;
	if (request->work_next) request->work_next->work_previous = request->work_previous;
	else *tail = request->work_previous;
	request->work_next = request->work_previous = NULL;
}

static void append_work(pending_request_t **head, pending_request_t **tail,
                        pending_request_t *request) {
	request->work_previous = *tail;
	if (*tail) (*tail)->work_next = request;
	else *head = request;
	*tail = request;
}

static void remove_pending(registry_impl_t *impl, pending_request_t *request) {
	unsigned long bucket = pending_hash(&request->src, request->local_ufrag,
	                                   request->remote_ufrag) % impl->pending_bucket_count;
	pending_request_t **link = &impl->pending_buckets[bucket];
	while (*link != request) link = &(*link)->hash_next;
	*link = request->hash_next;
	link = &impl->pending_ids[request->id % impl->pending_bucket_count];
	while (*link != request) link = &(*link)->id_next;
	*link = request->id_next;
	if (request->agent) remove_work(&impl->ready_head, &impl->ready_tail, request);
	else {
		remove_expiry(impl, request);
		if (!request->notified) remove_work(&impl->notify_head, &impl->notify_tail, request);
	}
	if (request->previous) request->previous->next = request->next;
	else impl->pending_head = request->next;
	if (request->next) request->next->previous = request->previous;
	else impl->pending_tail = request->previous;
	--impl->pending_count;
	memset(request->password, 0, sizeof(request->password));
	memset(request->data, 0, request->size);
	free(request);
}

static void clear_pending(registry_impl_t *impl) {
	while (impl->pending_head) remove_pending(impl, impl->pending_head);
}

static void expire_pending(registry_impl_t *impl, timestamp_t now) {
	// Deadlines follow arrival order, including after a timeout change.
	while (impl->expiry_head && impl->expiry_head->deadline <= now) {
		++impl->rejected;
		++impl->expired;
		remove_pending(impl, impl->expiry_head);
	}
}

static pending_request_t *pending_by_id(registry_impl_t *impl, uint64_t id) {
	if (!impl->pending_ids) return NULL;
	for (pending_request_t *request = impl->pending_ids[id % impl->pending_bucket_count];
	     request; request = request->id_next)
		if (request->id == id) return request;
	return NULL;
}

static void wipe(void *data, size_t size) {
	volatile uint8_t *bytes = data;
	while (size--) *bytes++ = 0;
}

static void free_admission(admission_t *admission) {
	if (!admission) return;
	for (int i = 0; i < admission->keys_count; ++i) {
		admission_key_t *key = &admission->keys[i];
		free(key->prefix);
		if (key->secret) wipe(key->secret, key->secret_size);
		free(key->secret);
	}
	if (admission->input) wipe(admission->input, admission->context_size + 256);
	free(admission->input);
	free(admission);
}

static void destroy_admission(registry_impl_t *impl) {
	free_admission(impl->admission);
	impl->admission = NULL;
}

static bool admission_verifies(conn_registry_t *registry, char *data, size_t size,
                               const stun_message_t *msg, const char *local) {
	const admission_t *admission = ((registry_impl_t *)registry->impl)->admission;
	if (!admission) return true;
	if (!((registry_impl_t *)registry->impl)->shared) {
		for (int i = 0; i < registry->agents_size; ++i) {
			juice_agent_t *agent = registry->agents[i];
			if (is_ready(agent) && *agent->local.ice_pwd != '\0' &&
			    strcmp(local, agent->local.ice_ufrag) == 0 &&
			    stun_check_integrity(data, size, msg, agent->local.ice_pwd))
				return true;
		}
	}
	size_t local_size = strlen(local);
	memcpy(admission->input + admission->context_size, local, local_size);
	for (int i = 0; i < admission->keys_count; ++i) {
		const admission_key_t *key = &admission->keys[i];
		if (key->prefix_size > local_size || memcmp(local, key->prefix, key->prefix_size) != 0)
			continue;
		uint8_t digest[HMAC_SHA256_SIZE];
		hmac_sha256(admission->input, admission->context_size + local_size,
		            key->secret, key->secret_size, digest);
		char password[ADMISSION_DIGEST_SIZE / 3 * 4 + 1];
		bool verified = BASE64_ENCODE(digest, ADMISSION_DIGEST_SIZE, password, sizeof(password)) > 0 &&
		                stun_check_integrity(data, size, msg, password);
		wipe(digest, sizeof(digest));
		wipe(password, sizeof(password));
		if (verified) return true;
	}
	return false;
}

static void defer_request(conn_registry_t *registry, const addr_record_t *src,
                          const addr_record_t *relay, const char *local, const char *remote,
                          char *data, size_t size, const stun_message_t *msg, socket_t socket) {
	registry_impl_t *impl = registry->impl;
	if (!impl->cb_mux_pending || !impl->hold_unknown) {
		++impl->unauthenticated;
		++impl->rejected;
		return;
	}
	if (size > MAX_PENDING_PACKET_SIZE) {
		++impl->pending_dropped;
		++impl->rejected;
		return;
	}
	unsigned long bucket = pending_hash(src, local, remote) % impl->pending_bucket_count;
	for (pending_request_t *request = impl->pending_buckets[bucket]; request;
	     request = request->hash_next) {
		if (addr_record_is_equal(src, &request->src, true) &&
		    strcmp(local, request->local_ufrag) == 0 &&
		    strcmp(remote, request->remote_ufrag) == 0) {
			++impl->duplicates;
			return; // Duplicates neither replace the first packet nor extend its deadline.
		}
	}
	// A relay that could not route src on attach is refused now, before anyone is notified
	if (!admission_verifies(registry, data, size, msg, local)) {
		++impl->unauthenticated;
		++impl->rejected;
		return;
	}
	if (impl->pending_count >= impl->max_pending) {
		++impl->pending_dropped;
		++impl->rejected;
		return;
	}
	if (relay && !mux_proxy_admits(impl->proxy, relay, src)) {
		++impl->relay_dropped;
		++impl->rejected;
		return;
	}
	pending_request_t *request = calloc(1, sizeof(*request));
	if (!request) { ++impl->rejected; return; }
	mutex_lock(&request_id_mutex);
	request->id = next_request_id;
	if (next_request_id != 0) ++next_request_id;
	mutex_unlock(&request_id_mutex);
	if (!request->id) { free(request); ++impl->rejected; return; }
	request->src = *src;
	request->socket = socket;
	if (relay) {
		request->relay = *relay;
		request->relayed = true;
	}
	request->received_at = current_timestamp();
	request->deadline = impl->pending_timeout_ms > (uint64_t)(INT64_MAX - request->received_at)
	    ? INT64_MAX : request->received_at + (timestamp_t)impl->pending_timeout_ms;
	strcpy(request->local_ufrag, local);
	strcpy(request->remote_ufrag, remote);
	request->size = size;
	memcpy(request->data, data, size);
	request->hash_next = impl->pending_buckets[bucket];
	impl->pending_buckets[bucket] = request;
	request->previous = impl->pending_tail;
	if (impl->pending_tail) impl->pending_tail->next = request;
	else impl->pending_head = request;
	impl->pending_tail = request;
	request->id_next = impl->pending_ids[request->id % impl->pending_bucket_count];
	impl->pending_ids[request->id % impl->pending_bucket_count] = request;
	request->expiry_previous = impl->expiry_tail;
	if (impl->expiry_tail) impl->expiry_tail->expiry_next = request;
	else impl->expiry_head = request;
	impl->expiry_tail = request;
	append_work(&impl->notify_head, &impl->notify_tail, request);
	++impl->pending_count;
}

// Callback serialization is separate from the registry lock. Stop first detaches
// the callback, then waits here without holding the global registry-entry lock.
static void dispatch_pending(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
	for (unsigned int i = 0; i < MAX_NOTIFICATIONS_PER_TICK; ++i) {
		mutex_lock(&impl->callback_mutex);
		mutex_lock(&registry->mutex);
		expire_pending(impl, current_timestamp());
		pending_request_t *request = impl->notify_head;
		juice_cb_mux_pending_t cb = impl->cb_mux_pending;
		if (!cb || !request) {
			mutex_unlock(&registry->mutex);
			mutex_unlock(&impl->callback_mutex);
			break;
		}
		char local[257], remote[257], host[ADDR_MAX_NUMERICHOST_LEN];
		if (getnameinfo((const struct sockaddr *)&request->src.addr, request->src.len,
		                host, sizeof(host), NULL, 0, NI_NUMERICHOST) != 0) {
			++impl->rejected;
			remove_pending(impl, request);
			mutex_unlock(&registry->mutex);
			mutex_unlock(&impl->callback_mutex);
			continue;
		}
		strcpy(local, request->local_ufrag);
		strcpy(remote, request->remote_ufrag);
		char local_host[ADDR_MAX_NUMERICHOST_LEN];
		addr_record_t local_address;
		const char *destination = NULL;
		if (impl->shared && udp_get_bound_addr(request->socket, &local_address) == 0 &&
		    getnameinfo((const struct sockaddr *)&local_address.addr, local_address.len,
		                local_host, sizeof(local_host), NULL, 0, NI_NUMERICHOST) == 0)
			destination = local_host;
		juice_mux_pending_request_t info = {request->id,
			{local, remote, host, addr_get_port((const struct sockaddr *)&request->src.addr)},
			destination};
		void *user_ptr = impl->mux_pending_user_ptr;
		remove_work(&impl->notify_head, &impl->notify_tail, request);
		request->notified = true;
		++impl->notifications;
		mutex_unlock(&registry->mutex);
		cb(&info, user_ptr);
		mutex_unlock(&impl->callback_mutex);
	}
}

void conn_mux_registry_cleanup(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;

	JLOG_VERBOSE("Waiting for connections thread");
	thread_join(registry_impl->thread, NULL);
	clear_pending(registry_impl);
	destroy_admission(registry_impl);
	free(registry_impl->pending_buckets);
	free(registry_impl->pending_ids);
	mux_proxy_destroy(registry_impl->proxy);

	if (registry_impl->conn_mux_registries_index > -1) {
		int i = registry_impl->conn_mux_registries_index;
		assert(conn_mux_registries[i] == registry);
		conn_mux_registries[i] = NULL;
		registry_impl->conn_mux_registries_index = -1;
	}

	assert(conn_mux_registries_count > 0);
	--conn_mux_registries_count;
	if (conn_mux_registries_count == 0) {
		free(conn_mux_registries);
		conn_mux_registries = NULL;
		conn_mux_registries_size = 0;
	}

	mutex_destroy(&registry_impl->callback_mutex);
	mutex_destroy(&registry_impl->send_mutex);
	closesocket(registry_impl->sock);
	free(registry_impl->sockets);
	free(registry_impl->map);
	free(registry->impl);
	registry->impl = NULL;
}

int conn_mux_prepare(conn_registry_t *registry, turn_poll_set_t *set, timestamp_t *next_timestamp) {
	timestamp_t now = current_timestamp();
	*next_timestamp = now + 60000;

	mutex_lock(&registry->mutex);
	nfds_t udp_count = conn_mux_udp_pollfds(registry, NULL, 0);
	if (!turn_poll_set_prepare(set, udp_count)) {
		mutex_unlock(&registry->mutex);
		return -1;
	}
	conn_mux_udp_pollfds(registry, set->pfds, udp_count);

	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (is_ready(agent)) {
			conn_impl_t *conn_impl = agent->conn_impl;
			if (*next_timestamp > conn_impl->next_timestamp)
				*next_timestamp = conn_impl->next_timestamp;
			if (!turn_poll_set_add(set, agent, i, next_timestamp)) {
				mutex_unlock(&registry->mutex);
				return -1;
			}
		}
	}

	int count = registry->agents_count;
	registry_impl_t *impl = registry->impl;
	// Whatever keeps the registry also keeps its thread, as agents may join later
	if (impl->cb_mux_incoming || impl->cb_mux_pending || impl->pending_closing || impl->proxy)
		++count;
	if (impl->notify_head || impl->ready_head) *next_timestamp = now;
	else if (impl->expiry_head && *next_timestamp > impl->expiry_head->deadline)
		*next_timestamp = impl->expiry_head->deadline;
	mutex_unlock(&registry->mutex);
	return count;
}

// Whether the datagram is a binding request signed with the agent's credentials
static bool authenticates(juice_agent_t *agent, char *buf, size_t len) {
	stun_message_t msg;
	return is_stun_datagram(buf, len) && stun_read(buf, len, &msg) >= 0 &&
	       msg.msg_class == STUN_CLASS_REQUEST && msg.has_integrity &&
	       agent_verify_stun_binding(agent, buf, len, &msg) == 0;
}

// Maps src to the agent a datagram from it authenticated for, routed through the relay that
// brought the datagram if any
static bool map_source(conn_registry_t *registry, const addr_record_t *src,
                       const addr_record_t *relay, juice_agent_t *agent, timestamp_t now,
                       socket_t socket) {
	registry_impl_t *impl = registry->impl;
	conn_impl_t *conn_impl = agent->conn_impl;
	// An agent checks no more remote addresses than this, so further ones would serve nothing
	if (conn_impl->mapped >= ICE_MAX_CANDIDATES_COUNT ||
	    (relay && impl->proxy && mux_proxy_commit(impl->proxy, relay, src, now) != 0)) {
		++impl->rejected;
		++impl->unroutable;
		return false;
	}
	mutex_lock(&impl->send_mutex);
	int status = insert_map_entry(impl, src, agent, socket);
	mutex_unlock(&impl->send_mutex);
	if (status != 0) {
		++impl->rejected;
		++impl->unroutable;
		return false;
	}
	++conn_impl->mapped;
	return true;
}

static bool socket_allowed(registry_impl_t *impl, socket_t socket, const juice_agent_t *agent) {
	if (!impl->shared) return true;
	for (nfds_t i = 0; i < impl->sockets_count; ++i) {
		mux_socket_t *local = impl->sockets + i;
		if (local->socket == socket) return agent_candidate_address_allowed(agent, &local->local);
	}
	return false;
}

// relay is the PROXY protocol relay that brought the datagram, when it does not route src yet
static juice_agent_t *lookup_agent(conn_registry_t *registry, char *buf, size_t len,
                                   const addr_record_t *src, const addr_record_t *relay,
                                   timestamp_t now, socket_t socket) {
	JLOG_VERBOSE("Looking up agent from address");

	registry_impl_t *registry_impl = registry->impl;
	map_entry_t *entry = find_map_entry(registry_impl, src, false);
	juice_agent_t *agent = entry && entry->type == MAP_ENTRY_TYPE_FULL ? entry->agent : NULL;
	if (agent) {
		if (!socket_allowed(registry_impl, socket, agent)) {
			++registry_impl->unroutable;
			++registry_impl->rejected;
			return NULL;
		}
		JLOG_DEBUG("Found agent from address");
		// A relay new to the client routes it only once the client's own credentials sign a
		// datagram it brought, such as a consent check. The datagram is passed on either way.
		if (relay && is_ready(agent) && authenticates(agent, buf, len))
			mux_proxy_commit(registry_impl->proxy, relay, src, now);
		return agent;
	}

	if (!is_stun_datagram(buf, len)) {
		++registry_impl->rejected;
		++registry_impl->unroutable;
		JLOG_DEBUG("Got non-STUN message from unknown source address");
		return NULL;
	}

	JLOG_VERBOSE("Looking up agent from STUN message content");

	stun_message_t msg;
	if (stun_read(buf, len, &msg) < 0) {
		++registry_impl->rejected;
		JLOG_DEBUG("STUN message reading failed");
		return NULL;
	}

	if (msg.msg_class == STUN_CLASS_REQUEST && msg.msg_method == STUN_METHOD_BINDING &&
	    msg.has_integrity) {
		// Binding request from peer
		char username[STUN_MAX_USERNAME_LEN];
		strcpy(username, msg.credentials.username);
		char *separator = strchr(username, ':');
		if (!separator) {
			++registry_impl->rejected;
			JLOG_DEBUG("Invalid STUN username");
			return NULL;
		}
		*separator = '\0';
		const char *local_ufrag = username;
		const char *remote_ufrag = separator + 1;
		if (strlen(local_ufrag) < 4 || strlen(local_ufrag) > 256 ||
		    strlen(remote_ufrag) < 4 || strlen(remote_ufrag) > 256 ||
		    strspn(local_ufrag, ICE_CHARACTERS) != strlen(local_ufrag) ||
		    strspn(remote_ufrag, ICE_CHARACTERS) != strlen(remote_ufrag)) {
			++registry_impl->rejected;
			return NULL;
		}
		bool ufrag_matched = false;
		for (int i = 0; i < registry->agents_size; ++i) {
			agent = registry->agents[i];
			// Behind a pending listener only direct agents skip admission.
			if (is_ready(agent) && (!registry_impl->pending_required || agent->config.mux_direct) &&
			    strcmp(local_ufrag, agent->local.ice_ufrag) == 0 &&
			    socket_allowed(registry_impl, socket, agent)) {
				JLOG_DEBUG("Found agent from ICE ufrag");
				ufrag_matched = true;
				// A username match alone must never authorize the source address. Generated ufrags
				// are short, so another agent may share this one: only the password tells them apart.
				if (agent_verify_stun_binding(agent, buf, len, &msg) != 0)
					continue;
				return map_source(registry, src, relay, agent, now, socket) ? agent : NULL;
			}
		}
		// Past a direct agent sharing the ufrag too, as a client of the listener may share it
		if (registry_impl->pending_required) {
			defer_request(registry, src, relay, local_ufrag, remote_ufrag, buf, len, &msg, socket);
			return NULL;
		}
		if (ufrag_matched) {
			++registry_impl->unauthenticated;
			++registry_impl->rejected;
			return NULL;
		}

		registry_impl_t *impl = registry->impl;

		if (impl->cb_mux_incoming) {
			JLOG_DEBUG("Found STUN request with unknown ICE ufrag");
			char host[ADDR_MAX_NUMERICHOST_LEN];
			if (getnameinfo((const struct sockaddr *)&src->addr, src->len, host, ADDR_MAX_NUMERICHOST_LEN, NULL, 0, NI_NUMERICHOST)) {
				JLOG_ERROR("getnameinfo failed, errno=%d", sockerrno);
				return NULL;
			}

			juice_mux_binding_request_t incoming_info;

			incoming_info.local_ufrag = local_ufrag;
			incoming_info.remote_ufrag = separator + 1;
			incoming_info.address = host;
			incoming_info.port = addr_get_port((struct sockaddr *)src);

			impl->cb_mux_incoming(&incoming_info, impl->mux_incoming_user_ptr);

			return NULL;
		}
	} else {
		if (!STUN_IS_RESPONSE(msg.msg_class)) {
			++registry_impl->rejected;
			JLOG_DEBUG("Got unexpected STUN message from unknown source address");
			return NULL;
		}

		for (int i = 0; i < registry->agents_size; ++i) {
			agent = registry->agents[i];
			if (is_ready(agent)) {
				if (socket_allowed(registry_impl, socket, agent) &&
				    agent_find_entry_from_transaction_id(agent, msg.transaction_id)) {
					JLOG_DEBUG("Found agent from transaction ID");
					return agent;
				}
			}
		}
	}

	return NULL;
}

static void process_datagram(conn_registry_t *registry, char *data, size_t size,
                             const addr_record_t *src, const addr_record_t *relay,
                             timestamp_t now, socket_t socket) {
    juice_agent_t *agent = lookup_agent(registry, data, size, src, relay, now, socket);
    if (!agent || !is_ready(agent)) {
        JLOG_DEBUG("Agent not found for incoming datagram, dropping");
        return;
    }
    conn_impl_t *conn_impl = agent->conn_impl;
    registry_impl_t *impl = registry->impl;
    if (agent_conn_recv_on(agent, data, size, src, impl->shared ? socket : INVALID_SOCKET) != 0) {
        JLOG_WARN("Agent receive failed");
        conn_impl->finished = true;
        return;
    }
    conn_impl->next_timestamp = current_timestamp();
}

static void conn_mux_turn_updated(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_impl->next_timestamp = current_timestamp();
}

int conn_mux_process(conn_registry_t *registry, turn_poll_set_t *set) {
	mutex_lock(&registry->mutex);

	timestamp_t now = current_timestamp();
	conn_mux_process_pending(registry, now);
	if (conn_mux_process_udp(registry, set->pfds, set->prefix, now) < 0) {
		conn_mux_fail(registry);
		mutex_unlock(&registry->mutex);
		return -1;
	}
	turn_poll_set_process(set, registry, NULL, conn_mux_turn_updated);

	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (is_ready(agent)) {
			conn_impl_t *conn_impl = agent->conn_impl;
			if (conn_impl->next_timestamp <= current_timestamp()) {
				if (agent_conn_update(agent, &conn_impl->next_timestamp) != 0) {
					JLOG_WARN("Agent update failed");
					conn_impl->finished = true;
					continue;
				}
			}
		}
	}

	mutex_unlock(&registry->mutex);
	dispatch_pending(registry);
	return 0;
}

static int conn_mux_recv(socket_t socket, char *buffer, size_t size, addr_record_t *src) {
	int len;
	while ((len = udp_recvfrom(socket, buffer, size, src)) == 0) {
		// Empty datagram (used to interrupt)
	}
	if (len < 0) {
		int error = sockerrno;
		if (error == SEAGAIN || error == SEWOULDBLOCK)
			return 0;
		if (error == SEMSGSIZE)
			return -SEMSGSIZE; // Winsock consumes a truncated datagram and reports this error.
		JLOG_ERROR("recvfrom failed, errno=%d", error);
	}
	return len;
}

static nfds_t conn_mux_udp_pollfds(conn_registry_t *registry, struct pollfd *pfd, nfds_t size) {
	registry_impl_t *impl = registry->impl;
	nfds_t needed = 1 + impl->sockets_count;
	if (size >= needed) {
		pfd[0] = (struct pollfd){.fd = impl->sock, .events = POLLIN};
		for (nfds_t i = 0; i < impl->sockets_count; ++i)
			pfd[i + 1] = (struct pollfd){.fd = impl->sockets[i].socket, .events = POLLIN};
	}
	return needed;
}

static void replay_request(conn_registry_t *registry, pending_request_t *request,
                           juice_agent_t *agent, timestamp_t now) {
	registry_impl_t *impl = registry->impl;
	const addr_record_t *relay = request->relayed ? &request->relay : NULL;
	map_entry_t *entry = find_map_entry(impl, &request->src, false);
	if ((!entry || entry->type != MAP_ENTRY_TYPE_FULL) &&
	    map_source(registry, &request->src, relay, agent, now, request->socket)) {
		conn_impl_t *connection = agent->conn_impl;
		if (agent_conn_recv_on(agent, request->data, request->size, &request->src,
		                      impl->shared ? request->socket : INVALID_SOCKET) != 0)
			connection->finished = true;
		connection->next_timestamp = current_timestamp();
		++impl->replayed;
	}
	remove_pending(impl, request);
}

static void conn_mux_process_pending(conn_registry_t *registry, timestamp_t now) {
	registry_impl_t *impl = registry->impl;
	expire_pending(impl, now);
	while (impl->ready_head) {
		pending_request_t *request = impl->ready_head;
		if (is_ready(request->agent))
			replay_request(registry, request, request->agent, now);
		else
			remove_pending(impl, request);
	}
	if (!impl->shared_open || !impl->pending_head) return;
	// A direct agent on a shared endpoint takes matching requests that arrived before it.
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (!is_ready(agent) || !agent->config.mux_direct || !*agent->remote.ice_ufrag ||
		    agent->state < JUICE_STATE_CONNECTING || agent->state == JUICE_STATE_FAILED)
			continue;
		conn_impl_t *connection = agent->conn_impl;
		if (connection->replay_checked) continue;
		connection->replay_checked = true;
		pending_request_t *request = impl->pending_head;
		while (request && !connection->finished) {
			pending_request_t *next = request->next;
			if (socket_allowed(impl, request->socket, agent) &&
			    strcmp(request->local_ufrag, agent->local.ice_ufrag) == 0 &&
			    strcmp(request->remote_ufrag, agent->remote.ice_ufrag) == 0 &&
			    authenticates(agent, request->data, request->size)) {
				replay_request(registry, request, agent, now);
			}
			request = next;
		}
	}
}

static int conn_mux_process_udp(conn_registry_t *registry, struct pollfd *pfd,
                                nfds_t udp_count, timestamp_t now) {
	registry_impl_t *impl = registry->impl;
	// The endpoint can stop or add sockets while poll releases the registry lock.
	for (nfds_t i = 0; i < udp_count && i <= impl->sockets_count; ++i) {
		if (pfd[i].revents & (POLLERR | POLLNVAL)) return -1;
		if (!(pfd[i].revents & POLLIN)) continue;
		// Read the whole UDP datagram to detect oversized packets and count their wire bytes.
		char buffer[UINT16_MAX];
		addr_record_t src;
		socket_t socket = pfd[i].fd;
		int left = 1000;
		while (left--) {
			int received = conn_mux_recv(socket, buffer, sizeof(buffer), &src);
			if (received < 0 && received != -SEMSGSIZE) return -1;
			if (!received) break;
			if (impl->shared && i == 0) continue; // Only the internal wake socket
			++impl->received;
			if (received > 0) impl->bytes_received += received;
			if (received < 0 || received > MAX_MUX_DATAGRAM_SIZE) {
				++impl->rejected;
				continue;
			}
			char *data = buffer;
			size_t size = (size_t)received;
			addr_record_t relay;
			int relayed =
			    impl->proxy ? mux_proxy_receive(impl->proxy, &data, &size, &src, &relay, now) : 0;
			if (relayed < 0) {
				++impl->rejected;
				++impl->relay_dropped;
				continue;
			}
			process_datagram(registry, data, size, &src, relayed ? &relay : NULL, now, socket);
		}
	}
	return 0;
}

void conn_mux_fail(conn_registry_t *registry) {
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (is_ready(agent)) {
			conn_impl_t *conn_impl = agent->conn_impl;
			agent_conn_fail(agent);
			conn_impl->finished = true;
		}
	}
}

int conn_mux_run(conn_registry_t *registry) {
	turn_poll_set_t set = {0};
	timestamp_t next_timestamp;
	while (conn_mux_prepare(registry, &set, &next_timestamp) > 0) {
		timediff_t timediff = next_timestamp - current_timestamp();
		if (timediff < 0)
			timediff = 0;

		JLOG_VERBOSE("Entering poll for %d ms", (int)timediff);
		int ret = poll(set.pfds, set.size, (int)timediff);
		JLOG_VERBOSE("Leaving poll");
		if (ret < 0) {
#ifdef _WIN32
			if (sockerrno == WSAENOTSOCK)
				continue; // A descriptor was removed while polling.
#endif
			if (sockerrno == SEINTR || sockerrno == SEAGAIN) {
				JLOG_VERBOSE("poll interrupted");
				continue;
			} else {
				JLOG_FATAL("poll failed, errno=%d", sockerrno);
				break;
			}
		}

		if (conn_mux_process(registry, &set) < 0)
			break;
	}

	JLOG_DEBUG("Leaving connections thread");
	turn_poll_set_cleanup(&set);
	return 0;
}

int conn_mux_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config) {
	(void)config; // ignored, only the config from the first connection is used

	conn_impl_t *conn_impl = calloc(1, sizeof(conn_impl_t));
	if (!conn_impl) {
		JLOG_FATAL("Memory allocation failed for connection impl");
		return -1;
	}

	conn_impl->registry = registry;
	agent->conn_impl = conn_impl;
	return 0;
}

void conn_mux_cleanup(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;

	mutex_lock(&registry->mutex);
	registry_impl_t *registry_impl = registry->impl;
	mutex_lock(&registry_impl->send_mutex);
	remove_map_entries(registry_impl, agent);
	mutex_unlock(&registry_impl->send_mutex);
	pending_request_t *request = registry_impl->pending_head;
	while (request) {
		pending_request_t *next = request->next;
		if (request->agent == agent) remove_pending(registry_impl, request);
		request = next;
	}
	mutex_unlock(&registry->mutex);

	conn_mux_interrupt(agent);

	free(agent->conn_impl);
	agent->conn_impl = NULL;
}

void conn_mux_lock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_lock(&registry->mutex);
}

void conn_mux_unlock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_unlock(&registry->mutex);
}

int conn_mux_interrupt_registry(conn_registry_t *registry) {
	JLOG_VERBOSE("Interrupting connections thread");

	registry_impl_t *registry_impl = registry->impl;
	mutex_lock(&registry_impl->send_mutex);
	char dummy = 0; // Some C libraries might error out on NULL pointers
	if (udp_sendto_self(registry_impl->sock, &dummy, 0) < 0) {
		if (sockerrno != SEAGAIN && sockerrno != SEWOULDBLOCK) {
			JLOG_WARN("Failed to interrupt poll by triggering socket, errno=%d", sockerrno);
		}
		mutex_unlock(&registry_impl->send_mutex);
		return -1;
	}
	mutex_unlock(&registry_impl->send_mutex);
	return 0;
}

int conn_mux_interrupt(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;

	mutex_lock(&registry->mutex);
	conn_impl->next_timestamp = current_timestamp();
	mutex_unlock(&registry->mutex);

	return conn_mux_interrupt_registry(registry);
}

static bool is_loopback(const addr_record_t *record) {
	if (record->addr.ss_family == AF_INET)
		return (ntohl(((const struct sockaddr_in *)&record->addr)->sin_addr.s_addr) >> 24) == 127;
	return record->addr.ss_family == AF_INET6 &&
	       IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)&record->addr)->sin6_addr);
}

static mux_socket_t *find_socket(registry_impl_t *impl, socket_t socket) {
	for (nfds_t i = 0; i < impl->sockets_count; ++i)
		if (impl->sockets[i].socket == socket)
			return impl->sockets + i;
	return NULL;
}

static bool can_send_from(const mux_socket_t *local, const addr_record_t *to,
                          const juice_agent_t *agent) {
	return local->local.addr.ss_family == to->addr.ss_family &&
	       agent_candidate_address_allowed(agent, &local->local);
}

static mux_socket_t *outbound_socket(registry_impl_t *impl, const addr_record_t *dst,
                                    const addr_record_t *to, const juice_agent_t *agent) {
	mux_socket_t *fallback = NULL;
	map_entry_t *route = find_map_entry(impl, dst, false);
	if (route && (route->type != MAP_ENTRY_TYPE_FULL || route->agent != agent))
		route = NULL;
	for (nfds_t i = 0; i < impl->sockets_count; ++i) {
		mux_socket_t *local = impl->sockets + i;
		if (!can_send_from(local, to, agent))
			continue;
		if (route && route->socket == local->socket)
			return local;
		if (addr_record_is_equal(&local->local, to, false) || !fallback ||
		    (is_loopback(&local->local) == is_loopback(to) &&
		     is_loopback(&fallback->local) != is_loopback(to)))
			fallback = local;
	}
	return fallback;
}

socket_t conn_mux_check_socket(juice_agent_t *agent, const addr_record_t *dst, socket_t previous) {
	conn_impl_t *connection = agent->conn_impl;
	registry_impl_t *impl = connection->registry->impl;
	mutex_lock(&impl->send_mutex);
	const addr_record_t *relay = impl->proxy ? mux_proxy_relay(impl->proxy, dst) : NULL;
	const addr_record_t *to = relay ? relay : dst;
	mux_socket_t *source = find_socket(impl, previous);
	if (source) {
		nfds_t index = (nfds_t)(source - impl->sockets);
		for (nfds_t next = 1; next < impl->sockets_count; ++next) {
			mux_socket_t *candidate = impl->sockets + (index + next) % impl->sockets_count;
			if (can_send_from(candidate, to, agent)) {
				source = candidate;
				break;
			}
		}
	} else if (impl->shared) {
		source = outbound_socket(impl, dst, to, agent);
	}
	socket_t result = source ? source->socket : INVALID_SOCKET;
	mutex_unlock(&impl->send_mutex);
	return result;
}

bool conn_mux_get_local_address(juice_agent_t *agent, socket_t socket, addr_record_t *local) {
	conn_impl_t *connection = agent->conn_impl;
	registry_impl_t *impl = connection->registry->impl;
	mutex_lock(&impl->send_mutex);
	mux_socket_t *source = find_socket(impl, socket);
	if (source)
		*local = source->local;
	bool found = source != NULL;
	mutex_unlock(&impl->send_mutex);
	return found;
}

bool conn_mux_has_proxy(const juice_agent_t *agent) {
	const registry_impl_t *impl = agent->registry->impl;
	return impl->proxy != NULL; // caller holds the registry lock
}

int conn_mux_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                  int ds) {
	return conn_mux_send_from(agent, INVALID_SOCKET, dst, data, size, ds);
}

int conn_mux_send_from(juice_agent_t *agent, socket_t source, const addr_record_t *dst,
                       const char *data, size_t size, int ds) {
	conn_impl_t *conn_impl = agent->conn_impl;
	registry_impl_t *impl = conn_impl->registry->impl;
	mutex_lock(&impl->send_mutex);

	const addr_record_t *to = impl->proxy ? mux_proxy_route(impl->proxy, dst, data, size) : dst;
	if (!to) {
		++impl->relay_filtered;
		mutex_unlock(&impl->send_mutex);
		return (int)size; // lost, as far as the agent can tell
	}
	socket_t socket = impl->sock;
	int sock_family = impl->sock_family;
	int *send_ds = &impl->send_ds;
	if (impl->shared) {
		mux_socket_t *local = source == INVALID_SOCKET ? outbound_socket(impl, dst, to, agent)
		                                               : find_socket(impl, source);
		if (!local || !can_send_from(local, to, agent)) {
			mutex_unlock(&impl->send_mutex);
			return -SENETUNREACH;
		}
		socket = local->socket;
		sock_family = local->local.addr.ss_family;
		send_ds = &local->send_ds;
	}
	if (*send_ds >= 0 && *send_ds != ds)
		*send_ds = udp_set_diffserv(socket, ds) == 0 ? ds : -1;

	int ret = udp_sendto_family(socket, sock_family, data, size, to);
	if (ret < 0) {
		ret = -sockerrno;
		if (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK)
			JLOG_INFO("Send failed, buffer is full");
		else if (sockerrno == SEMSGSIZE)
			JLOG_WARN("Send failed, datagram is too large");
		else
			JLOG_WARN("Send failed, errno=%d", sockerrno);
	} else {
		++impl->sent;
		impl->bytes_sent += ret;
	}

	mutex_unlock(&impl->send_mutex);
	return ret;
}

int conn_mux_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	registry_impl_t *impl = registry->impl;
	if (!impl->shared)
		return udp_get_addrs(impl->sock, records, size);

	mutex_lock(&registry->mutex);
	size_t count = 0;
	for (nfds_t i = 0; i < impl->sockets_count && count < size; ++i) {
		const addr_record_t *local = &impl->sockets[i].local;
		if (agent_candidate_address_allowed(agent, local))
			records[count++] = *local;
	}
	mutex_unlock(&registry->mutex);
	return (int)count;
}

int conn_mux_stop_listen(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;
	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_stop_listen No registry impl found");
		return -1;
	}

	JLOG_VERBOSE("conn_mux_stop_listen Removing mux handler callback");
	registry_impl->cb_mux_incoming = NULL;
	registry_impl->mux_incoming_user_ptr = NULL;

	return conn_mux_interrupt_registry(registry);
}

int conn_mux_listen(conn_registry_t *registry, juice_cb_mux_incoming_t cb, void *user_ptr) {
	if (!cb) {
		return conn_mux_stop_listen(registry);
	}

	registry_impl_t *registry_impl = registry->impl;
	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_listen No registry impl found");
		return -1;
	}

	if (registry_impl->cb_mux_incoming || registry_impl->pending_required) {
		JLOG_VERBOSE("conn_mux_listen Callback already registered\n");
		return -1;
	}

	registry_impl->cb_mux_incoming = cb;
	registry_impl->mux_incoming_user_ptr = user_ptr;

	return 0;
}

bool conn_mux_can_release_registry(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;

	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_can_release_registry No registry impl found");
		return true;
	}

	return registry_impl->cb_mux_incoming == NULL && registry_impl->cb_mux_pending == NULL &&
	       !registry_impl->pending_closing && !registry_impl->proxy;
}

static int resize_pending(registry_impl_t *impl, unsigned int limit) {
	// The limit is independent of the size of the hash tables. Bound initial
	// allocation even for a very large application-supplied pending limit.
	unsigned int buckets = 1;
	unsigned int desired = limit < 4096 ? limit * 2 : 8192;
	while (buckets < desired) buckets *= 2;
	if (buckets == impl->pending_bucket_count) return 0;
	pending_request_t **table = calloc(buckets, sizeof(*table));
	pending_request_t **ids = calloc(buckets, sizeof(*ids));
	if (!table || !ids) { free(table); free(ids); return JUICE_ERR_FAILED; }
	free(impl->pending_buckets);
	free(impl->pending_ids);
	impl->pending_buckets = table;
	impl->pending_ids = ids;
	impl->pending_bucket_count = buckets;
	for (pending_request_t *request = impl->pending_head; request; request = request->next) {
		unsigned long bucket = pending_hash(&request->src, request->local_ufrag,
		                                   request->remote_ufrag) % buckets;
		request->hash_next = table[bucket];
		table[bucket] = request;
		request->id_next = ids[request->id % buckets];
		ids[request->id % buckets] = request;
	}
	return 0;
}

int conn_mux_listen_pending(conn_registry_t *registry, const juice_mux_pending_config_t *config,
                           juice_cb_mux_pending_t cb, void *user_ptr) {
	registry_impl_t *impl = registry->impl;
	if (!cb || impl->cb_mux_incoming || impl->cb_mux_pending || impl->pending_closing ||
	    impl->shared_open != (config && config->shared_endpoint))
		return JUICE_ERR_NOT_AVAIL;
	unsigned int limit = config && config->max_pending ? config->max_pending : 256;
	unsigned int timeout = config && config->timeout_ms ? config->timeout_ms : 5000;
	if (resize_pending(impl, limit) != 0) return JUICE_ERR_FAILED;
	impl->max_pending = limit;
	impl->pending_timeout_ms = timeout;
	impl->pending_required = true;
	impl->hold_unknown = !impl->shared;
	impl->cb_mux_pending = cb;
	impl->mux_pending_user_ptr = user_ptr;
	return 0;
}

int conn_mux_configure_endpoint(conn_registry_t *registry, unsigned int limit,
                                uint64_t timeout, bool hold_unknown) {
	registry_impl_t *impl = registry->impl;
	if (!impl->shared_open || !impl->cb_mux_pending) return JUICE_ERR_NOT_AVAIL;
	if (resize_pending(impl, limit) != 0) return JUICE_ERR_FAILED;
	if (impl->pending_timeout_ms != timeout) {
		for (pending_request_t *request = impl->expiry_head; request; request = request->expiry_next) {
			request->deadline = timeout > (uint64_t)(INT64_MAX - request->received_at)
			    ? INT64_MAX : request->received_at + (timestamp_t)timeout;
		}
		impl->pending_timeout_ms = timeout;
		expire_pending(impl, current_timestamp());
	}
	pending_request_t *request = impl->pending_tail;
	while (impl->pending_count > limit && request) {
		pending_request_t *previous = request->previous;
		if (!request->agent) {
			++impl->pending_dropped;
			++impl->rejected;
			remove_pending(impl, request);
		}
		request = previous;
	}
	impl->max_pending = limit;
	impl->hold_unknown = hold_unknown;
	conn_mux_interrupt_registry(registry);
	return 0;
}

int conn_mux_bind_endpoint(conn_registry_t *registry, const char *address,
                           char *reason, size_t reason_size) {
	registry_impl_t *impl = registry->impl;
	if (!impl->shared_open || !impl->cb_mux_pending) return JUICE_ERR_NOT_AVAIL;
	if (reason && reason_size) reason[0] = '\0';
	int bind_error = 0;
	udp_socket_config_t config = {.bind_address = address, .port_begin = impl->port,
	    .port_end = impl->port, .bind_error = &bind_error};
	socket_t socket = udp_create_socket(&config);
	addr_record_t local;
	if (socket == INVALID_SOCKET || udp_get_bound_addr(socket, &local) < 0) {
		if (socket != INVALID_SOCKET) closesocket(socket);
		if (reason && reason_size) {
#ifdef _WIN32
			if (bind_error == WSAEADDRINUSE) snprintf(reason, reason_size, "Address already in use");
			else if (bind_error == WSAEADDRNOTAVAIL) snprintf(reason, reason_size, "Cannot assign requested address");
			else if (bind_error == WSAEACCES) snprintf(reason, reason_size, "Permission denied");
			else reason[0] = '\0';
#else
			if (bind_error) snprintf(reason, reason_size, "%s", strerror(bind_error));
			else reason[0] = '\0';
#endif
		}
		return JUICE_ERR_FAILED;
	}
	mutex_lock(&impl->send_mutex);
	mux_socket_t *sockets = realloc(impl->sockets, (impl->sockets_count + 1) * sizeof(*sockets));
	if (sockets) {
		impl->sockets = sockets;
		impl->sockets[impl->sockets_count++] = (mux_socket_t){socket, local, 0};
	}
	mutex_unlock(&impl->send_mutex);
	if (!sockets) {
		closesocket(socket);
		return JUICE_ERR_FAILED;
	}
	conn_mux_interrupt_registry(registry);
	return 0;
}

int conn_mux_begin_stop_pending(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
#ifdef _WIN32
	if (GetCurrentThreadId() == GetThreadId(impl->thread)) return JUICE_ERR_INVALID;
#else
	if (pthread_equal(pthread_self(), impl->thread)) return JUICE_ERR_INVALID;
#endif
	if (!impl->cb_mux_pending || impl->pending_closing) return JUICE_ERR_NOT_AVAIL;
	impl->pending_closing = true; // Keeps the registry alive until callback completion.
	impl->cb_mux_pending = NULL;
	impl->mux_pending_user_ptr = NULL;
	destroy_admission(impl);
	pending_request_t *request = impl->pending_head;
	while (request) {
		pending_request_t *next = request->next;
		if (!request->agent) remove_pending(impl, request);
		request = next;
	}
	return 0;
}

void conn_mux_wait_pending_callbacks(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
	mutex_lock(&impl->callback_mutex);
	mutex_unlock(&impl->callback_mutex);
}

void conn_mux_finish_stop_pending(conn_registry_t *registry) {
	registry_impl_t *impl = registry->impl;
	impl->pending_closing = false;
	if (impl->shared) {
		mutex_lock(&impl->send_mutex);
		impl->shared_open = false;
		for (nfds_t i = 0; i < impl->sockets_count; ++i)
			closesocket(impl->sockets[i].socket);
		impl->sockets_count = 0;
		mutex_unlock(&impl->send_mutex);
	}
	conn_mux_interrupt_registry(registry);
}

int conn_mux_verify_request(conn_registry_t *registry, uint64_t id, const char *password) {
	registry_impl_t *impl = registry->impl;
	expire_pending(impl, current_timestamp());
	pending_request_t *request = pending_by_id(impl, id);
	if (!request || request->verified || !request->notified) return JUICE_ERR_NOT_AVAIL;
	map_entry_t *entry = find_map_entry(impl, &request->src, false);
	stun_message_t message;
	if ((entry && entry->type == MAP_ENTRY_TYPE_FULL) ||
	    stun_read(request->data, request->size, &message) < 0 ||
	    !stun_check_integrity(request->data, request->size, &message, password)) {
		++impl->rejected;
		remove_pending(impl, request);
		return JUICE_ERR_FAILED;
	}
	strcpy(request->password, password);
	request->verified = true;
	return 0;
}

int conn_mux_attach_request(conn_registry_t *registry, uint64_t id, juice_agent_t *agent) {
	registry_impl_t *impl = registry->impl;
	expire_pending(impl, current_timestamp());
	pending_request_t *request = pending_by_id(impl, id);
	if (!request || !request->verified || request->agent) return JUICE_ERR_NOT_AVAIL;
	if (agent->registry != registry || agent->config.mux_direct || !is_ready(agent) ||
	    strcmp(agent->local.ice_ufrag, request->local_ufrag) != 0 ||
	    strcmp(agent->remote.ice_ufrag, request->remote_ufrag) != 0 ||
	    strcmp(agent->local.ice_pwd, request->password) != 0) return JUICE_ERR_INVALID;
	map_entry_t *entry = find_map_entry(impl, &request->src, false);
	if (entry && entry->type == MAP_ENTRY_TYPE_FULL) return JUICE_ERR_NOT_AVAIL;
	for (pending_request_t *other = impl->ready_head; other; other = other->work_next)
		if (addr_record_is_equal(&request->src, &other->src, true))
			return JUICE_ERR_NOT_AVAIL;
	if (conn_mux_interrupt_registry(registry) != 0) return JUICE_ERR_FAILED;
	remove_expiry(impl, request);
	request->agent = agent;
	append_work(&impl->ready_head, &impl->ready_tail, request);
	return 0;
}

int conn_mux_reject_request(conn_registry_t *registry, uint64_t id) {
	registry_impl_t *impl = registry->impl;
	pending_request_t *request = pending_by_id(impl, id);
	if (!request || request->agent) return JUICE_ERR_NOT_AVAIL;
	++impl->rejected;
	++impl->application_rejected;
	remove_pending(impl, request);
	return 0;
}

void conn_mux_get_stats(conn_registry_t *registry, juice_mux_stats_t *stats) {
	registry_impl_t *impl = registry->impl;
	int sessions = registry->agents_count;
	if (impl->shared) {
		for (int i = 0; i < registry->agents_size; ++i)
			if (registry->agents[i] && registry->agents[i]->stun_monitoring) --sessions;
	}
	mutex_lock(&impl->send_mutex);
	*stats = (juice_mux_stats_t){
		.received = impl->received, .rejected = impl->rejected, .agents = sessions,
		.mapped_tuples = impl->map_count, .pending = impl->pending_count,
		.notifications = impl->notifications, .duplicates = impl->duplicates,
		.bytes_received = impl->bytes_received, .sent = impl->sent, .bytes_sent = impl->bytes_sent,
		.unroutable = impl->unroutable, .unauthenticated = impl->unauthenticated,
		.pending_dropped = impl->pending_dropped, .replayed = impl->replayed, .expired = impl->expired,
		.application_rejected = impl->application_rejected, .relay_dropped = impl->relay_dropped,
		.relay_filtered = impl->relay_filtered};
	mutex_unlock(&impl->send_mutex);
}

int conn_mux_set_admission(conn_registry_t *registry, const juice_mux_admission_t *config) {
	registry_impl_t *impl = registry->impl;
	if (!impl->cb_mux_pending || impl->pending_closing) return JUICE_ERR_NOT_AVAIL;
	if (!config) {
		destroy_admission(impl);
		return 0;
	}
	if (config->context_size > SIZE_MAX - 256 || (config->context_size && !config->context) ||
	    config->keys_count < 0 || (config->keys_count && !config->keys) ||
	    (size_t)config->keys_count > (SIZE_MAX - sizeof(admission_t)) / sizeof(admission_key_t))
		return JUICE_ERR_INVALID;
	if (!impl->shared && (config->context_size > MAX_ADMISSION_CONTEXT ||
	                      config->keys_count > MAX_ADMISSION_KEYS))
		return JUICE_ERR_INVALID;

	admission_t *admission = calloc(1, sizeof(*admission) + config->keys_count * sizeof(admission_key_t));
	if (!admission) return JUICE_ERR_FAILED;
	admission->context_size = config->context_size;
	admission->keys_count = config->keys_count;
	admission->input = malloc(config->context_size + 256);
	if (!admission->input) {
		free_admission(admission);
		return JUICE_ERR_FAILED;
	}
	if (config->context_size) memcpy(admission->input, config->context, config->context_size);

	for (int i = 0; i < config->keys_count; ++i) {
		const juice_mux_admission_key_t *source = &config->keys[i];
		size_t prefix = source->ufrag_prefix ? strlen(source->ufrag_prefix) : 0;
		if (!prefix || (source->secret_size && !source->secret) ||
		    (!impl->shared && (prefix > MAX_ADMISSION_PREFIX || !source->secret_size ||
		                      source->secret_size > MAX_ADMISSION_SECRET))) {
			free_admission(admission);
			return JUICE_ERR_INVALID;
		}
		admission_key_t *key = &admission->keys[i];
		key->prefix = malloc(prefix);
		key->secret = malloc(source->secret_size ? source->secret_size : 1);
		if (!key->prefix || !key->secret) {
			free_admission(admission);
			return JUICE_ERR_FAILED;
		}
		key->prefix_size = prefix;
		key->secret_size = source->secret_size;
		memcpy(key->prefix, source->ufrag_prefix, prefix);
		if (key->secret_size) memcpy(key->secret, source->secret, key->secret_size);
	}
	destroy_admission(impl);
	impl->admission = admission;
	return 0;
}

// Whether an agent that could still hear from the client is mapped to it. A failed agent lost ICE
// consent, which only the client's own credentials renew.
static bool client_alive(const addr_record_t *client, void *ptr) {
	registry_impl_t *impl = ((conn_registry_t *)ptr)->impl;
	map_entry_t *entry = find_map_entry(impl, client, false);
	return entry && entry->type == MAP_ENTRY_TYPE_FULL && is_ready(entry->agent) &&
	       entry->agent->state != JUICE_STATE_FAILED;
}

int conn_mux_set_proxy_protocol(conn_registry_t *registry, const char *const *proxies,
                                size_t count) {
	// The caller holds the registry lock, so nothing receives meanwhile
	registry_impl_t *impl = registry->impl;
	mux_proxy_t *proxy = NULL;
	if (count) {
		int ret = mux_proxy_create(proxies, count, &impl->send_mutex, client_alive, registry,
		                           impl->proxy, &proxy);
		if (ret != 0)
			return ret;
	}
	mutex_lock(&impl->send_mutex);
	mux_proxy_t *previous = impl->proxy;
	impl->proxy = proxy;
	mutex_unlock(&impl->send_mutex);
	bool enabled = proxy && !previous;
	mux_proxy_destroy(previous);
	if (enabled) {
		timestamp_t now = current_timestamp();
		for (int i = 0; i < registry->agents_size; ++i) {
			juice_agent_t *agent = registry->agents[i];
			if (is_ready(agent) && agent->turn_connections_count) {
				conn_impl_t *connection = agent->conn_impl;
				connection->next_timestamp = now;
			}
		}
	}
	// So the thread sees whether it is still needed. A failure logs, and its poll times out anyway.
	conn_mux_interrupt_registry(registry);
	return 0;
}

int conn_mux_get_proxy_relay(conn_registry_t *registry, const addr_record_t *client,
                             addr_record_t *relay) {
	// The caller holds the registry lock, which keeps the proxy, and routing runs under send_mutex
	registry_impl_t *impl = registry->impl;
	int result = JUICE_ERR_NOT_AVAIL;
	mutex_lock(&impl->send_mutex);
	const addr_record_t *found = impl->proxy ? mux_proxy_relay(impl->proxy, client) : NULL;
	if (found) {
		*relay = *found;
		result = 0;
	}
	mutex_unlock(&impl->send_mutex);
	if (result == 0 || !impl->proxy)
		return result;
	// A held request names its relay too, though the relay only routes the client once attached
	for (pending_request_t *request = impl->pending_tail; request; request = request->previous) {
		if (request->relayed && addr_record_is_equal(&request->src, client, true)) {
			*relay = request->relay;
			return 0;
		}
	}
	return result;
}
