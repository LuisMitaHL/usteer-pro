#include "event_ring.h"

#include <stdio.h>
#include <string.h>

static struct usteer_steer_event_record ring[USTEER_EVENT_RING_SIZE];
static size_t ring_head;
static size_t ring_count;
static uint32_t ring_dropped;

void usteer_event_ring_clear(void)
{
	memset(ring, 0, sizeof(ring));
	ring_head = 0;
	ring_count = 0;
	ring_dropped = 0;
}

static void copy_field(char *dst, size_t dst_size, const char *src)
{
	if (!dst || !dst_size)
		return;
	snprintf(dst, dst_size, "%s", src ? src : "");
}

void usteer_event_ring_add(uint64_t time_ms, const char *severity, const char *action,
			   const char *reason, const char *mac, const char *node,
			   const char *bssid, const char *target, const char *detail)
{
	struct usteer_steer_event_record *rec;
	size_t idx;

	if (ring_count == USTEER_EVENT_RING_SIZE) {
		idx = ring_head;
		ring_head = (ring_head + 1) % USTEER_EVENT_RING_SIZE;
		if (ring_dropped < UINT32_MAX)
			ring_dropped++;
	} else {
		idx = (ring_head + ring_count) % USTEER_EVENT_RING_SIZE;
		ring_count++;
	}
	rec = &ring[idx];
	memset(rec, 0, sizeof(*rec));
	rec->time_ms = time_ms;
	copy_field(rec->severity, sizeof(rec->severity), severity ? severity : "info");
	copy_field(rec->action, sizeof(rec->action), action);
	copy_field(rec->reason, sizeof(rec->reason), reason);
	copy_field(rec->mac, sizeof(rec->mac), mac);
	copy_field(rec->node, sizeof(rec->node), node);
	copy_field(rec->bssid, sizeof(rec->bssid), bssid);
	copy_field(rec->target, sizeof(rec->target), target);
	copy_field(rec->detail, sizeof(rec->detail), detail);
}

size_t usteer_event_ring_count(void)
{
	return ring_count;
}

uint32_t usteer_event_ring_dropped(void)
{
	return ring_dropped;
}

const struct usteer_steer_event_record *usteer_event_ring_at(size_t index)
{
	size_t idx;

	if (index >= ring_count)
		return NULL;
	idx = (ring_head + index) % USTEER_EVENT_RING_SIZE;
	return &ring[idx];
}
