#ifndef USTEER_EVENT_RING_H
#define USTEER_EVENT_RING_H

#include <stddef.h>
#include <stdint.h>

#define USTEER_EVENT_RING_SIZE 256

struct usteer_steer_event_record {
	uint64_t time_ms;
	char severity[16];
	char action[32];
	char reason[64];
	char mac[18];
	char node[64];
	char bssid[18];
	char target[64];
	char detail[192];
};

void usteer_event_ring_clear(void);
void usteer_event_ring_add(uint64_t time_ms, const char *severity, const char *action,
			   const char *reason, const char *mac, const char *node,
			   const char *bssid, const char *target, const char *detail);
size_t usteer_event_ring_count(void);
uint32_t usteer_event_ring_dropped(void);
const struct usteer_steer_event_record *usteer_event_ring_at(size_t index);

#endif
