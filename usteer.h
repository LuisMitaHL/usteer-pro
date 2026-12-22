/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA 02111-1307, USA.
 *
 *   Copyright (C) 2020 embedd.ch 
 *   Copyright (C) 2020 Felix Fietkau <nbd@nbd.name> 
 *   Copyright (C) 2020 John Crispin <john@phrozen.org> 
 */

#ifndef __APMGR_H
#define __APMGR_H

#include <libubox/avl.h>
#include <libubox/blobmsg.h>
#include <libubox/uloop.h>
#include <libubox/utils.h>
#include <libubox/kvlist.h>
#include <libubus.h>
#include "utils.h"
#include "timeout.h"
#include "event.h"
#include "config_core.h"
#include "policy_core.h"

#define NO_SIGNAL 0xff

static inline bool usteer_signal_valid(int signal)
{
	return signal < 0 && signal != NO_SIGNAL;
}

static inline bool usteer_noise_valid(int noise)
{
	return noise < 0;
}

#define __STR(x)		#x
#define _STR(x)			__STR(x)

#define USTEER_PRO_VERSION "1.0.0"
#define AP_CLASS_DEFAULT USTEER_CLASS_DEFAULT
#define AP_CLASS_DIRECTIONAL USTEER_CLASS_DIRECTIONAL
#define AP_CLASS_EDGE USTEER_CLASS_EDGE
#define AP_CLASS_LAST_RESORT USTEER_CLASS_LAST_RESORT

#define APMGR_V6_MCAST_GROUP	"ff02::4150"

#define APMGR_PORT		16720 /* AP */
#define APMGR_PORT_STR		_STR(APMGR_PORT)
#define APMGR_BUFLEN		(64 * 1024)

#define DIV_ROUND_UP(n,d) (((n) + (d) - 1) / (d))

enum usteer_event_type {
	EVENT_TYPE_PROBE,
	EVENT_TYPE_ASSOC,
	EVENT_TYPE_AUTH,
	__EVENT_TYPE_MAX,
};

enum usteer_node_type {
	NODE_TYPE_LOCAL,
	NODE_TYPE_REMOTE,
};

enum usteer_sta_connection_state {
	STA_NOT_CONNECTED = 0,
	STA_CONNECTED = 1,
	STA_DISCONNECTED = 2,
};

enum usteer_beacon_measurement_mode {
	BEACON_MEASUREMENT_PASSIVE = 0,
	BEACON_MEASUREMENT_ACTIVE = 1,
	BEACON_MEASUREMENT_TABLE = 2,
};

enum usteer_kick_reason_code
{
	KICK_REASON_UNSPECIFIED = 1,
	KICK_REASON_LOAD = 5,
	KICK_REASON_BSS_TRANSITION = 12,
};

struct sta_info;
struct usteer_local_node;
struct usteer_remote_host;

struct usteer_node {
	struct avl_node avl;
	struct list_head sta_info;
	struct list_head measurements;

	enum usteer_node_type type;

	struct blob_attr *rrm_nr;
	struct blob_attr *node_info;
	char ssid[33];
	uint8_t bssid[6];

	bool disabled;
	int freq;
	int channel;
	int op_class;
	int noise;
	int n_assoc;
	int max_assoc;
	int load;

	/* radio (wiphy) this BSS belongs to; all BSS on one radio share
	 * airtime, so class/capacity/load are applied per radio */
	char radio[32];
	int radio_n_assoc;
	int radio_load;
	bool radio_stats_valid;

	/* active radio capabilities, used to resolve AP class "auto" values */
	char radio_hwmode[16];
	char radio_htmode[24];
	int radio_generation;
	int radio_width;
	int radio_streams;
	bool radio_caps_valid;

	/* configured AP class (capacity tier / role), see ap_class_radios */
	char ap_class[64];
	int ap_tier;
	int capacity_weight;
	int signal_offset;
	bool signal_offset_configured;
	enum usteer_ap_class role;
	bool protected_role;
	bool fallback_only;
	char role_hint[32];
	char role_hint_reason[128];
	bool ap_tier_auto, ap_tier_configured;
	bool capacity_weight_auto, capacity_weight_configured;
	bool role_auto, role_configured;

	/* derived from capacity_weight + load, refreshed on every node update */
	int use_pct;

	struct {
		int source;
		int target;
	} roam_events;

	uint64_t created;
};

struct usteer_scan_request {
	int n_freq;
	int *freq;

	bool passive;
};

struct usteer_scan_result {
	uint8_t bssid[6];
	char ssid[33];

	int freq;
	int signal;
};

struct usteer_survey_data {
	uint16_t freq;
	int8_t noise;

	uint64_t time;
	uint64_t time_busy;
};

struct usteer_freq_data {
	uint16_t freq;

	uint8_t txpower;
	bool dfs;
};

struct usteer_node_handler {
	struct list_head list;

	void (*init_node)(struct usteer_node *);
	void (*free_node)(struct usteer_node *);
	void (*update_node)(struct usteer_node *);
	void (*update_sta)(struct usteer_node *, struct sta_info *);
	void (*get_survey)(struct usteer_node *, void *,
			   void (*cb)(void *priv, struct usteer_survey_data *d));
	void (*get_freqlist)(struct usteer_node *, void *,
			     void (*cb)(void *priv, struct usteer_freq_data *f));
	int (*scan)(struct usteer_node *, struct usteer_scan_request *,
		    void *, void (*cb)(void *priv, struct usteer_scan_result *r));
};

struct usteer_bss_tm_query {
	struct list_head list;

	/* Can't use sta_info here, as the STA might already be deleted */
	uint8_t sta_addr[6];
	uint8_t dialog_token;
};

struct sta_info_stats {
	uint32_t requests;
	uint32_t blocked_cur;
	uint32_t blocked_total;
	uint32_t blocked_last_time;
};

enum roam_trigger_state {
	ROAM_TRIGGER_IDLE,
	ROAM_TRIGGER_SCAN,
	ROAM_TRIGGER_SCAN_DONE,
};

struct sta_info {
	struct list_head list;
	struct list_head node_list;

	struct usteer_node *node;
	struct sta *sta;

	struct usteer_timeout timeout;

	struct sta_info_stats stats[__EVENT_TYPE_MAX];
	uint64_t created;
	uint64_t seen;

	uint64_t connected_since;
	uint64_t last_connected;

	int signal;

	uint8_t rrm;
	bool bss_transition;
	bool mbo;

	enum roam_trigger_state roam_state;
	uint8_t roam_tries;
	uint64_t roam_event;
	uint64_t roam_transition_request_validity_end;
	uint64_t roam_transition_start;
	uint64_t roam_kick;
	uint64_t roam_scan_start;
	uint64_t roam_scan_timeout_start;

	struct {
		uint8_t status_code;
		uint64_t timestamp;
	} bss_transition_response;

	struct {
		bool below_snr;
		int signal_threshold;
	} band_steering;

	/* Timestamp when the station left a last-resort radio; blocks
	 * re-entering that radio until config.last_resort_release elapses. */
	uint64_t last_resort_left;

	/* Pull-back from an over-capacity node: active means the station
	 * was seen on an overloaded node during the previous sweep; next is
	 * the earliest time it may be steered (overload must persist). */
	struct {
		uint64_t last;
		uint64_t next;
		bool active;
	} pull_back;

	uint64_t kick_time;

	int kick_count;

	/* capability-aware steering observability/backoff */
	uint64_t last_steer_attempt;
	uint64_t last_steer_outcome;
	uint64_t steer_cooldown_until;
	uint32_t steer_attempts;
	uint32_t steer_failures;
	uint32_t steer_ignored;
	enum policy_action last_action;
	char last_steer_reason[64];
	char last_steer_outcome_str[32];

	uint32_t below_min_snr;

	uint8_t scan_band : 1;
	uint8_t connected : 2;
};

struct sta {
	struct avl_node avl;
	struct list_head nodes;
	struct list_head measurements;
	struct list_head beacon_requests;

	uint8_t seen_2ghz : 1;
	uint8_t seen_5ghz : 1;
	uint8_t seen_6ghz : 1;

	uint32_t aggressiveness;

	uint8_t addr[6];
	uint64_t beacon_scan_time;
	bool have_beacon_scan_time;
	uint64_t beacon_request_time;
};

struct usteer_beacon_request {
	struct list_head list;
	uint32_t obj_id;
	char ssid[33];
	int channel;
	int op_class;
	enum usteer_beacon_measurement_mode mode;
};

struct usteer_measurement_report {
	struct usteer_timeout timeout;

	struct list_head list;

	struct usteer_node *node;
	struct list_head node_list;

	struct sta *sta;
	struct list_head sta_list;

	uint64_t timestamp;

	uint8_t rcpi;
	uint8_t rsni;
};

extern struct ubus_context *ubus_ctx;
extern struct usteer_config config;
extern struct list_head node_handlers;
extern struct avl_tree stations;
extern struct ubus_object usteer_obj;
extern uint64_t current_time;
extern uint64_t usteer_start_time;
extern const char * const event_types[__EVENT_TYPE_MAX];
extern struct blob_attr *host_info_blob;

void usteer_update_time(void);
bool usteer_handle_sta_event(struct usteer_node *node, const uint8_t *addr,
			    enum usteer_event_type type, int freq, int signal);

int usteer_snr_to_signal(struct usteer_node *node, int snr);

void usteer_local_nodes_init(struct ubus_context *ctx);
void usteer_local_node_kick(struct usteer_local_node *ln);

int usteer_local_node_get_beacon_interval(struct usteer_local_node *ln);

bool usteer_policy_last_resort(struct usteer_node *node);
int usteer_auto_capacity_weight(bool caps_valid, int generation, int width,
				int streams, int freq);
bool usteer_policy_class_gated(struct sta_info *si);

static inline bool
usteer_node_over_capacity(struct usteer_node *node)
{
	if (!node || !config.ap_class_weighting || !node->capacity_weight)
		return false;

	/* use_pct is the ratio of associated clients to this radio's
	 * capacity_weight (or max_assoc fallback), already aggregated over
	 * all BSS on the radio and combined with radio load. */
	return node->use_pct >= 100 + (int)config.capacity_hysteresis;
}

bool usteer_policy_node_below_max_assoc(struct usteer_node *node);
bool usteer_policy_can_perform_roam(struct sta_info *si);
bool usteer_policy_can_kick(struct sta_info *si);
void usteer_policy_trigger_client_scan(struct sta_info *si);
void usteer_policy_sta_cleanup(struct sta *sta);
void usteer_policy_node_class_update(struct usteer_node *node);
void usteer_policy_record_outcome(struct sta_info *si, enum policy_action action,
				  const char *outcome, bool success);
bool usteer_policy_try_steer(struct sta_info *si, struct usteer_node *target,
			     enum policy_steer_reason reason, bool severe,
			     bool gentler_exhausted, bool allow_imminent);
void usteer_policy_reset_outcomes(struct sta_info *si);
bool usteer_policy_client_cooldown_active(struct sta_info *si);

void usteer_band_steering_perform_steer(struct usteer_local_node *ln);
void usteer_band_steering_sta_update(struct sta_info *si);
bool usteer_band_steering_is_target(struct usteer_local_node *ln, struct usteer_node *node);

void usteer_ubus_init(struct ubus_context *ctx);
void usteer_ubus_kick_client(struct sta_info *si, uint32_t kick_reason_code);
int usteer_ubus_beacon_request(struct sta *sta,
			       struct usteer_beacon_request *request);
int usteer_ubus_band_steering_request(struct sta_info *si,
                                      uint8_t dialog_token,
                                      bool disassoc_imminent,
                                      uint32_t disassoc_timer,
                                      bool abridged,
                                      uint8_t validity_period);
int usteer_ubus_bss_transition_request(struct sta_info *si,
                                       uint8_t dialog_token,
                                       bool disassoc_imminent,
                                       uint32_t disassoc_timer,
                                       bool abridged,
                                       uint8_t validity_period,
                                       struct usteer_node *target_node);

struct sta *usteer_sta_get(const uint8_t *addr, bool create);
struct sta_info *usteer_sta_info_get(struct sta *sta, struct usteer_node *node, bool *create);

void usteer_sta_load_each_aggressiveness();

bool usteer_sta_supports_beacon_measurement_mode(struct sta_info *si, enum usteer_beacon_measurement_mode mode);
bool usteer_sta_supports_link_measurement(struct sta_info *si);

void usteer_sta_disconnected(struct sta_info *si);
void usteer_sta_info_update_timeout(struct sta_info *si, int timeout);
void usteer_sta_info_update(struct sta_info *si, int signal, bool avg);

static inline const char *usteer_node_name(struct usteer_node *node)
{
	return node->avl.key;
}
void usteer_node_set_blob(struct blob_attr **dest, struct blob_attr *val);

struct usteer_local_node *usteer_local_node_by_bssid(uint8_t *bssid);
struct usteer_local_node *usteer_local_node_find(const char *name);
struct usteer_remote_node *usteer_remote_node_by_bssid(uint8_t *bssid);
struct usteer_node *usteer_node_by_bssid(uint8_t *bssid);

struct usteer_node *usteer_node_get_next_neighbor(struct usteer_node *current_node, struct usteer_node *last);
bool usteer_check_request(struct sta_info *si, enum usteer_event_type type);
struct sta_info *usteer_policy_find_better_candidate(struct sta_info *si,
						     struct uevent *ev,
						     uint32_t criteria);


const struct usteer_mac_override *usteer_override_for_mac(const uint8_t mac[6]);
uint32_t usteer_effective_aggressiveness(const uint8_t mac[6]);
bool usteer_steering_allowed_for_mac(const uint8_t mac[6], const char **reason);
bool usteer_steering_allowed_for_sta(struct sta_info *si, const char **reason);
bool usteer_event_log_name_valid(const char *name);
void usteer_event_log_rebuild(void);
void usteer_interface_apply_config(void);
void usteer_local_node_config_update(void);
void usteer_config_build_host_info(void);
void usteer_config_apply_side_effects(void);
void usteer_config_get_schema(struct blob_buf *buf);
void usteer_config_get_canonical(struct blob_buf *buf);
int usteer_config_apply(struct blob_attr *msg);
const char *usteer_config_last_error(void);
bool usteer_config_last_schema_mismatch(void);
void usteer_config_init_runtime(void);

int usteer_interface_init(void);
void usteer_interface_add(const char *name);
void usteer_sta_node_cleanup(struct usteer_node *node);
void usteer_send_sta_update(struct sta_info *si);

int usteer_lua_init(void);
int usteer_lua_ubus_init(void);
void usteer_run_hook(const char *name, const char *arg);

void usteer_dump_node(struct blob_buf *buf, struct usteer_node *node);
void usteer_dump_host(struct blob_buf *buf, struct usteer_remote_host *host);

int usteer_measurement_get_rssi(struct usteer_measurement_report *report);

struct usteer_measurement_report * usteer_measurement_report_get(struct sta *sta, struct usteer_node *node, bool create);
void usteer_measurement_report_node_cleanup(struct usteer_node *node);
void usteer_measurement_report_sta_cleanup(struct sta *sta);
void usteer_measurement_report_del(struct usteer_measurement_report *mr);

struct usteer_measurement_report *
usteer_measurement_report_add(struct sta *sta, struct usteer_node *node, uint8_t rcpi, uint8_t rsni, uint64_t timestamp);


int usteer_ubus_trigger_link_measurement(struct sta_info *si);
#endif
