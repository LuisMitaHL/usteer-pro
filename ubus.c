/*
 * Canonical ubus API for usteer-pro.
 *
 * Runtime-facing names, configuration schema and steering observability all
 * use the usteer-pro namespace.  Legacy methods and formats are intentionally not exposed.
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <net/ethernet.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "usteer.h"
#include "node.h"
#include "event.h"
#include "event_ring.h"
#include "policy_core.h"
#include "config_core.h"

static struct blob_buf b;

/* ------------------------------------------------------------------ */
/* Small strict blobmsg helpers                                       */

static const char *
node_name_safe(struct usteer_node *node)
{
	const char *name;

	if (!node)
		return "";
	name = usteer_node_name(node);
	return name ? name : "";
}

static void *
blobmsg_open_table_mac(struct blob_buf *buf, const uint8_t *addr)
{
	char str[18];

	usteer_mac_format(addr, str);
	return blobmsg_open_table(buf, str);
}

static bool
parse_mac_attr(struct blob_attr *attr, uint8_t mac[6])
{
	const char *str;

	if (!attr || blobmsg_type(attr) != BLOBMSG_TYPE_STRING)
		return false;
	str = blobmsg_get_string(attr);
	if (!str)
		return false;
	return usteer_mac_parse(str, mac);
}

static bool
ubus_attr_to_i64(struct blob_attr *attr, int64_t *out)
{
	if (!attr || !out || !blobmsg_data(attr))
		return false;
	switch (blobmsg_type(attr)) {
	case BLOBMSG_TYPE_INT8: {
		int8_t v;
		if (blobmsg_data_len(attr) < sizeof(v))
			return false;
		memcpy(&v, blobmsg_data(attr), sizeof(v));
		*out = v;
		return true;
	}
	case BLOBMSG_TYPE_INT16: {
		int16_t v;
		if (blobmsg_data_len(attr) < sizeof(v))
			return false;
		memcpy(&v, blobmsg_data(attr), sizeof(v));
		*out = v;
		return true;
	}
	case BLOBMSG_TYPE_INT32: {
		int32_t v;
		if (blobmsg_data_len(attr) < sizeof(v))
			return false;
		memcpy(&v, blobmsg_data(attr), sizeof(v));
		*out = v;
		return true;
	}
	case BLOBMSG_TYPE_INT64: {
		int64_t v;
		if (blobmsg_data_len(attr) < sizeof(v))
			return false;
		memcpy(&v, blobmsg_data(attr), sizeof(v));
		*out = v;
		return true;
	}
	default:
		return false;
	}
}

/* ------------------------------------------------------------------ */
/* Node / host read views                                             */

static const char *
node_value_source(bool is_auto, bool configured)
{
	if (configured)
		return "manual";
	if (is_auto)
		return "auto";
	return "default";
}

static void
add_node_fields(struct blob_buf *buf, struct usteer_node *node)
{
	const char *radio;
	void *t;

	if (!node)
		return;

	radio = node->radio[0] ? node->radio : node_name_safe(node);

	blobmsg_add_string(buf, "name", node_name_safe(node));
	blobmsg_printf(buf, "bssid", MAC_ADDR_FMT, MAC_ADDR_DATA(node->bssid));
	blobmsg_add_string(buf, "ssid", node->ssid);
	blobmsg_add_string(buf, "type",
			   node->type == NODE_TYPE_LOCAL ? "local" : "remote");
	blobmsg_add_u8(buf, "disabled", node->disabled);
	blobmsg_add_u32(buf, "freq", (uint32_t)node->freq);
	blobmsg_add_u32(buf, "channel", (uint32_t)node->channel);
	blobmsg_add_u32(buf, "op_class", (uint32_t)node->op_class);
	blobmsg_add_u32(buf, "n_assoc", (uint32_t)node->n_assoc);
	blobmsg_add_u32(buf, "max_assoc", (uint32_t)node->max_assoc);
	blobmsg_add_u32(buf, "noise", (uint32_t)node->noise);
	blobmsg_add_u32(buf, "load", (uint32_t)node->load);

	/* Radio-shared state and automatic radio capability discovery. */
	blobmsg_add_string(buf, "radio", radio);
	blobmsg_add_u8(buf, "radio_stats_valid", node->radio_stats_valid);
	blobmsg_add_u32(buf, "radio_n_assoc", (uint32_t)node->radio_n_assoc);
	blobmsg_add_u32(buf, "radio_load", (uint32_t)node->radio_load);
	blobmsg_add_u8(buf, "radio_caps_valid", node->radio_caps_valid);
	if (node->radio_hwmode[0])
		blobmsg_add_string(buf, "radio_hwmode", node->radio_hwmode);
	if (node->radio_htmode[0])
		blobmsg_add_string(buf, "radio_htmode", node->radio_htmode);
	blobmsg_add_u32(buf, "radio_generation",
			(uint32_t)node->radio_generation);
	blobmsg_add_u32(buf, "radio_width", (uint32_t)node->radio_width);
	blobmsg_add_u32(buf, "radio_streams", (uint32_t)node->radio_streams);

	/* Canonical AP class / role fields. */
	if (node->ap_class[0])
		blobmsg_add_string(buf, "ap_class", node->ap_class);
	blobmsg_add_u32(buf, "tier", (uint32_t)node->ap_tier);
	blobmsg_add_u32(buf, "capacity_weight",
			(uint32_t)node->capacity_weight);
	blobmsg_add_u32(buf, "signal_offset",
			(uint32_t)node->signal_offset);
	blobmsg_add_string(buf, "role", usteer_ap_class_role_name(node->role));
	blobmsg_add_u8(buf, "protected", node->protected_role);
	blobmsg_add_u8(buf, "fallback_only", node->fallback_only);
	if (node->role_hint[0])
		blobmsg_add_string(buf, "role_hint", node->role_hint);
	if (node->role_hint_reason[0])
		blobmsg_add_string(buf, "role_hint_reason",
				   node->role_hint_reason);
	blobmsg_add_string(buf, "tier_source",
			   node_value_source(node->ap_tier_auto,
					     node->ap_tier_configured));
	blobmsg_add_string(buf, "capacity_weight_source",
			   node_value_source(node->capacity_weight_auto,
					     node->capacity_weight_configured));
	blobmsg_add_string(buf, "role_source",
			   node_value_source(node->role_auto,
					     node->role_configured));
	blobmsg_add_u32(buf, "use_pct", (uint32_t)node->use_pct);
	blobmsg_add_u8(buf, "over_capacity",
		       usteer_node_over_capacity(node));

	t = blobmsg_open_table(buf, "roam_events");
	blobmsg_add_u32(buf, "source", (uint32_t)node->roam_events.source);
	blobmsg_add_u32(buf, "target", (uint32_t)node->roam_events.target);
	blobmsg_close_table(buf, t);

	if (node->rrm_nr && blobmsg_type(node->rrm_nr) == BLOBMSG_TYPE_ARRAY)
		blobmsg_add_field(buf, BLOBMSG_TYPE_ARRAY, "rrm_nr",
				  blobmsg_data(node->rrm_nr),
				  blobmsg_data_len(node->rrm_nr));
	if (node->node_info)
		blobmsg_add_field(buf, BLOBMSG_TYPE_TABLE, "node_info",
				  blob_data(node->node_info),
				  blob_len(node->node_info));
}

void
usteer_dump_node(struct blob_buf *buf, struct usteer_node *node)
{
	void *c;

	if (!buf || !node)
		return;
	c = blobmsg_open_table(buf, node_name_safe(node));
	add_node_fields(buf, node);
	blobmsg_close_table(buf, c);
}

void
usteer_dump_host(struct blob_buf *buf, struct usteer_remote_host *host)
{
	const char *name;
	void *c;

	if (!buf || !host)
		return;

	name = host->addr ? host->addr : "unknown";
	c = blobmsg_open_table(buf, name);
	blobmsg_add_u32(buf, "id", (uint32_t)(uintptr_t)host->avl.key);
	if (host->host_info)
		blobmsg_add_field(buf, BLOBMSG_TYPE_TABLE, "host_info",
				  blobmsg_data(host->host_info),
				  blob_len(host->host_info));
	blobmsg_close_table(buf, c);
}

/* ------------------------------------------------------------------ */
/* Client protocol / steering views                                   */

static const char *
roam_sm_name(enum roam_trigger_state state)
{
	switch (state) {
	case ROAM_TRIGGER_IDLE:
		return "ROAM_TRIGGER_IDLE";
	case ROAM_TRIGGER_SCAN:
		return "ROAM_TRIGGER_SCAN";
	case ROAM_TRIGGER_SCAN_DONE:
		return "ROAM_TRIGGER_SCAN_DONE";
	}
	return "N/A";
}

static void
add_protocol_caps(struct blob_buf *buf, struct sta_info *si)
{
	bool rrm_beacon;
	bool rrm_link;

	if (!si) {
		blobmsg_add_u8(buf, "bss_transition", false);
		blobmsg_add_u8(buf, "mbo", false);
		blobmsg_add_u8(buf, "rrm", false);
		blobmsg_add_u8(buf, "rrm_beacon", false);
		blobmsg_add_u8(buf, "link_measurement", false);
		return;
	}

	rrm_beacon =
		usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_PASSIVE) ||
		usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_ACTIVE) ||
		usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_TABLE);
	rrm_link = usteer_sta_supports_link_measurement(si);

	blobmsg_add_u8(buf, "bss_transition", si->bss_transition);
	blobmsg_add_u8(buf, "mbo", si->mbo);
	blobmsg_add_u8(buf, "rrm", si->rrm != 0);
	blobmsg_add_u8(buf, "rrm_beacon", rrm_beacon);
	blobmsg_add_u8(buf, "link_measurement", rrm_link);
}

static void
add_steering_state(struct blob_buf *buf, struct sta_info *si)
{
	uint64_t now = current_time;
	uint64_t cooldown_remaining = 0;
	const char *state = "idle";
	const char *outcome;

	if (!si)
		return;

	if (si->steer_cooldown_until > now) {
		state = "cooldown";
		cooldown_remaining = si->steer_cooldown_until - now;
	} else if (si->steer_attempts) {
		if (si->last_steer_outcome_str[0])
			state = "completed";
		else
			state = "attempted";
	}

	outcome = si->last_steer_outcome_str[0] ?
		si->last_steer_outcome_str : "none";

	blobmsg_add_string(buf, "state", state);
	blobmsg_add_string(buf, "last_action",
			   policy_action_name(si->last_action));
	if (si->last_steer_reason[0])
		blobmsg_add_string(buf, "last_reason", si->last_steer_reason);
	else
		blobmsg_add_string(buf, "last_reason", "none");
	blobmsg_add_string(buf, "last_outcome", outcome);
	blobmsg_add_u32(buf, "attempts", si->steer_attempts);
	blobmsg_add_u32(buf, "failures", si->steer_failures);
	blobmsg_add_u32(buf, "ignored", si->steer_ignored);
	blobmsg_add_u32(buf, "kick_count", (uint32_t)si->kick_count);
	blobmsg_add_u64(buf, "last_attempt_ms",
			si->last_steer_attempt);
	blobmsg_add_u64(buf, "last_outcome_ms",
			si->last_steer_outcome);
	if (si->steer_cooldown_until) {
		blobmsg_add_u64(buf, "cooldown_until_ms",
				si->steer_cooldown_until);
		blobmsg_add_u64(buf, "cooldown_remaining_ms",
				cooldown_remaining);
	}
	blobmsg_add_u32(buf, "roam_state", (uint32_t)si->roam_state);
	blobmsg_add_string(buf, "roam_state_name",
			   roam_sm_name(si->roam_state));
	blobmsg_add_u32(buf, "roam_tries", si->roam_tries);
	blobmsg_add_u32(buf, "below_min_snr", si->below_min_snr);
	blobmsg_add_u32(buf, "bss_transition_status",
			si->bss_transition_response.status_code);
}

static void
add_override(struct blob_buf *buf, const uint8_t mac[6])
{
	const struct usteer_mac_override *ov = NULL;

	usteer_mac_override_lookup(&config, mac, &ov);
	blobmsg_add_u32(buf, "aggressiveness",
			usteer_effective_aggressiveness(mac));
	if (!ov) {
		blobmsg_add_string(buf, "override_mode", "auto");
		blobmsg_add_string(buf, "override_preferred_method", "any");
		blobmsg_add_string(buf, "override_forbidden_method", "none");
		blobmsg_add_u8(buf, "override_active", false);
		return;
	}

	blobmsg_add_u8(buf, "override_active", true);
	blobmsg_add_string(buf, "override_mode",
			   usteer_override_mode_name(ov->mode));
	blobmsg_add_string(buf, "override_preferred_method",
			   usteer_pref_method_name(ov->preferred_method));
	blobmsg_add_string(buf, "override_forbidden_method",
			   usteer_forbid_method_name(ov->forbidden_method));
	if (ov->aggressiveness >= 0)
		blobmsg_add_u32(buf, "override_aggressiveness",
				(uint32_t)ov->aggressiveness);
	else
		blobmsg_add_string(buf, "override_aggressiveness", "inherit");
}

static void
add_stats(struct blob_buf *buf, struct sta_info *si)
{
	void *s;
	int i;

	s = blobmsg_open_table(buf, "stats");
	for (i = 0; i < __EVENT_TYPE_MAX; i++) {
		const char *name = event_types[i] ? event_types[i] : "unknown";
		void *t = blobmsg_open_table(buf, name);

		blobmsg_add_u32(buf, "requests", si->stats[i].requests);
		blobmsg_add_u32(buf, "blocked_cur", si->stats[i].blocked_cur);
		blobmsg_add_u32(buf, "blocked_total",
				si->stats[i].blocked_total);
		blobmsg_close_table(buf, t);
	}
	blobmsg_close_table(buf, s);
}

static void
add_beacon_modes(struct blob_buf *buf, struct sta_info *si)
{
	void *a = blobmsg_open_array(buf, "beacon_measurement_modes");

	if (si) {
		if (usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_PASSIVE))
			blobmsg_add_string(buf, NULL, "passive");
		if (usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_ACTIVE))
			blobmsg_add_string(buf, NULL, "active");
		if (usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_TABLE))
			blobmsg_add_string(buf, NULL, "table");
	}
	blobmsg_close_array(buf, a);
}

static void
add_si_node_fields(struct blob_buf *buf, struct sta_info *si, bool full)
{
	blobmsg_add_u8(buf, "connected", si->connected == STA_CONNECTED);
	blobmsg_add_string(buf, "connection_state",
			   si->connected == STA_CONNECTED ? "connected" :
			   si->connected == STA_DISCONNECTED ? "disconnected" :
			   "not_connected");
	blobmsg_add_u32(buf, "signal", (uint32_t)si->signal);
	blobmsg_add_u64(buf, "connected_since_ms", si->connected_since);
	blobmsg_add_u64(buf, "created_age_ms",
			current_time > si->created ? current_time - si->created : 0);
	blobmsg_add_u64(buf, "seen_age_ms",
			current_time > si->seen ? current_time - si->seen : 0);
	blobmsg_add_string(buf, "node_role",
			   usteer_ap_class_role_name(si->node->role));
	blobmsg_add_u32(buf, "node_tier", (uint32_t)si->node->ap_tier);
	blobmsg_add_u32(buf, "node_use_pct", (uint32_t)si->node->use_pct);
	blobmsg_add_u8(buf, "node_protected", si->node->protected_role);
	blobmsg_add_u8(buf, "node_fallback_only", si->node->fallback_only);

	if (full) {
		add_protocol_caps(buf, si);
		add_beacon_modes(buf, si);
		add_stats(buf, si);
		add_steering_state(buf, si);
	}
}

static void
add_recent_events(struct blob_buf *buf, const char *mac, size_t limit)
{
	size_t i, count = usteer_event_ring_count();
	void *a = blobmsg_open_array(buf, "recent_events");
	size_t emitted = 0;

	for (i = count; i > 0 && emitted < limit; i--) {
		const struct usteer_steer_event_record *rec =
			usteer_event_ring_at(i - 1);
		void *t;

		if (!rec)
			continue;
		if (mac && mac[0] && strcasecmp(rec->mac, mac))
			continue;
		t = blobmsg_open_table(buf, NULL);
		blobmsg_add_u64(buf, "time_ms", rec->time_ms);
		blobmsg_add_string(buf, "severity", rec->severity);
		blobmsg_add_string(buf, "action", rec->action);
		blobmsg_add_string(buf, "reason", rec->reason);
		blobmsg_add_string(buf, "mac", rec->mac);
		blobmsg_add_string(buf, "node", rec->node);
		blobmsg_add_string(buf, "bssid", rec->bssid);
		blobmsg_add_string(buf, "target", rec->target);
		blobmsg_add_string(buf, "detail", rec->detail);
		blobmsg_close_table(buf, t);
		emitted++;
	}
	blobmsg_close_array(buf, a);
}

static struct sta_info *
primary_sta_info(struct sta *sta)
{
	struct sta_info *si;
	struct sta_info *first = NULL;

	if (!sta)
		return NULL;
	list_for_each_entry(si, &sta->nodes, list) {
		if (!first)
			first = si;
		if (si->connected == STA_CONNECTED)
			return si;
		if (si->steer_attempts && !first->steer_attempts)
			first = si;
	}
	return first;
}

/* ------------------------------------------------------------------ */
/* Configuration API                                                  */

static int
usteer_ubus_get_schema(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	blob_buf_init(&b, 0);
	usteer_config_get_schema(&b);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int
usteer_ubus_get_config(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	blob_buf_init(&b, 0);
	usteer_config_get_canonical(&b);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int
usteer_ubus_apply_config(struct ubus_context *ctx, struct ubus_object *obj,
			 struct ubus_request_data *req, const char *method,
			 struct blob_attr *msg)
{
	const char *err;
	int ret;

	ret = usteer_config_apply(msg);
	if (ret) {
		err = usteer_config_last_error();
		MSG(FATAL, "apply_config rejected: %s\n",
		    err && err[0] ? err : "invalid configuration");
		return UBUS_STATUS_INVALID_ARGUMENT;
	}

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "ok", true);
	blobmsg_add_u32(&b, "schema_version", USTEER_SCHEMA_VERSION);
	blobmsg_add_string(&b, "profile",
			   usteer_cfg_active_profile(&config));
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Info / node endpoints                                              */

static int
usteer_ubus_local_info(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	struct usteer_node *node;

	blob_buf_init(&b, 0);
	for_each_local_node(node)
		usteer_dump_node(&b, node);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int
usteer_ubus_remote_hosts(struct ubus_context *ctx, struct ubus_object *obj,
			 struct ubus_request_data *req, const char *method,
			 struct blob_attr *msg)
{
	struct usteer_remote_host *host;

	blob_buf_init(&b, 0);
	avl_for_each_element(&remote_hosts, host, avl)
		usteer_dump_host(&b, host);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int
usteer_ubus_remote_info(struct ubus_context *ctx, struct ubus_object *obj,
			struct ubus_request_data *req, const char *method,
			struct blob_attr *msg)
{
	struct usteer_remote_node *rn;

	blob_buf_init(&b, 0);
	for_each_remote_node(rn)
		usteer_dump_node(&b, &rn->node);
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Client endpoints                                                   */

static int
usteer_ubus_get_clients(struct ubus_context *ctx, struct ubus_object *obj,
			struct ubus_request_data *req, const char *method,
			struct blob_attr *msg)
{
	struct sta_info *si;
	struct sta *sta;
	void *_s, *_cur_n, *nodes;

	blob_buf_init(&b, 0);
	avl_for_each_element(&stations, sta, avl) {
		struct sta_info *primary = primary_sta_info(sta);
		char macstr[18];

		usteer_mac_format(sta->addr, macstr);
		_s = blobmsg_open_table(&b, macstr);
		blobmsg_add_string(&b, "mac", macstr);
		blobmsg_add_u8(&b, "2ghz", sta->seen_2ghz);
		blobmsg_add_u8(&b, "5ghz", sta->seen_5ghz);
		blobmsg_add_u8(&b, "6ghz", sta->seen_6ghz);
		add_override(&b, sta->addr);
		if (primary) {
			add_protocol_caps(&b, primary);
			add_steering_state(&b, primary);
		}
		nodes = blobmsg_open_table(&b, "nodes");
		list_for_each_entry(si, &sta->nodes, list) {
			_cur_n = blobmsg_open_table(&b, node_name_safe(si->node));
			add_si_node_fields(&b, si, true);
			blobmsg_close_table(&b, _cur_n);
		}
		blobmsg_close_table(&b, nodes);
		blobmsg_close_table(&b, _s);
	}
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static const struct blobmsg_policy client_arg[] = {
	{ .name = "address", .type = BLOBMSG_TYPE_STRING },
	{ .name = "mac", .type = BLOBMSG_TYPE_STRING },
};

static bool
parse_client_mac_arg(struct blob_attr *msg, uint8_t mac[6])
{
	struct blob_attr *cur;
	bool have = false;
	int rem;

	if (!msg || (blobmsg_type(msg) != BLOBMSG_TYPE_TABLE &&
		     blobmsg_type(msg) != BLOBMSG_TYPE_UNSPEC))
		return false;
	blobmsg_for_each_attr(cur, msg, rem) {
		const char *name = blobmsg_name(cur);
		if (!name)
			return false;
		if (strcmp(name, "address") && strcmp(name, "mac"))
			return false;
		if (have)
			return false;
		if (!parse_mac_attr(cur, mac))
			return false;
		have = true;
	}
	return have;
}

static int
usteer_ubus_get_client_info(struct ubus_context *ctx, struct ubus_object *obj,
			    struct ubus_request_data *req, const char *method,
			    struct blob_attr *msg)
{
	struct sta_info *si;
	struct sta *sta;
	struct sta_info *primary;
	uint8_t mac[6];
	char macstr[18];
	void *_n, *_cur_n;

	if (!parse_client_mac_arg(msg, mac))
		return UBUS_STATUS_INVALID_ARGUMENT;

	sta = usteer_sta_get(mac, false);
	if (!sta)
		return UBUS_STATUS_NOT_FOUND;

	usteer_mac_format(sta->addr, macstr);
	primary = primary_sta_info(sta);

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "mac", macstr);
	blobmsg_add_u8(&b, "2ghz", sta->seen_2ghz);
	blobmsg_add_u8(&b, "5ghz", sta->seen_5ghz);
	blobmsg_add_u8(&b, "6ghz", sta->seen_6ghz);
	add_override(&b, sta->addr);
	if (primary) {
		add_protocol_caps(&b, primary);
		add_steering_state(&b, primary);
	}

	_n = blobmsg_open_table(&b, "nodes");
	list_for_each_entry(si, &sta->nodes, list) {
		_cur_n = blobmsg_open_table(&b, node_name_safe(si->node));
		add_si_node_fields(&b, si, true);
		blobmsg_close_table(&b, _cur_n);
	}
	blobmsg_close_table(&b, _n);

	add_recent_events(&b, macstr, 16);

	ubus_send_reply(ctx, req, b.head);
	return 0;
}

static int
usteer_ubus_get_connected_clients(struct ubus_context *ctx, struct ubus_object *obj,
				  struct ubus_request_data *req, const char *method,
				  struct blob_attr *msg)
{
	struct usteer_beacon_request *beacon_request;
	struct usteer_measurement_report *mr;
	struct usteer_node *node;
	struct sta_info *si;
	uint32_t beacon_request_count;
	void *n, *t, *a;

	blob_buf_init(&b, 0);
	for_each_local_node(node) {
		n = blobmsg_open_table(&b, node_name_safe(node));
		list_for_each_entry(si, &node->sta_info, node_list) {
			if (si->connected != STA_CONNECTED)
				continue;

			void *ct = blobmsg_open_table_mac(&b, si->sta->addr);
			blobmsg_add_u32(&b, "signal", (uint32_t)si->signal);
			blobmsg_add_u64(&b, "created_ms",
					current_time > si->created ?
					current_time - si->created : 0);
			blobmsg_add_u64(&b, "connected_ms",
					current_time > si->connected_since ?
					current_time - si->connected_since : 0);
			add_override(&b, si->sta->addr);
			add_protocol_caps(&b, si);
			add_beacon_modes(&b, si);
			add_steering_state(&b, si);

			beacon_request_count = 0;
			list_for_each_entry(beacon_request,
					    &si->sta->beacon_requests, list)
				beacon_request_count++;
			t = blobmsg_open_table(&b, "roam_state");
			blobmsg_add_string(&b, "state",
					   roam_sm_name(si->roam_state));
			blobmsg_add_u32(&b, "tries", si->roam_tries);
			blobmsg_add_u32(&b, "kick_count",
					(uint32_t)si->kick_count);
			blobmsg_add_u32(&b, "last_kick_ms",
					si->roam_kick);
			blobmsg_add_u32(&b, "beacon_request_count",
					beacon_request_count);
			blobmsg_close_table(&b, t);

			t = blobmsg_open_table(&b, "bss_transition_response");
			blobmsg_add_u32(&b, "status_code",
					si->bss_transition_response.status_code);
			blobmsg_add_u64(&b, "timestamp_ms",
					si->bss_transition_response.timestamp);
			blobmsg_close_table(&b, t);

			a = blobmsg_open_array(&b, "measurements");
			list_for_each_entry(mr, &si->sta->measurements, sta_list) {
				t = blobmsg_open_table(&b, NULL);
				blobmsg_add_string(&b, "node",
						   node_name_safe(mr->node));
				blobmsg_add_u32(&b, "rcpi", mr->rcpi);
				blobmsg_add_u32(&b, "rsni", mr->rsni);
				blobmsg_add_u32(&b, "rssi",
						(uint32_t)usteer_measurement_get_rssi(mr));
				blobmsg_add_u64(&b, "age_ms",
						current_time > mr->timestamp ?
						current_time - mr->timestamp : 0);
				blobmsg_close_table(&b, t);
			}
			blobmsg_close_array(&b, a);

			blobmsg_close_table(&b, ct);
		}
		blobmsg_close_table(&b, n);
	}
	ubus_send_reply(ctx, req, b.head);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Steering event ring                                                */

struct events_filter {
	bool has_mac;
	char mac[18];
	char action[32];
	char severity[16];
	uint32_t limit;
};

static bool
parse_events_filter(struct blob_attr *msg, struct events_filter *f)
{
	struct blob_attr *cur;
	bool seen_client = false, seen_mac = false;
	bool seen_action = false, seen_severity = false, seen_limit = false;
	int rem;

	memset(f, 0, sizeof(*f));
	f->limit = USTEER_EVENT_RING_SIZE;
	if (!msg)
		return true;
	if (blobmsg_type(msg) != BLOBMSG_TYPE_TABLE &&
	    blobmsg_type(msg) != BLOBMSG_TYPE_UNSPEC)
		return false;

	blobmsg_for_each_attr(cur, msg, rem) {
		const char *name = blobmsg_name(cur);
		if (!name)
			return false;
		if (!strcmp(name, "client") || !strcmp(name, "mac")) {
			uint8_t mac[6];
			char normalized[18];

			if (!strcmp(name, "client") ? seen_client : seen_mac)
				return false;
			if (!strcmp(name, "client"))
				seen_client = true;
			else
				seen_mac = true;
			if (!parse_mac_attr(cur, mac))
				return false;
			usteer_mac_format(mac, normalized);
			if (f->has_mac && strcmp(f->mac, normalized))
				return false;
			f->has_mac = true;
			snprintf(f->mac, sizeof(f->mac), "%s", normalized);
		} else if (!strcmp(name, "action")) {
			const char *v;
			if (seen_action ||
			    blobmsg_type(cur) != BLOBMSG_TYPE_STRING)
				return false;
			v = blobmsg_get_string(cur);
			if (!v || !v[0] || strlen(v) >= sizeof(f->action))
				return false;
			snprintf(f->action, sizeof(f->action), "%s", v);
			seen_action = true;
		} else if (!strcmp(name, "severity")) {
			const char *v;
			if (seen_severity ||
			    blobmsg_type(cur) != BLOBMSG_TYPE_STRING)
				return false;
			v = blobmsg_get_string(cur);
			if (!v || !v[0] || strlen(v) >= sizeof(f->severity))
				return false;
			snprintf(f->severity, sizeof(f->severity), "%s", v);
			seen_severity = true;
		} else if (!strcmp(name, "limit")) {
			int64_t v;
			if (seen_limit || !ubus_attr_to_i64(cur, &v) ||
			    v < 0 || v > USTEER_EVENT_RING_SIZE)
				return false;
			f->limit = (uint32_t)v;
			seen_limit = true;
		} else {
			return false;
		}
	}
	return true;
}

static bool
event_matches(const struct usteer_steer_event_record *rec,
	      const struct events_filter *f)
{
	if (f->has_mac && strcasecmp(rec->mac, f->mac))
		return false;
	if (f->action[0] && strcasecmp(rec->action, f->action))
		return false;
	if (f->severity[0] && strcasecmp(rec->severity, f->severity))
		return false;
	return true;
}

static int
usteer_ubus_get_events(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	struct events_filter f;
	const struct usteer_steer_event_record *matched[USTEER_EVENT_RING_SIZE];
	size_t count = usteer_event_ring_count();
	size_t n = 0, start, i;
	void *arr;

	if (!parse_events_filter(msg, &f))
		return UBUS_STATUS_INVALID_ARGUMENT;

	for (i = 0; i < count; i++) {
		const struct usteer_steer_event_record *rec =
			usteer_event_ring_at(i);
		if (rec && event_matches(rec, &f))
			matched[n++] = rec;
	}

	if (n > f.limit)
		start = n - f.limit;
	else
		start = 0;

	blob_buf_init(&b, 0);
	blobmsg_add_u8(&b, "clears_on_restart", true);
	blobmsg_add_u32(&b, "dropped", usteer_event_ring_dropped());
	arr = blobmsg_open_array(&b, "events");
	for (i = start; i < n; i++) {
		const struct usteer_steer_event_record *rec = matched[i];
		void *t = blobmsg_open_table(&b, NULL);

		blobmsg_add_u64(&b, "time_ms", rec->time_ms);
		blobmsg_add_string(&b, "severity", rec->severity);
		blobmsg_add_string(&b, "action", rec->action);
		blobmsg_add_string(&b, "reason", rec->reason);
		blobmsg_add_string(&b, "mac", rec->mac);
		blobmsg_add_string(&b, "node", rec->node);
		blobmsg_add_string(&b, "bssid", rec->bssid);
		blobmsg_add_string(&b, "target", rec->target);
		blobmsg_add_string(&b, "detail", rec->detail);
		blobmsg_close_table(&b, t);
	}
	blobmsg_close_array(&b, arr);

	ubus_send_reply(ctx, req, b.head);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Status / warnings                                                  */

static void
add_status_warning(struct blob_buf *buf, const char *severity,
		   const char *code, const char *message)
{
	void *t = blobmsg_open_table(buf, NULL);

	blobmsg_add_string(buf, "severity", severity);
	blobmsg_add_string(buf, "code", code);
	blobmsg_add_string(buf, "message", message);
	blobmsg_close_table(buf, t);
}

static int
usteer_ubus_get_status(struct ubus_context *ctx, struct ubus_object *obj,
		       struct ubus_request_data *req, const char *method,
		       struct blob_attr *msg)
{
	struct usteer_local_node *ln;
	struct usteer_remote_host *host;
	struct usteer_remote_node *rn;
	struct sta *sta;
	struct sta_info *si;
	char radios[64][32];
	int n_radios = 0;
	uint32_t nodes = 0, active_nodes = 0, peers = 0, remote_node_count = 0;
	uint32_t clients = 0, connected_clients = 0;
	bool hostapd = false, netifd = false, nl80211 = false;
	bool topology_ready;
	uint64_t uptime = 0;
	const char *err;
	void *counts, *caps, *warnings;

	usteer_update_time();
	if (usteer_start_time && current_time >= usteer_start_time)
		uptime = current_time - usteer_start_time;

	avl_for_each_element(&local_nodes, ln, node.avl) {
		const char *radio;
		int i;
		bool seen = false;

		nodes++;
		if (!ln->node.disabled)
			active_nodes++;
		if (ln->obj_id)
			hostapd = true;
		if (ln->netifd.status_complete)
			netifd = true;
		if (ln->nl80211.present)
			nl80211 = true;

		radio = ln->node.radio[0] ? ln->node.radio :
			node_name_safe(&ln->node);
		if (!radio[0])
			continue;
		for (i = 0; i < n_radios; i++) {
			if (!strcmp(radios[i], radio)) {
				seen = true;
				break;
			}
		}
		if (!seen && n_radios < (int)ARRAY_SIZE(radios))
			snprintf(radios[n_radios++], sizeof(radios[0]), "%s",
				 radio);
	}

	avl_for_each_element(&remote_hosts, host, avl)
		peers++;
	for_each_remote_node(rn)
		remote_node_count++;

	avl_for_each_element(&stations, sta, avl) {
		bool connected = false;
		clients++;
		list_for_each_entry(si, &sta->nodes, list) {
			if (si->connected == STA_CONNECTED) {
				connected = true;
				break;
			}
		}
		if (connected)
			connected_clients++;
	}

	topology_ready = active_nodes != 0;

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "daemon", "usteer-pro");
	blobmsg_add_string(&b, "version", USTEER_PRO_VERSION);
	blobmsg_add_u32(&b, "schema_version", USTEER_SCHEMA_VERSION);
	blobmsg_add_u64(&b, "uptime_ms", uptime);
	blobmsg_add_u8(&b, "monitor_only", config.monitor_only);
	blobmsg_add_u8(&b, "local_mode", config.local_mode);
	blobmsg_add_string(&b, "profile",
			   usteer_cfg_active_profile(&config));

	counts = blobmsg_open_table(&b, "counts");
	blobmsg_add_u32(&b, "nodes", nodes);
	blobmsg_add_u32(&b, "active_nodes", active_nodes);
	blobmsg_add_u32(&b, "radios", (uint32_t)n_radios);
	blobmsg_add_u32(&b, "peers", peers);
	blobmsg_add_u32(&b, "remote_nodes", remote_node_count);
	blobmsg_add_u32(&b, "clients", clients);
	blobmsg_add_u32(&b, "connected_clients", connected_clients);
	blobmsg_add_u32(&b, "ap_classes",
			(uint32_t)config.n_ap_classes);
	blobmsg_add_u32(&b, "mac_overrides",
			(uint32_t)config.n_mac_overrides);
	blobmsg_close_table(&b, counts);

	caps = blobmsg_open_table(&b, "capabilities");
	blobmsg_add_u8(&b, "hostapd", hostapd);
	blobmsg_add_u8(&b, "netifd", netifd);
	blobmsg_add_u8(&b, "nl80211", nl80211);
	/* BSS-TM is issued through hostapd's bss_transition_request ubus
	 * method; without a hostapd object there is no usable BSS-TM path. */
	blobmsg_add_u8(&b, "bss_transition", hostapd);
	blobmsg_add_u8(&b, "probe_auth_assoc", hostapd);
	blobmsg_add_u8(&b, "topology_ready", topology_ready);
	blobmsg_close_table(&b, caps);

	warnings = blobmsg_open_array(&b, "warnings");
	if (!topology_ready)
		add_status_warning(&b, "warning", "topology_missing",
			"No active local radios/BSS were discovered.");
	if (!hostapd)
		add_status_warning(&b, "warning", "hostapd_unavailable",
			"No hostapd ubus object is available; steering actions are unavailable.");
	if (!netifd)
		add_status_warning(&b, "warning", "netifd_unavailable",
			"netifd wireless status is unavailable; automatic radio discovery is limited.");
	if (!nl80211 && topology_ready)
		add_status_warning(&b, "info", "nl80211_unavailable",
			"nl80211 capability data is unavailable; radio capability fallback is used.");
	if (config.monitor_only)
		add_status_warning(&b, "info", "monitor_only_active",
			"monitor_only is enabled; all steering, scan and disassociation actions are blocked.");
	if (usteer_config_last_schema_mismatch()) {
		err = usteer_config_last_error();
		add_status_warning(&b, "error", "schema_mismatch",
			err && err[0] ? err :
			"Configuration schema version does not match the daemon.");
	}
	if (hostapd && config.probe_steering && config.monitor_only)
		add_status_warning(&b, "info", "monitor_only_blocks_probe_steering",
			"probe_steering is configured but monitor_only blocks it.");
	if (!hostapd && (config.probe_steering || config.assoc_steering ||
			 config.load_kick_enabled))
		add_status_warning(&b, "warning", "action_unavailable",
			"Steering actions are configured but hostapd is unavailable.");
	if (config.load_kick_enabled && topology_ready && n_radios < 2)
		add_status_warning(&b, "info", "load_steering_single_radio",
			"Load/capacity steering has no alternate radio to steer to.");
	blobmsg_close_array(&b, warnings);

	ubus_send_reply(ctx, req, b.head);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Protocol request helpers                                           */

static bool
usteer_add_nr_entry(struct usteer_node *ln, struct usteer_node *node)
{
	struct blobmsg_policy policy[3] = {
		{ .type = BLOBMSG_TYPE_STRING },
		{ .type = BLOBMSG_TYPE_STRING },
		{ .type = BLOBMSG_TYPE_STRING },
	};
	struct blob_attr *tb[3];

	if (!ln || !node || !node->rrm_nr ||
	    blobmsg_type(node->rrm_nr) != BLOBMSG_TYPE_ARRAY)
		return false;
	if (strcmp(ln->ssid, node->ssid) != 0)
		return false;
	if (!usteer_policy_node_below_max_assoc(node))
		return false;

	memset(tb, 0, sizeof(tb));
	if (blobmsg_parse_array(policy, ARRAY_SIZE(tb), tb,
				blobmsg_data(node->rrm_nr),
				blobmsg_data_len(node->rrm_nr)) != 0)
		return false;
	if (!tb[2] || blobmsg_type(tb[2]) != BLOBMSG_TYPE_STRING)
		return false;

	blobmsg_add_field(&b, BLOBMSG_TYPE_STRING, "",
			  blobmsg_data(tb[2]), blobmsg_data_len(tb[2]));
	return true;
}

static void
usteer_ubus_disassoc_add_neighbor(struct sta_info *si,
				  struct usteer_node *node)
{
	void *c = blobmsg_open_array(&b, "neighbors");

	usteer_add_nr_entry(si->node, node);
	blobmsg_close_array(&b, c);
}

static void
usteer_ubus_disassoc_add_neighbors(struct sta_info *si)
{
	struct usteer_node *node, *last_remote_neighbor = NULL;
	int i = 0;
	void *c;

	c = blobmsg_open_array(&b, "neighbors");
	for_each_local_node(node) {
		if (i >= (int)config.max_neighbor_reports)
			break;
		if (si->node == node)
			continue;
		if (usteer_add_nr_entry(si->node, node))
			i++;
	}

	while (i < (int)config.max_neighbor_reports) {
		node = usteer_node_get_next_neighbor(si->node, last_remote_neighbor);
		if (!node)
			break;
		last_remote_neighbor = node;
		if (usteer_add_nr_entry(si->node, node))
			i++;
	}
	blobmsg_close_array(&b, c);
}

int
usteer_ubus_bss_transition_request(struct sta_info *si, uint8_t dialog_token,
				   bool disassoc_imminent,
				   uint32_t disassoc_timer, bool abridged,
				   uint8_t validity_period,
				   struct usteer_node *target_node)
{
	struct usteer_local_node *ln;
	const struct usteer_mac_override *ov = NULL;
	int ret;

	if (!si || !si->sta || !si->node ||
	    si->node->type != NODE_TYPE_LOCAL)
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (config.monitor_only || !si->bss_transition)
		return UBUS_STATUS_PERMISSION_DENIED;
	if (usteer_mac_override_lookup(&config, si->sta->addr, &ov) &&
	    ov && (ov->mode == USTEER_OVERRIDE_NEVER ||
		   ov->forbidden_method == USTEER_FORBID_BSS_TM))
		return UBUS_STATUS_PERMISSION_DENIED;
	ln = container_of(si->node, struct usteer_local_node, node);
	if (!ln->obj_id)
		return UBUS_STATUS_NOT_FOUND;

	blob_buf_init(&b, 0);
	blobmsg_printf(&b, "addr", MAC_ADDR_FMT, MAC_ADDR_DATA(si->sta->addr));
	blobmsg_add_u32(&b, "dialog_token", dialog_token);
	blobmsg_add_u8(&b, "disassociation_imminent", disassoc_imminent);
	if (disassoc_imminent) {
		blobmsg_add_u32(&b, "disassociation_timer", disassoc_timer);
		blobmsg_add_u32(&b, "reassoc_delay",
				config.reassociation_delay);
	}
	blobmsg_add_u8(&b, "abridged", abridged);
	blobmsg_add_u32(&b, "validity_period", validity_period);
	blobmsg_add_u32(&b, "mbo_reason", 5);

	if (!target_node) {
		MSG(VERBOSE, "roaming station " MAC_ADDR_FMT " without target\n",
		    MAC_ADDR_DATA(si->sta->addr));
		usteer_ubus_disassoc_add_neighbors(si);
	} else {
		MSG(VERBOSE, "roaming station " MAC_ADDR_FMT " to " MAC_ADDR_FMT " (%s) disassociation timer %u, signal %d\n",
		    MAC_ADDR_DATA(si->sta->addr),
		    MAC_ADDR_DATA(target_node->bssid),
		    usteer_node_name(target_node), disassoc_timer,
		    si->signal);
		usteer_ubus_disassoc_add_neighbor(si, target_node);
	}
	ret = ubus_invoke(ubus_ctx, ln->obj_id, "bss_transition_request",
			  b.head, NULL, 0, 100);
	return ret;
}

int
usteer_ubus_band_steering_request(struct sta_info *si, uint8_t dialog_token,
				  bool disassoc_imminent,
				  uint32_t disassoc_timer, bool abridged,
				  uint8_t validity_period)
{
	struct usteer_local_node *ln;
	struct usteer_node *node;
	const struct usteer_mac_override *ov = NULL;
	unsigned int targets = 0;
	void *c;
	int ret;

	if (!si || !si->sta || !si->node || !si->bss_transition ||
	    si->node->type != NODE_TYPE_LOCAL)
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (config.monitor_only)
		return UBUS_STATUS_PERMISSION_DENIED;
	if (usteer_mac_override_lookup(&config, si->sta->addr, &ov) &&
	    ov && (ov->mode == USTEER_OVERRIDE_NEVER ||
		   ov->mode == USTEER_OVERRIDE_STICKY ||
		   ov->forbidden_method == USTEER_FORBID_BSS_TM))
		return UBUS_STATUS_PERMISSION_DENIED;
	ln = container_of(si->node, struct usteer_local_node, node);
	if (!ln->obj_id)
		return UBUS_STATUS_NOT_FOUND;

	blob_buf_init(&b, 0);
	blobmsg_printf(&b, "addr", MAC_ADDR_FMT, MAC_ADDR_DATA(si->sta->addr));
	blobmsg_add_u32(&b, "dialog_token", dialog_token);
	blobmsg_add_u8(&b, "disassociation_imminent", disassoc_imminent);
	if (disassoc_imminent) {
		blobmsg_add_u32(&b, "disassociation_timer", disassoc_timer);
		blobmsg_add_u32(&b, "reassoc_delay",
				config.reassociation_delay);
	}
	blobmsg_add_u8(&b, "abridged", abridged);
	blobmsg_add_u32(&b, "validity_period", validity_period);
	blobmsg_add_u32(&b, "mbo_reason", 5);

	c = blobmsg_open_array(&b, "neighbors");
	for_each_local_node(node) {
		if (!usteer_band_steering_is_target(ln, node))
			continue;
		if (usteer_add_nr_entry(si->node, node))
			targets++;
		MSG(DEBUG, "band steering station " MAC_ADDR_FMT " adding neighbor " MAC_ADDR_FMT " (%s)\n",
		    MAC_ADDR_DATA(si->sta->addr),
		    MAC_ADDR_DATA(node->bssid),
		    usteer_node_name(node));
	}
	blobmsg_close_array(&b, c);

	if (!targets) {
		MSG(VERBOSE, "band steering no targets found for station " MAC_ADDR_FMT "\n",
		    MAC_ADDR_DATA(si->sta->addr));
		return UBUS_STATUS_NOT_FOUND;
	}

	MSG(VERBOSE, "band steering station " MAC_ADDR_FMT " disassociation timer %u, signal %d\n",
	    MAC_ADDR_DATA(si->sta->addr), disassoc_timer, si->signal);
	ret = ubus_invoke(ubus_ctx, ln->obj_id, "bss_transition_request",
			  b.head, NULL, 0, 100);
	return ret;
}

int
usteer_ubus_trigger_link_measurement(struct sta_info *si)
{
	struct usteer_local_node *ln;

	if (!si || !si->sta || !si->node ||
	    si->node->type != NODE_TYPE_LOCAL)
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (config.monitor_only)
		return UBUS_STATUS_PERMISSION_DENIED;
	if (!usteer_sta_supports_link_measurement(si))
		return 0;
	ln = container_of(si->node, struct usteer_local_node, node);
	if (!ln->obj_id)
		return UBUS_STATUS_NOT_FOUND;

	blob_buf_init(&b, 0);
	blobmsg_printf(&b, "addr", MAC_ADDR_FMT, MAC_ADDR_DATA(si->sta->addr));
	blobmsg_add_u32(&b, "tx-power-used", 5);
	blobmsg_add_u32(&b, "tx-power-max", 10);
	return ubus_invoke(ubus_ctx, ln->obj_id, "link_measurement_req",
			   b.head, NULL, 0, 100);
}

int
usteer_ubus_beacon_request(struct sta *sta,
			   struct usteer_beacon_request *request)
{
	int ret;
	const struct usteer_mac_override *ov = NULL;

	if (!sta || !request || !request->obj_id)
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (config.monitor_only)
		return UBUS_STATUS_PERMISSION_DENIED;
	if (usteer_mac_override_lookup(&config, sta->addr, &ov) &&
	    ov && ov->mode == USTEER_OVERRIDE_NEVER)
		return UBUS_STATUS_PERMISSION_DENIED;

	blob_buf_init(&b, 0);
	blobmsg_printf(&b, "addr", MAC_ADDR_FMT, MAC_ADDR_DATA(sta->addr));
	blobmsg_add_string(&b, "ssid", request->ssid);
	blobmsg_add_u32(&b, "mode", (uint32_t)request->mode);
	blobmsg_add_u32(&b, "duration", config.roam_scan_interval / 100);
	blobmsg_add_u32(&b, "channel", (uint32_t)request->channel);
	blobmsg_add_u32(&b, "op_class", (uint32_t)request->op_class);

	ret = ubus_invoke(ubus_ctx, request->obj_id, "rrm_beacon_req",
			  b.head, NULL, 0, 100);
	if (ret)
		MSG(DEBUG, "Failed to send beacon request for SSID %s on channel %d (ubus error %d)\n",
		    request->ssid, request->channel, ret);
	return ret;
}

void
usteer_ubus_kick_client(struct sta_info *si, uint32_t kick_reason_code)
{
	struct usteer_local_node *ln;
	const struct usteer_mac_override *ov = NULL;

	if (!si || !si->sta || !si->node ||
	    si->node->type != NODE_TYPE_LOCAL)
		return;

	/* Defense in depth: policy already checks these, but no bypass path may
	 * ever disassociate a client while monitor_only/never/protected applies. */
	if (config.monitor_only || si->node->protected_role ||
	    si->node->fallback_only) {
		MSG(INFO, "skip kick for " MAC_ADDR_FMT ": monitor_only or protected role\n",
		    MAC_ADDR_DATA(si->sta->addr));
		return;
	}
	if (usteer_mac_override_lookup(&config, si->sta->addr, &ov) &&
	    ov && ov->mode == USTEER_OVERRIDE_NEVER)
		return;
	if (ov && ov->forbidden_method == USTEER_FORBID_KICK)
		return;

	ln = container_of(si->node, struct usteer_local_node, node);
	if (!ln->obj_id)
		return;

	blob_buf_init(&b, 0);
	blobmsg_printf(&b, "addr", MAC_ADDR_FMT, MAC_ADDR_DATA(si->sta->addr));
	blobmsg_add_u32(&b, "reason", kick_reason_code);
	blobmsg_add_u8(&b, "deauth", 1);
	ubus_invoke(ubus_ctx, ln->obj_id, "del_client", b.head, NULL, 0, 100);
	usteer_sta_disconnected(si);
	usteer_update_time();
	si->kick_time = current_time;
	si->kick_count++;
	si->roam_kick = current_time;
}

/* ------------------------------------------------------------------ */
/* Ubus method table / init                                           */

static const struct ubus_method usteer_methods[] = {
	UBUS_METHOD_NOARG("get_status", usteer_ubus_get_status),
	UBUS_METHOD_NOARG("get_schema", usteer_ubus_get_schema),
	UBUS_METHOD_NOARG("get_config", usteer_ubus_get_config),
	UBUS_METHOD_NOARG("apply_config", usteer_ubus_apply_config),
	UBUS_METHOD_NOARG("get_events", usteer_ubus_get_events),
	UBUS_METHOD_NOARG("local_info", usteer_ubus_local_info),
	UBUS_METHOD_NOARG("remote_hosts", usteer_ubus_remote_hosts),
	UBUS_METHOD_NOARG("remote_info", usteer_ubus_remote_info),
	UBUS_METHOD_NOARG("connected_clients", usteer_ubus_get_connected_clients),
	UBUS_METHOD_NOARG("get_clients", usteer_ubus_get_clients),
	UBUS_METHOD("get_client_info", usteer_ubus_get_client_info, client_arg),
};

static struct ubus_object_type usteer_obj_type =
	UBUS_OBJECT_TYPE("usteer-pro", usteer_methods);

struct ubus_object usteer_obj = {
	.name = "usteer-pro",
	.type = &usteer_obj_type,
	.methods = usteer_methods,
	.n_methods = ARRAY_SIZE(usteer_methods),
};

void
usteer_ubus_init(struct ubus_context *ctx)
{
	if (!ctx)
		return;
	if (ubus_add_object(ctx, &usteer_obj)) {
		MSG(FATAL, "Failed to register ubus object usteer-pro\n");
	}
}
