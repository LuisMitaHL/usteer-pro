/*
 * usteer-pro policy engine.
 *
 * Live policy helpers are thin, side-effect aware wrappers around the pure
 * decision logic in policy_core.c.  Keeping candidate guards, action
 * selection and capability checks in the pure core makes them host testable
 * and avoids the old code paths silently bypassing role/tier protection.
 */
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "usteer.h"
#include "node.h"
#include "event.h"
#include "event_ring.h"

static const char *steer_reason_name(enum policy_steer_reason reason)
{
	switch (reason) {
	case POLICY_STEER_BAND_PREFERENCE: return "band_preference";
	case POLICY_STEER_CAPACITY_LOAD: return "capacity_load";
	case POLICY_STEER_SIGNAL_DEGRADED: return "signal_degraded";
	default: return "unknown";
	}
}

static const char *event_select_name(uint32_t reasons)
{
	static char buf[128];
	size_t off = 0;

	buf[0] = '\0';
	if (reasons & POLICY_REASON_NUM_ASSOC)
		off += snprintf(buf + off, sizeof(buf) - off, "%sn_assoc",
				off ? "," : "");
	if (reasons & POLICY_REASON_SIGNAL)
		off += snprintf(buf + off, sizeof(buf) - off, "%ssignal",
				off ? "," : "");
	if (reasons & POLICY_REASON_BAND)
		off += snprintf(buf + off, sizeof(buf) - off, "%sband",
				off ? "," : "");
	if (reasons & POLICY_REASON_LOAD)
		snprintf(buf + off, sizeof(buf) - off, "%sload", off ? "," : "");
	if (!off)
		snprintf(buf, sizeof(buf), "none");
	return buf;
}

static void
policy_node_names(struct usteer_node *node, char *out, size_t out_len)
{
	if (!out || !out_len)
		return;
	if (!node) {
		if (out_len)
			out[0] = '\0';
		return;
	}
	snprintf(out, out_len, "%s", usteer_node_name(node));
}

static void
policy_log_mac(struct sta_info *si, const char *severity, const char *action,
	       const char *reason, struct usteer_node *target,
	       const char *detail)
{
	char mac[18] = "";
	char bssid[18] = "";
	char node_name[64] = "";
	char target_name[64] = "";

	if (si && si->sta)
		usteer_mac_format(si->sta->addr, mac);
	if (si && si->node) {
		policy_node_names(si->node, node_name, sizeof(node_name));
		usteer_mac_format(si->node->bssid, bssid);
	}
	policy_node_names(target, target_name, sizeof(target_name));
	usteer_update_time();
	usteer_event_ring_add(current_time, severity, action, reason, mac,
			      node_name, bssid, target_name, detail);
}

static int
node_radio_n_assoc(struct usteer_node *node)
{
	return node->radio_stats_valid ? node->radio_n_assoc : node->n_assoc;
}

static int
node_radio_load(struct usteer_node *node)
{
	return node->radio_stats_valid ? node->radio_load : node->load;
}

/* Role signal offset: explicit class offset, otherwise legacy edge offset. */
static int
class_signal_offset(struct usteer_node *node)
{
	if (!node)
		return 0;
	if (node->signal_offset_configured)
		return node->signal_offset;
	if (node->signal_offset)
		return node->signal_offset;
	if (node->role == AP_CLASS_DIRECTIONAL || node->role == AP_CLASS_EDGE)
		return config.edge_signal_offset;
	return 0;
}

static int
capacity_penalty(struct usteer_node *node)
{
	if (!config.ap_class_weighting)
		return 0;
	return node->use_pct * (int) config.ap_class_weighting / 100;
}

static int
candidate_rank(struct sta_info *si)
{
	int rank = policy_effective_signal(si->signal,
					   class_signal_offset(si->node));
	if (config.ap_class_weighting)
		rank -= capacity_penalty(si->node);
	return rank;
}

bool
usteer_policy_last_resort(struct usteer_node *node)
{
	if (!node)
		return false;
	return node->role == AP_CLASS_LAST_RESORT || node->fallback_only;
}

bool
usteer_policy_class_gated(struct sta_info *si)
{
	/* Protected roles (edge and last-resort) are never capacity/load
	 * victims and never forced off.  Signal steering is still allowed to
	 * use the polite paths, but forced kick is blocked by the core too.
	 */
	if (!si || !si->node)
		return true;
	if (si->node->protected_role || si->node->role == AP_CLASS_EDGE ||
	    si->node->role == AP_CLASS_LAST_RESORT)
		return true;
	return false;
}

int
usteer_snr_to_signal(struct usteer_node *node, int snr)
{
	int noise = -95;

	if (snr < 0)
		return snr;
	if (node && usteer_noise_valid(node->noise))
		noise = node->noise;
	return noise + snr;
}

static bool
node_below_max_assoc(struct usteer_node *node)
{
	return !node->max_assoc || node->n_assoc < node->max_assoc;
}

bool
usteer_policy_node_below_max_assoc(struct usteer_node *node)
{
	return node && node_below_max_assoc(node);
}

static bool
over_min_signal(struct usteer_node *node, int signal, int offset)
{
	int eff = policy_effective_signal(signal, offset);

	if (!policy_signal_valid(signal))
		return false;
	if (config.min_snr && eff < usteer_snr_to_signal(node, config.min_snr))
		return false;
	if (config.roam_trigger_snr &&
	    eff < usteer_snr_to_signal(node, config.roam_trigger_snr))
		return false;
	return true;
}

static bool
above_load_threshold(struct usteer_node *node)
{
	int n_assoc = node_radio_n_assoc(node);
	int load = node_radio_load(node);

	if (!config.load_balancing_threshold)
		return false;
	return n_assoc >= (int) config.load_kick_min_clients &&
	       load > (int) config.load_balancing_threshold;
}

static bool
below_assoc_threshold(struct usteer_node *node_cur, struct usteer_node *node_new)
{
	int n_assoc_cur = node_radio_n_assoc(node_cur);
	int n_assoc_new = node_radio_n_assoc(node_new);
	bool ref_5g = node_cur->freq > 4000;
	bool node_5g = node_new->freq > 4000;

	if (!config.load_balancing_threshold)
		return false;
	if (ref_5g && !node_5g)
		n_assoc_new += config.band_steering_threshold;
	else if (!ref_5g && node_5g)
		n_assoc_cur += config.band_steering_threshold;
	n_assoc_new += config.load_balancing_threshold;
	return n_assoc_new <= n_assoc_cur;
}

static bool
has_better_load(struct usteer_node *node_cur, struct usteer_node *node_new)
{
	return above_load_threshold(node_cur) && !above_load_threshold(node_new);
}

static bool
has_better_capacity(struct sta_info *si_cur, struct sta_info *si_new)
{
	struct usteer_node *node_cur = si_cur->node;
	struct usteer_node *node_new = si_new->node;
	int cur_eff, new_eff;

	if (!config.ap_class_weighting)
		return false;
	cur_eff = policy_effective_signal(si_cur->signal,
					  class_signal_offset(node_cur));
	new_eff = policy_effective_signal(si_new->signal,
					 class_signal_offset(node_new));
	return policy_capacity_candidate_ok(node_cur->use_pct,
					    node_new->use_pct,
					    config.capacity_hysteresis,
					    cur_eff, new_eff,
					    config.capacity_max_signal_loss);
}

static uint32_t
better_signal_strength(struct sta_info *si_cur, struct sta_info *si_new)
{
	struct usteer_node *node_cur = si_cur->node;
	struct usteer_node *node_new = si_new->node;
	const struct usteer_mac_override *ov;
	enum usteer_override_mode mode = USTEER_OVERRIDE_AUTO;
	int cur_eff, new_eff, required;
	bool current_is_2ghz = node_cur->freq < 4000;
	bool new_is_2ghz = node_new->freq < 4000;

	if (!policy_signal_valid(si_cur->signal) ||
	    !policy_signal_valid(si_new->signal))
		return 0;

	cur_eff = policy_effective_signal(si_cur->signal,
					  class_signal_offset(node_cur));
	new_eff = policy_effective_signal(si_new->signal,
					 class_signal_offset(node_new));

	if (si_cur->sta) {
		ov = usteer_override_for_mac(si_cur->sta->addr);
		if (ov)
			mode = ov->mode;
	}
	required = policy_required_signal_diff(config.signal_diff_threshold, mode);

	if (current_is_2ghz != new_is_2ghz) {
		int min_sig;
		if (config.ap_class_band_gating &&
		    new_eff - cur_eff <= required)
			return 0;
		min_sig = usteer_snr_to_signal(node_new,
						   config.band_steering_min_snr);
		if (!new_is_2ghz && new_eff >= min_sig) {
			if (mode == USTEER_OVERRIDE_STICKY) {
				if (new_eff - cur_eff <= required)
					return 0;
				return POLICY_REASON_SIGNAL;
			}
			if (!(si_cur->sta && si_cur->sta->seen_5ghz) && !new_is_2ghz)
				return 0;
			return POLICY_REASON_SIGNAL | POLICY_REASON_BAND;
		}
		if (!current_is_2ghz &&
		    cur_eff >= usteer_snr_to_signal(node_cur,
						    config.band_steering_min_snr))
			return 0;
	}

	if (!config.signal_diff_threshold)
		return 0;
	return (new_eff - cur_eff > required) ? POLICY_REASON_SIGNAL : 0;
}

/* Build candidate reasons and run the pure guards for one candidate. */
static unsigned int
candidate_reasons(struct sta_info *si_cur, struct sta_info *si_new,
		  uint32_t required_criteria, bool has_normal_destination,
		  enum policy_candidate_result *result)
{
	struct usteer_node *node_cur = si_cur->node;
	struct usteer_node *node_new = si_new->node;
	struct policy_candidate_input in;
	struct policy_role_flags cur_flags, new_flags;
	unsigned int reasons = 0, out = 0;

	cur_flags = policy_role_flags(node_cur->role);
	new_flags = policy_role_flags(node_new->role);

	if (result)
		*result = POLICY_CANDIDATE_OK;
	if (!policy_signal_valid(si_cur->signal) ||
	    !policy_signal_valid(si_new->signal))
		return 0;
	if (!node_below_max_assoc(node_new))
		return 0;
	if (!over_min_signal(node_new, si_new->signal,
			     class_signal_offset(node_new)))
		return 0;

	if (below_assoc_threshold(node_cur, node_new) &&
	    !below_assoc_threshold(node_new, node_cur))
		reasons |= POLICY_REASON_NUM_ASSOC;
	reasons |= better_signal_strength(si_cur, si_new);
	if (has_better_load(node_cur, node_new))
		reasons |= POLICY_REASON_LOAD;
	if (has_better_capacity(si_cur, si_new))
		reasons |= POLICY_REASON_LOAD;

	if (!reasons || !(reasons & required_criteria)) {
		if (result)
			*result = POLICY_CANDIDATE_OK;
		return 0;
	}

	memset(&in, 0, sizeof(in));
	in.cur_tier = node_cur->ap_tier;
	in.new_tier = node_new->ap_tier;
	in.cur_protected = node_cur->protected_role || cur_flags.protected_role;
	in.cur_fallback_only = node_cur->fallback_only || cur_flags.fallback_only;
	in.new_protected = node_new->protected_role || new_flags.protected_role;
	in.new_fallback_only = node_new->fallback_only || new_flags.fallback_only;
	in.cur_signal = si_cur->signal;
	in.new_signal = si_new->signal;
	in.cur_offset = class_signal_offset(node_cur);
	in.new_offset = class_signal_offset(node_new);
	in.signal_diff_threshold = config.signal_diff_threshold;
	in.last_resort_signal_diff = config.last_resort_signal_diff;
	in.coverage_floor = config.coverage_floor ?
		usteer_snr_to_signal(node_new, config.coverage_floor) : 0;
	in.last_resort_release_active =
		policy_last_resort_release_active(si_cur->last_resort_left,
						  current_time,
						  config.last_resort_release);
	in.has_normal_destination = has_normal_destination;
	in.reasons = reasons;

	if (result)
		*result = policy_candidate_check(&in, &out);
	else
		policy_candidate_check(&in, &out);
	return out;
}

static struct sta_info *
find_better_candidate(struct sta_info *si_ref, struct uevent *ev,
		      uint32_t required_criteria, uint64_t max_age)
{
	struct sta_info *si, *candidate = NULL;
	struct sta *sta = si_ref->sta;
	enum policy_candidate_result result;
	unsigned int reasons, out;
	bool has_normal = false;

	if (!sta || !policy_signal_valid(si_ref->signal))
		return NULL;

	/* First pass: does any normal destination qualify at all?  A
	 * last-resort radio may only be used when the answer is no. */
	list_for_each_entry(si, &sta->nodes, list) {
		if (si == si_ref || si->node == si_ref->node)
			continue;
		if (!policy_signal_valid(si->signal))
			continue;
		if (!si->seen || current_time - si->seen > config.seen_policy_timeout)
			continue;
		if (strcmp(si->node->ssid, si_ref->node->ssid))
			continue;
		if (usteer_policy_last_resort(si->node))
			continue;
		reasons = candidate_reasons(si_ref, si, required_criteria,
					    false, &result);
		if (result == POLICY_CANDIDATE_OK && reasons) {
			has_normal = true;
			break;
		}
	}

	list_for_each_entry(si, &sta->nodes, list) {
		if (si == si_ref || si->node == si_ref->node)
			continue;
		if (!policy_signal_valid(si->signal))
			continue;
		if (!si->seen || current_time - si->seen > config.seen_policy_timeout)
			continue;
		if (strcmp(si->node->ssid, si_ref->node->ssid))
			continue;
		if (max_age && current_time - si->seen > max_age)
			continue;

		out = candidate_reasons(si_ref, si, required_criteria,
					has_normal, &result);
		if (result != POLICY_CANDIDATE_OK || !out)
			continue;

		if (ev) {
			ev->si_other = si;
			ev->select_reasons = out;
		}
		if (!candidate || candidate_rank(si) > candidate_rank(candidate))
			candidate = si;
	}

	if (candidate && ev) {
		ev->si_other = candidate;
		ev->node_other = candidate->node;
		ev->select_reasons = candidate_reasons(si_ref, candidate,
						      required_criteria,
						      has_normal, NULL);
	}
	return candidate;
}

struct sta_info *
usteer_policy_find_better_candidate(struct sta_info *si, struct uevent *ev,
				    uint32_t criteria)
{
	if (!si || !si->sta)
		return NULL;
	return find_better_candidate(si, ev, criteria, 0);
}

bool
usteer_check_request(struct sta_info *si, enum usteer_event_type type)
{
	struct uevent ev = { .si_cur = si };
	int min_signal;
	bool ret = true;
	const char *why = NULL;

	if (!si || !si->node || !si->sta || type >= __EVENT_TYPE_MAX)
		return true;
	if (config.monitor_only)
		goto out;
	if (!usteer_steering_allowed_for_sta(si, &why))
		goto out;
	if (usteer_policy_client_cooldown_active(si))
		goto out;

	if (type == EVENT_TYPE_PROBE && !config.probe_steering)
		goto out;
	if (type == EVENT_TYPE_AUTH)
		goto out;

	if (type == EVENT_TYPE_ASSOC) {
		if (usteer_signal_valid(si->signal) && config.min_snr &&
		    si->signal < usteer_snr_to_signal(si->node, config.min_snr)) {
			ev.reason = UEV_REASON_LOW_SIGNAL;
			ev.threshold.cur = si->signal;
			ev.threshold.ref =
				usteer_snr_to_signal(si->node, config.min_snr);
			ret = false;
			goto out;
		}
		if (!config.assoc_steering)
			goto out;
	}

	if (config.min_connect_snr) {
		min_signal = usteer_snr_to_signal(si->node,
						  config.min_connect_snr);
		if (usteer_signal_valid(si->signal) &&
		    si->signal < min_signal) {
			ev.reason = UEV_REASON_LOW_SIGNAL;
			ev.threshold.cur = si->signal;
			ev.threshold.ref = min_signal;
			ret = false;
			goto out;
		}
	}

	if (config.initial_connect_delay &&
	    si->created && current_time - si->created <
	    config.initial_connect_delay) {
		ev.reason = UEV_REASON_CONNECT_DELAY;
		ev.threshold.cur = current_time - si->created;
		ev.threshold.ref = config.initial_connect_delay;
		ret = false;
		goto out;
	}

	if (!find_better_candidate(si, &ev, POLICY_REASON_NUM_ASSOC |
				   POLICY_REASON_SIGNAL | POLICY_REASON_BAND |
				   POLICY_REASON_LOAD, 0))
		goto out;

	ev.reason = UEV_REASON_BETTER_CANDIDATE;
	ev.node_cur = si->node;
	ev.node_other = ev.si_other ? ev.si_other->node : NULL;
	ret = false;

out:
	switch (type) {
	case EVENT_TYPE_PROBE:
		ev.type = ret ? UEV_PROBE_REQ_ACCEPT : UEV_PROBE_REQ_DENY;
		break;
	case EVENT_TYPE_ASSOC:
		ev.type = ret ? UEV_ASSOC_REQ_ACCEPT : UEV_ASSOC_REQ_DENY;
		break;
	case EVENT_TYPE_AUTH:
		ev.type = ret ? UEV_AUTH_REQ_ACCEPT : UEV_AUTH_REQ_DENY;
		break;
	default:
		break;
	}
	if (!ret)
		policy_log_mac(si, "info", "admission_reject",
			       event_select_name(ev.select_reasons),
			       ev.si_other ? ev.si_other->node : NULL,
			       "request blocked by admission policy");
	usteer_event(&ev);
	return ret;
}

static struct uloop_timeout beacon_requests_timeout;

void
usteer_policy_trigger_client_scan(struct sta_info *si)
{
	struct usteer_beacon_request *request, *tmp;
	struct usteer_beacon_request full_scan;
	struct usteer_local_node *ln;
	struct usteer_node *node;
	enum usteer_beacon_measurement_mode mode;
	const char *why = NULL;
	LIST_HEAD(requests);

	if (!si || !si->sta || !si->node)
		return;
	if (!usteer_steering_allowed_for_sta(si, &why)) {
		policy_log_mac(si, "info", "skip", "beacon_scan", NULL,
			       why ? why : "steering_disabled");
		return;
	}
	if (!usteer_sta_supports_beacon_measurement_mode(si,
							 BEACON_MEASUREMENT_ACTIVE) &&
	    !usteer_sta_supports_beacon_measurement_mode(si,
							 BEACON_MEASUREMENT_TABLE)) {
		policy_log_mac(si, "info", "skip", "beacon_scan", NULL,
			       "client_lacks_beacon_measurement");
		return;
	}
	if (si->sta->beacon_request_time &&
	    si->sta->beacon_request_time > current_time) {
		policy_log_mac(si, "debug", "skip", "beacon_scan", NULL,
			       "beacon_request_already_scheduled");
		return;
	}
	if (usteer_sta_supports_beacon_measurement_mode(si,
							BEACON_MEASUREMENT_ACTIVE))
		mode = BEACON_MEASUREMENT_ACTIVE;
	else
		mode = BEACON_MEASUREMENT_TABLE;

	usteer_update_time();
	if (!config.roam_beacon_req_interval) {
		ln = container_of(si->node, struct usteer_local_node, node);
		si->scan_band = !si->scan_band;
		memset(&full_scan, 0, sizeof(full_scan));
		full_scan.obj_id = ln->obj_id;
		snprintf(full_scan.ssid, sizeof(full_scan.ssid), "%s",
			 si->node->ssid);
		full_scan.channel = 0;
		full_scan.op_class = si->scan_band ? 1 : 12;
		full_scan.mode = mode;
		si->sta->beacon_request_time = current_time +
			(config.roam_beacon_req_interval ?: 1000);
		usteer_ubus_beacon_request(si->sta, &full_scan);
		policy_log_mac(si, "info", "beacon_scan", "signal",
			       NULL, "full scan requested");
		return;
	}

	for_each_local_node(node) {
		if (strcmp(node->ssid, si->node->ssid))
			continue;
		if (!node->channel || !node->op_class)
			continue;
		request = calloc(1, sizeof(*request));
		if (!request)
			continue;
		request->obj_id = container_of(node, struct usteer_local_node,
					       node)->obj_id;
		snprintf(request->ssid, sizeof(request->ssid), "%s", node->ssid);
		request->channel = node->channel;
		request->op_class = node->op_class;
		request->mode = mode;
		list_add_tail(&request->list, &requests);
	}
	list_for_each_entry_safe(request, tmp, &requests, list)
		list_move_tail(&request->list, &si->sta->beacon_requests);

	if (!list_empty(&si->sta->beacon_requests)) {
		si->sta->beacon_request_time = current_time;
		uloop_timeout_set(&beacon_requests_timeout, 1000);
		policy_log_mac(si, "info", "beacon_scan", "signal", NULL,
			       "scan requested");
	}
}

void
usteer_policy_sta_cleanup(struct sta *sta)
{
	struct usteer_beacon_request *request, *tmp;

	if (!sta)
		return;
	list_for_each_entry_safe(request, tmp, &sta->beacon_requests, list) {
		list_del(&request->list);
		free(request);
	}
	sta->beacon_request_time = 0;
}

static void
usteer_policy_process_beacon_requests(struct uloop_timeout *t)
{
	struct sta *sta;
	struct usteer_beacon_request *request;
	char sta_mac[18];

	(void)t;
	usteer_update_time();
	avl_for_each_element(&stations, sta, avl) {
		const struct usteer_mac_override *ov =
			usteer_override_for_mac(sta->addr);
		bool blocked = config.monitor_only ||
			(ov && ov->mode == USTEER_OVERRIDE_NEVER);

		while (!list_empty(&sta->beacon_requests) &&
		       (!sta->beacon_request_time ||
			sta->beacon_request_time <= current_time)) {
			request = list_first_entry(&sta->beacon_requests,
						   struct usteer_beacon_request,
						   list);
			list_del(&request->list);
			if (!blocked)
				usteer_ubus_beacon_request(sta, request);
			else {
				usteer_mac_format(sta->addr, sta_mac);
				usteer_event_ring_add(current_time, "info", "skip",
						      "beacon_scan", sta_mac, "", "", "",
						      config.monitor_only ?
						      "monitor_only" : "override_never");
			}
			free(request);
		}
		if (list_empty(&sta->beacon_requests))
			sta->beacon_request_time = 0;
		else if (config.roam_beacon_req_interval)
			sta->beacon_request_time = current_time +
				config.roam_beacon_req_interval;
	}
	uloop_timeout_set(t, 1000);
}

static struct uloop_timeout beacon_requests_timeout = {
	.cb = usteer_policy_process_beacon_requests,
};

static const struct usteer_mac_override *
override_for_sta(struct sta_info *si)
{
	if (!si || !si->sta)
		return NULL;
	return usteer_override_for_mac(si->sta->addr);
}

static void
fill_action_ctx(struct policy_action_ctx *ctx, struct sta_info *si,
		enum policy_steer_reason reason, bool severe, bool verified,
		bool gentler_exhausted, bool allow_imminent, int aggressiveness)
{
	const struct usteer_mac_override *ov = override_for_sta(si);

	memset(ctx, 0, sizeof(*ctx));
	ctx->monitor_only = config.monitor_only;
	ctx->override_mode = ov ? ov->mode : USTEER_OVERRIDE_AUTO;
	ctx->preferred_method = ov ? ov->preferred_method :
		USTEER_METHOD_ANY;
	ctx->forbidden_method = ov ? ov->forbidden_method :
		USTEER_FORBID_NONE;
	ctx->aggressiveness = aggressiveness;
	ctx->bss_tm_capable = si && si->bss_transition;
	ctx->rrm_beacon_capable = si &&
		(usteer_sta_supports_beacon_measurement_mode(si,
				BEACON_MEASUREMENT_ACTIVE) ||
		 usteer_sta_supports_beacon_measurement_mode(si,
				BEACON_MEASUREMENT_TABLE) ||
		 usteer_sta_supports_beacon_measurement_mode(si,
				BEACON_MEASUREMENT_PASSIVE));
	ctx->admission_available = false;
	ctx->admission_steering_enabled = config.assoc_steering ||
		config.probe_steering;
	ctx->scan_step_available = ctx->rrm_beacon_capable && !gentler_exhausted;
	ctx->allow_imminent = allow_imminent;
	ctx->steer_reason = reason;
	ctx->severely_degraded = severe;
	ctx->verified_better_candidate = verified;
	{
		bool bss_tm_possible = ctx->bss_tm_capable &&
			ctx->aggressiveness >= 1 &&
			ctx->forbidden_method != USTEER_FORBID_BSS_TM;

		ctx->gentler_exhausted_or_unsupported = gentler_exhausted ||
			(!bss_tm_possible && !ctx->scan_step_available);
	}
	ctx->cooldown_expired = !usteer_policy_client_cooldown_active(si);
	if (ctx->cooldown_expired && si && si->kick_time) {
		uint64_t cooldown = config.steer_reject_timeout ?
			config.steer_reject_timeout : 5000;

		usteer_update_time();
		if (current_time < si->kick_time ||
		    current_time - si->kick_time < cooldown)
			ctx->cooldown_expired = false;
	}
	ctx->current_protected = si && si->node &&
		(si->node->protected_role ||
		 si->node->role == AP_CLASS_EDGE ||
		 si->node->role == AP_CLASS_LAST_RESORT);

	/* A station that keeps rejecting BSS-TM transitions should not be
	 * spammed forever; after repeated failures the gentler action is
	 * considered exhausted for this station. */
	if (ov && ov->mode == USTEER_OVERRIDE_NEVER)
		ctx->override_mode = USTEER_OVERRIDE_NEVER;
	if (si && (si->steer_failures >= 2 ||
		   si->steer_ignored >= 2) &&
	    ctx->bss_tm_capable && reason == POLICY_STEER_SIGNAL_DEGRADED) {
		ctx->gentler_exhausted_or_unsupported = true;
		ctx->bss_tm_capable = false;
		ctx->scan_step_available = false;
		if (ctx->aggressiveness >= 4 && ctx->severely_degraded &&
		    ctx->verified_better_candidate &&
		    ctx->forbidden_method != USTEER_FORBID_KICK &&
		    ctx->cooldown_expired)
			/* let core decide forced disconnect */;
	}
	/* Only an explicitly aggressive level allows imminent BSS-TM. */
	if (ctx->aggressiveness < 2)
		ctx->allow_imminent = false;
}

bool
usteer_policy_client_cooldown_active(struct sta_info *si)
{
	if (!si || !si->steer_cooldown_until)
		return false;
	usteer_update_time();
	return current_time < si->steer_cooldown_until;
}

void
usteer_policy_reset_outcomes(struct sta_info *si)
{
	if (!si)
		return;
	si->last_steer_attempt = 0;
	si->last_steer_outcome = 0;
	si->steer_cooldown_until = 0;
	si->steer_attempts = 0;
	si->steer_failures = 0;
	si->steer_ignored = 0;
	si->last_action = POLICY_ACTION_NONE;
	si->last_steer_reason[0] = '\0';
	si->last_steer_outcome_str[0] = '\0';
}

void
usteer_policy_record_outcome(struct sta_info *si, enum policy_action action,
			     const char *outcome, bool success)
{
	uint64_t cooldown;

	if (!si)
		return;
	usteer_update_time();
	si->last_action = action;
	si->last_steer_outcome = current_time;
	snprintf(si->last_steer_outcome_str,
		 sizeof(si->last_steer_outcome_str), "%s",
		 outcome ?: (success ? "success" : "failed"));
	if (success) {
		si->steer_failures = 0;
		si->steer_cooldown_until = 0;
	} else {
		si->steer_failures++;
		if (outcome && !strcmp(outcome, "ignored"))
			si->steer_ignored++;
		cooldown = config.steer_reject_timeout ?
			config.steer_reject_timeout : 5000;
		if (outcome && !strcmp(outcome, "ignored")) {
			cooldown *= 1 + si->steer_ignored;
			if (cooldown > 300000)
				cooldown = 300000;
			if (cooldown < 10000)
				cooldown = 10000;
		}
		si->steer_cooldown_until = current_time + cooldown;
	}
	policy_log_mac(si, success ? "info" : "warning",
		       policy_action_name(action), si->last_steer_reason,
		       NULL,
		       si->last_steer_outcome_str);
}

static uint32_t
target_reasons_mask(enum policy_steer_reason reason)
{
	switch (reason) {
	case POLICY_STEER_BAND_PREFERENCE:
		return POLICY_REASON_BAND | POLICY_REASON_SIGNAL;
	case POLICY_STEER_CAPACITY_LOAD:
		return POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC;
	default:
		return POLICY_REASON_SIGNAL | POLICY_REASON_BAND;
	}
}

static bool
policy_target_guard(struct sta_info *si, struct usteer_node *target,
		    enum policy_steer_reason reason, char *why, size_t why_len)
{
	struct usteer_node *cur;
	struct sta_info *si_target;
	struct policy_role_flags cur_flags, new_flags;
	int cur_eff, new_eff, required;
	bool has_measurement = false;
	bool has_normal = false;
	struct sta_info *other;

	if (!si || !si->node || !target || target == si->node) {
		snprintf(why, why_len, "invalid_or_same_target");
		return false;
	}
	cur = si->node;
	cur_flags = policy_role_flags(cur->role);
	new_flags = policy_role_flags(target->role);
	if (usteer_policy_last_resort(target) &&
	    reason != POLICY_STEER_SIGNAL_DEGRADED) {
		snprintf(why, why_len, "fallback_only_destination");
		return false;
	}
	if (reason == POLICY_STEER_CAPACITY_LOAD &&
	    (cur->protected_role || cur->fallback_only ||
	     cur_flags.protected_role || cur_flags.fallback_only)) {
		snprintf(why, why_len, "protected_source_role");
		return false;
	}
	if (reason == POLICY_STEER_BAND_PREFERENCE &&
	    (cur->protected_role || cur->fallback_only ||
	     cur_flags.protected_role || cur_flags.fallback_only)) {
		snprintf(why, why_len, "protected_source_role");
		return false;
	}

	si_target = usteer_sta_info_get(si->sta, target, NULL);
	if (si_target && policy_signal_valid(si_target->signal)) {
		has_measurement = true;
		if (current_time - si_target->seen > config.seen_policy_timeout) {
			snprintf(why, why_len, "stale_target_measurement");
			return false;
		}
	}

	if (usteer_policy_last_resort(target)) {
		if (policy_last_resort_release_active(si->last_resort_left,
						      current_time,
						      config.last_resort_release)) {
			snprintf(why, why_len, "last_resort_release_hold");
			return false;
		}
		list_for_each_entry(other, &si->sta->nodes, list) {
			unsigned int other_reasons;
			enum policy_candidate_result other_result;

			if (other == si || other->node == cur ||
			    other->node == target)
				continue;
			if (usteer_policy_last_resort(other->node))
				continue;
			if (!policy_signal_valid(other->signal) ||
			    !other->seen ||
			    current_time - other->seen >
			    config.seen_policy_timeout)
				continue;
			if (strcmp(other->node->ssid, target->ssid))
				continue;
			other_reasons = candidate_reasons(si, other,
							  target_reasons_mask(reason),
							  false, &other_result);
			if (other_result == POLICY_CANDIDATE_OK &&
			    other_reasons) {
				has_normal = true;
				break;
			}
		}
		if (has_normal) {
			snprintf(why, why_len, "better_normal_destination");
			return false;
		}
		/* Last resort requires a measured signal margin and must be
		 * a signal driven decision (never load/capacity). */
		required = config.last_resort_signal_diff > 0 ?
			config.last_resort_signal_diff :
			config.signal_diff_threshold;
		if (!has_measurement) {
			snprintf(why, why_len, "fallback_no_measurement");
			return false;
		}
		cur_eff = policy_effective_signal(si->signal,
						  class_signal_offset(cur));
		new_eff = policy_effective_signal(si_target->signal,
						  class_signal_offset(target));
		if (new_eff - cur_eff < required) {
			snprintf(why, why_len, "last_resort_margin");
			return false;
		}
	} else if (target->ap_tier > 0 && cur->ap_tier > target->ap_tier) {
		/* Absolute tier guard: higher tier numbers are preferred.  Moving
		 * to a lower tier requires the normal signal advantage margin;
		 * capacity/load and band preference alone never override it. */
		if (reason == POLICY_STEER_CAPACITY_LOAD) {
			snprintf(why, why_len, "tier_guard_capacity");
			return false;
		}
		required = policy_required_signal_diff(config.signal_diff_threshold,
			(override_for_sta(si) ? override_for_sta(si)->mode :
			 USTEER_OVERRIDE_AUTO));
		if (!has_measurement) {
			snprintf(why, why_len, "tier_guard_no_measurement");
			return false;
		}
		cur_eff = policy_effective_signal(si->signal,
						  class_signal_offset(cur));
		new_eff = policy_effective_signal(si_target->signal,
						  class_signal_offset(target));
		if (new_eff - cur_eff <= required) {
			snprintf(why, why_len, "tier_guard_signal_margin");
			return false;
		}
	}

	if (config.coverage_floor && has_measurement) {
		int floor = usteer_snr_to_signal(target, config.coverage_floor);
		int new_eff = policy_effective_signal(si_target->signal,
						      class_signal_offset(target));
		if (new_eff < floor) {
			snprintf(why, why_len, "coverage_floor");
			return false;
		}
	}
	if (!node_below_max_assoc(target)) {
		snprintf(why, why_len, "destination_full");
		return false;
	}
	(void)new_flags;
	return true;
}

bool
usteer_policy_try_steer(struct sta_info *si, struct usteer_node *target,
			enum policy_steer_reason reason, bool severe,
			bool gentler_exhausted, bool allow_imminent)
{
	struct policy_action_ctx ctx;
	enum policy_action action;
	const char *skip = NULL;
	char why[96] = "";
	char detail[160];
	const char *why_disabled = NULL;
	int aggressiveness;
	uint32_t validity_period;
	uint64_t now;

	if (!si || !si->sta || !si->node) {
		policy_log_mac(si, "warning", "skip",
			       steer_reason_name(reason), target,
			       "invalid_station");
		return false;
	}
	if (!target || target == si->node) {
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target,
			       "invalid_or_same_target");
		return false;
	}
	if (!usteer_steering_allowed_for_sta(si, &why_disabled)) {
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target,
			       why_disabled ?: "steering_disabled");
		return false;
	}
	aggressiveness = usteer_effective_aggressiveness(si->sta->addr);
	if (!aggressiveness) {
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target,
			       "aggressiveness_zero");
		return false;
	}
	usteer_update_time();
	now = current_time;
	if (si->kick_time) {
		uint64_t kick_cooldown = config.steer_reject_timeout ?
			config.steer_reject_timeout : 5000;

		if (now < si->kick_time ||
		    now - si->kick_time < kick_cooldown) {
			policy_log_mac(si, "info", "skip",
				       steer_reason_name(reason), target,
				       "kick_cooldown");
			return false;
		}
	}
	if (!policy_target_guard(si, target, reason, why, sizeof(why))) {
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target, why);
		return false;
	}

	fill_action_ctx(&ctx, si, reason, severe,
			reason == POLICY_STEER_SIGNAL_DEGRADED,
			gentler_exhausted,
			allow_imminent, aggressiveness);
	if (ctx.override_mode == USTEER_OVERRIDE_STICKY &&
	    reason != POLICY_STEER_SIGNAL_DEGRADED) {
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target,
			       "sticky_retain_current");
		return false;
	}
	action = policy_select_action(&ctx, &skip);
	if (action == POLICY_ACTION_NONE) {
		snprintf(detail, sizeof(detail), "%s", skip ?: "no_action");
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target, detail);
		return false;
	}

	usteer_update_time();
	now = current_time;
	if (si->node->fallback_only || si->node->role == AP_CLASS_LAST_RESORT)
		si->last_resort_left = now;
	si->last_steer_attempt = now;
	si->steer_attempts++;
	si->last_action = action;
	snprintf(si->last_steer_reason, sizeof(si->last_steer_reason), "%s",
		 steer_reason_name(reason));

	switch (action) {
	case POLICY_ACTION_BEACON_SCAN:
		si->roam_scan_start = now;
		usteer_policy_trigger_client_scan(si);
		policy_log_mac(si, "info", "beacon_scan",
			       steer_reason_name(reason), target,
			       "capability-aware scan step");
		return true;

	case POLICY_ACTION_BSS_TM_POLITE:
	case POLICY_ACTION_BSS_TM_IMMINENT: {
		bool imminent = action == POLICY_ACTION_BSS_TM_IMMINENT;
		uint32_t disassoc_timer = 0;
		int interval;

		interval = usteer_local_node_get_beacon_interval(
			container_of(si->node, struct usteer_local_node, node));
		if (interval <= 0)
			interval = 100;
		validity_period = 10000 / interval;
		if (!validity_period)
			validity_period = 1;
		if (imminent && config.roam_kick_delay) {
			uint64_t deadline = now + config.roam_kick_delay;
			disassoc_timer = (deadline - now) / interval;
			si->roam_transition_start = now;
		}
		si->roam_transition_request_validity_end = now + 10000;
		if (usteer_ubus_bss_transition_request(si, 0, imminent,
						       disassoc_timer, true,
						       validity_period,
						       target) != 0) {
			usteer_policy_record_outcome(si, action, "request_failed",
						     false);
			policy_log_mac(si, "warning", "bss_tm_failed",
				       steer_reason_name(reason), target,
				       "ubus request failed");
			return false;
		}
		si->last_steer_outcome = now;
		snprintf(si->last_steer_outcome_str,
			 sizeof(si->last_steer_outcome_str), "sent");
		snprintf(detail, sizeof(detail), "%s%s",
			 imminent ? "imminent " : "",
			 why[0] ? why : "capability-aware BSS-TM");
		policy_log_mac(si, imminent ? "notice" : "info",
			       policy_action_name(action),
			       steer_reason_name(reason), target, detail);
		return true;
	}

	case POLICY_ACTION_ADMISSION_REJECT:
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target,
			       "admission_action_not_applicable_to_connected_sta");
		return false;

	case POLICY_ACTION_FORCED_DISCONNECT:
		if (!policy_force_disconnect_allowed(&ctx, &skip)) {
			snprintf(detail, sizeof(detail), "%s",
				 skip ?: "forced_disconnect_guard");
			policy_log_mac(si, "info", "skip",
				       steer_reason_name(reason), target, detail);
			return false;
		}
		if (config.monitor_only || !usteer_steering_allowed_for_sta(si, NULL))
			return false;
		snprintf(detail, sizeof(detail),
			 "%s; severe=%d verified=%d aggressiveness=%d",
			 steer_reason_name(reason), severe, 1, aggressiveness);
		si->kick_time = now;
		si->roam_transition_start = 0;
		usteer_ubus_kick_client(si, reason == POLICY_STEER_SIGNAL_DEGRADED ?
					KICK_REASON_BSS_TRANSITION :
					KICK_REASON_UNSPECIFIED);
		usteer_policy_record_outcome(si, action, "forced", false);
		policy_log_mac(si, "warning", "forced_disconnect",
			       steer_reason_name(reason), target, detail);
		return true;

	default:
		policy_log_mac(si, "info", "skip",
			       steer_reason_name(reason), target,
			       "unknown_action");
		return false;
	}
}

bool
usteer_policy_can_perform_roam(struct sta_info *si)
{
	uint64_t now;

	if (!si || !si->sta || !si->node)
		return false;
	if (si->connected != STA_CONNECTED)
		return false;
	if (!policy_signal_valid(si->signal))
		return false;
	if (!usteer_steering_allowed_for_sta(si, NULL))
		return false;
	if (!usteer_effective_aggressiveness(si->sta->addr))
		return false;
	usteer_update_time();
	now = current_time;
	if (si->kick_time) {
		uint64_t kick_cooldown = config.steer_reject_timeout ?
			config.steer_reject_timeout : 5000;

		if (now < si->kick_time ||
		    now - si->kick_time < kick_cooldown)
			return false;
	}
	if (usteer_policy_client_cooldown_active(si))
		return false;
	if (current_time < si->roam_transition_request_validity_end)
		return false;
	if (si->bss_transition_response.timestamp) {
		if (si->bss_transition_response.status_code &&
		    now - si->bss_transition_response.timestamp <
		    config.steer_reject_timeout)
			return false;
		if (!si->bss_transition_response.status_code &&
		    now - si->bss_transition_response.timestamp <
		    config.roam_kick_delay)
			return false;
	}
	if (si->roam_kick && now - si->roam_kick < config.roam_trigger_interval)
		return false;
	if (si->connected_since &&
	    now - si->connected_since < config.roam_trigger_interval)
		return false;
	return true;
}

bool
usteer_policy_can_kick(struct sta_info *si)
{
	if (!usteer_policy_can_perform_roam(si))
		return false;
	if (usteer_policy_class_gated(si))
		return false;
	return true;
}

static bool
usteer_local_node_roam_sm_active(struct sta_info *si, int min_signal)
{
	if (!usteer_policy_can_perform_roam(si))
		return false;
	if (si->signal >= min_signal)
		return false;
	return true;
}

static void
usteer_roam_set_state(struct sta_info *si, enum roam_trigger_state state,
		      struct uevent *ev)
{
	if (si->roam_state == state && state == ROAM_TRIGGER_IDLE) {
		si->roam_tries = 0;
		return;
	}
	usteer_update_time();
	si->roam_event = current_time;
	if (si->roam_state == state)
		si->roam_tries++;
	else
		si->roam_tries = 0;
	si->roam_state = state;
	if (ev)
		usteer_event(ev);
}

static bool
usteer_roam_sm_found_better_node(struct sta_info *si, struct uevent *ev,
				 enum roam_trigger_state next_state)
{
	uint64_t max_age = 2 * config.roam_scan_interval;
	struct sta_info *candidate;

	if (max_age > current_time - si->roam_scan_start)
		max_age = current_time - si->roam_scan_start;
	candidate = find_better_candidate(si, ev, POLICY_REASON_SIGNAL,
					  max_age);
	if (candidate)
		usteer_roam_set_state(si, next_state, ev);
	return candidate != NULL;
}

static void
usteer_local_node_roam_check(struct usteer_local_node *ln, struct uevent *ev)
{
	struct sta_info *si;
	int min_signal;

	if (!config.roam_scan_snr && !config.roam_trigger_snr)
		return;
	min_signal = config.roam_scan_snr ? config.roam_scan_snr :
		config.roam_trigger_snr;
	usteer_update_time();
	min_signal = usteer_snr_to_signal(&ln->node, min_signal);

	if (config.monitor_only)
		return;

	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		if (!usteer_local_node_roam_sm_active(si, min_signal)) {
			if (si->roam_state != ROAM_TRIGGER_IDLE &&
			    si->roam_transition_start == 0)
				usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, ev);
			continue;
		}
		switch (si->roam_state) {
		case ROAM_TRIGGER_SCAN:
			if (!si->roam_tries)
				si->roam_scan_start = current_time;
			if (usteer_roam_sm_found_better_node(si, ev,
					ROAM_TRIGGER_SCAN_DONE))
				break;
			if (current_time - si->roam_event <
			    config.roam_scan_interval)
				break;
			if (config.roam_scan_tries &&
			    si->roam_tries >= config.roam_scan_tries) {
				if (!config.roam_scan_timeout) {
					usteer_roam_set_state(si,
						ROAM_TRIGGER_SCAN_DONE, ev);
				} else {
					si->roam_scan_timeout_start =
						current_time;
					usteer_roam_set_state(si,
						ROAM_TRIGGER_IDLE, ev);
				}
				break;
			}
			usteer_policy_trigger_client_scan(si);
			usteer_roam_set_state(si, ROAM_TRIGGER_SCAN, ev);
			break;
		case ROAM_TRIGGER_IDLE:
			if (config.roam_scan_timeout &&
			    si->roam_scan_timeout_start &&
			    current_time < si->roam_scan_timeout_start +
			    config.roam_scan_timeout)
				break;
			si->roam_scan_start = current_time;
			usteer_roam_set_state(si, ROAM_TRIGGER_SCAN, ev);
			break;
		case ROAM_TRIGGER_SCAN_DONE: {
			struct sta_info *candidate;
			bool severe;
			if (si->roam_transition_start &&
			    current_time - si->roam_transition_start >
			    config.roam_kick_delay) {
				si->roam_transition_start = 0;
				usteer_roam_set_state(si,
					ROAM_TRIGGER_IDLE, ev);
				break;
			}
			if (!usteer_roam_sm_found_better_node(si, ev,
					ROAM_TRIGGER_SCAN_DONE)) {
				usteer_roam_set_state(si,
					ROAM_TRIGGER_IDLE, ev);
				break;
			}
			candidate = ev->si_other;
			if (!candidate)
				break;
			severe = config.roam_trigger_snr &&
				 si->signal < usteer_snr_to_signal(
					 si->node, config.roam_trigger_snr);
			usteer_policy_try_steer(si, candidate->node,
				POLICY_STEER_SIGNAL_DEGRADED, severe,
				si->steer_failures > 0 ||
				(config.roam_scan_tries &&
				 si->roam_tries >= config.roam_scan_tries),
				true);
			if (si->roam_transition_start == 0)
				usteer_roam_set_state(si,
					ROAM_TRIGGER_IDLE, ev);
			break;
		}
		}
	}
}

static void
usteer_local_node_pull_back_sweep(struct usteer_local_node *ln,
				  struct uevent *ev)
{
	struct sta_info *si;
	struct sta_info *best;
	if (!config.ap_class_weighting)
		return;
	(void)ev;
	/* The node itself may be protected: never pull clients off edge or
	 * last-resort roles even if they carry a weight. */
	if (ln->node.protected_role || ln->node.role == AP_CLASS_EDGE ||
	    ln->node.role == AP_CLASS_LAST_RESORT)
		return;

	usteer_update_time();
	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		bool overloaded = ln->node.capacity_weight > 0 &&
			ln->node.use_pct >=
				100 + (int)config.capacity_hysteresis &&
			!usteer_policy_class_gated(si);

		if (!overloaded || !usteer_policy_can_kick(si)) {
			si->pull_back.active = false;
			continue;
		}
		if (!si->pull_back.active) {
			si->pull_back.active = true;
			si->pull_back.last = current_time;
			si->pull_back.next = current_time +
				config.pull_back_interval;
			continue;
		}
		if (!policy_sustained_overload(true, si->pull_back.last,
					       current_time,
					       config.pull_back_interval))
			continue;
		si->pull_back.active = false;
		si->pull_back.next = current_time + config.pull_back_interval;
		best = find_better_candidate(si, NULL, POLICY_REASON_LOAD, 0);
		if (!best) {
			policy_log_mac(si, "info", "skip", "capacity_load",
				       NULL, "pull_back_no_candidate");
			continue;
		}
		if (config.coverage_floor) {
			/* coverage floor for target is checked in try_steer */
		}
		if (current_time - best->seen > config.seen_policy_timeout)
			usteer_policy_trigger_client_scan(si);
		usteer_policy_try_steer(si, best->node,
					POLICY_STEER_CAPACITY_LOAD, false,
					false, false);
	}
}

static void
usteer_local_node_snr_kick(struct usteer_local_node *ln)
{
	unsigned int min_count = config.local_sta_update ?
		DIV_ROUND_UP(config.min_snr_kick_delay,
			     config.local_sta_update) : 0;
	struct uevent ev = { .node_local = &ln->node };
	struct sta_info *si;
	int min_signal;

	if (!config.min_snr || config.monitor_only)
		return;
	min_signal = usteer_snr_to_signal(&ln->node, config.min_snr);
	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		if (si->connected != STA_CONNECTED)
			continue;
		if (!policy_signal_valid(si->signal)) {
			si->below_min_snr = 0;
			continue;
		}
		if (si->signal >= min_signal) {
			si->below_min_snr = 0;
			continue;
		}
		si->below_min_snr++;
		if (si->below_min_snr <= min_count)
			continue;
		ev.type = UEV_SIGNAL_KICK;
		ev.si_cur = si;
		ev.threshold.cur = si->signal;
		ev.threshold.ref = min_signal;
		ev.count = si->kick_count;
		usteer_event(&ev);
		if (!usteer_policy_can_kick(si))
			continue;
		struct sta_info *candidate = find_better_candidate(si, NULL,
						POLICY_REASON_SIGNAL, 0);
		if (!candidate) {
			policy_log_mac(si, "info", "skip", "signal_degraded",
				       NULL, "no_verified_candidate");
			continue;
		}
		usteer_policy_try_steer(si, candidate->node,
					POLICY_STEER_SIGNAL_DEGRADED, true,
					si->steer_failures >= 2 ||
					si->steer_ignored >= 2, true);
		si->below_min_snr = 0;
		return;
	}
}

static void
usteer_local_node_load_kick(struct usteer_local_node *ln)
{
	unsigned int min_count = config.local_sta_update ?
		DIV_ROUND_UP(config.load_kick_delay, config.local_sta_update) : 0;
	struct usteer_node *node = &ln->node;
	struct sta_info *best = NULL, *si;
	int load = node_radio_load(node);
	int n_assoc = node_radio_n_assoc(node);

	if (!config.load_kick_enabled || !config.load_kick_threshold ||
	    !config.load_kick_delay || config.monitor_only)
		return;
	if (load < (int) config.load_kick_threshold) {
		ln->load_thr_count = 0;
		return;
	}
	if (++ln->load_thr_count <= (int)min_count)
		return;
	ln->load_thr_count = 0;
	if (n_assoc < (int) config.load_kick_min_clients)
		return;
	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		if (si->connected != STA_CONNECTED)
			continue;
		if (!policy_signal_valid(si->signal))
			continue;
		if (usteer_policy_class_gated(si))
			continue;
		if (!usteer_policy_can_kick(si))
			continue;
		best = find_better_candidate(si, NULL, POLICY_REASON_LOAD, 0);
		if (!best)
			continue;
		/* No forced load kick: only capability aware steering. */
		usteer_policy_try_steer(si, best->node,
					POLICY_STEER_CAPACITY_LOAD, false,
					false, false);
		break;
	}
	(void)node;
}

void
usteer_local_node_kick(struct usteer_local_node *ln)
{
	struct uevent ev = { .node_local = &ln->node };

	if (!ln || config.monitor_only)
		return;
	usteer_update_time();
	usteer_local_node_pull_back_sweep(ln, &ev);
	usteer_local_node_snr_kick(ln);
	usteer_local_node_load_kick(ln);
	usteer_local_node_roam_check(ln, &ev);
	/* Return stations that were reported on an overloaded radio after a
	 * last-resort release hold expiry via the normal sweep above. */
}
