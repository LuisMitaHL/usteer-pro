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

#include <limits.h>
#include "usteer.h"
#include "node.h"
#include "event.h"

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

static uint32_t
better_signal_strength(struct sta_info *si_cur, struct sta_info *si_new)
{
	struct usteer_node *node_cur = si_cur->node;
	struct usteer_node *node_new = si_new->node;
	bool current_is_2ghz = node_cur->freq < 4000;
	bool new_is_2ghz = node_new->freq < 4000;
	bool is_better;

	if (!usteer_signal_valid(si_cur->signal) ||
	    !usteer_signal_valid(si_new->signal))
		return 0;

	is_better = si_new->signal - si_cur->signal
		    > (int) config.signal_diff_threshold;

	if (current_is_2ghz != new_is_2ghz) {
		if (!new_is_2ghz &&
		    si_new->signal >= usteer_snr_to_signal(node_new, config.band_steering_min_snr)) {
			return (1 << UEV_SELECT_REASON_SIGNAL) |
			       (1 << UEV_SELECT_REASON_BAND);
		}

		if (!current_is_2ghz &&
		    si_cur->signal >= usteer_snr_to_signal(node_cur, config.band_steering_min_snr))
			return 0;
	}

	if (!config.signal_diff_threshold)
		return 0;

	return is_better ? (1 << UEV_SELECT_REASON_SIGNAL) : 0;
}

/*
 * AP class policy helpers.
 *
 * Every helper is a no-op unless the matching option is configured, so a
 * default installation keeps the upstream decision tree. Signal based rules
 * compare against the node's antenna_gain offset so a modded directional
 * antenna is not credited extra decibels.
 */
bool usteer_policy_last_resort(struct usteer_node *node)
{
	return config.last_resort_signal_diff && node->role == AP_CLASS_LAST_RESORT;
}

bool usteer_policy_class_gated(struct sta_info *si)
{
	struct usteer_node *node = si->node;

	if (!usteer_signal_valid(si->signal))
		return true;

	if (!config.ap_class_band_gating)
		return false;

	switch (node->role) {
	case AP_CLASS_EDGE:
		return false;
	case AP_CLASS_DIRECTIONAL:
		break;
	case AP_CLASS_LAST_RESORT:
		return true;
	default:
		if (!config.coverage_floor)
			return false;
		break;
	}

	return si->signal < usteer_snr_to_signal(node, config.coverage_floor);
}

static bool
last_resort_eligible(struct sta_info *si)
{
	struct usteer_node *node = si->node;
	int min_signal;

	if (!usteer_signal_valid(si->signal))
		return false;

	min_signal = node->antenna_gain;
	if (config.coverage_floor)
		min_signal += usteer_snr_to_signal(node, config.coverage_floor);

	if (config.min_snr)
		min_signal -= usteer_snr_to_signal(node, config.min_snr);

	return si->signal - min_signal > (int) config.last_resort_signal_diff;
}

static bool
last_resort_release_active(struct sta_info *si)
{
	if (!config.last_resort_release || !si->last_resort_left)
		return false;

	return current_time >= si->last_resort_left &&
	       current_time - si->last_resort_left < config.last_resort_release;
}

static bool
class_candidate_ok(struct sta_info *si, struct usteer_node *node)
{
	if (!config.ap_class_weighting)
		return true;

	if (node->role == AP_CLASS_LAST_RESORT &&
	    last_resort_release_active(si))
		return false;

	/* Last-resort radios are only entered when nothing else works */
	if (si->node->role == AP_CLASS_LAST_RESORT &&
	    !(node->role == AP_CLASS_LAST_RESORT &&
	      last_resort_eligible(si)))
		return false;

	if (node->ap_tier && si->node->ap_tier > node->ap_tier)
		return false;

	return true;
}

static int
capacity_penalty(struct usteer_node *node)
{
	return (int) node->use_pct * (int) config.ap_class_weighting / 100;
}

static int
class_signal_offset(struct usteer_node *node)
{
	if (node->role != AP_CLASS_DIRECTIONAL &&
	    node->role != AP_CLASS_EDGE)
		return 0;

	return config.edge_signal_offset;
}

/*
 * True when node_new is measurably less loaded than node_cur, adjusted for
 * the configured capacity weight of each radio.
 */
static bool
has_better_capacity(struct sta_info *si_cur, struct sta_info *si_new)
{
	struct usteer_node *node_cur = si_cur->node;
	struct usteer_node *node_new = si_new->node;
	int diff;

	if (!config.ap_class_weighting)
		return false;

	if (!usteer_signal_valid(si_cur->signal) ||
	    !usteer_signal_valid(si_new->signal))
		return false;

	diff = (int) node_cur->use_pct - (int) node_new->use_pct;
	if (diff < 0)
		diff = -diff;

	if (diff < (int) config.capacity_hysteresis)
		return false;

	if (node_cur->use_pct <= node_new->use_pct)
		return false;

	if (config.capacity_max_signal_loss &&
	    si_cur->signal - si_new->signal - node_new->antenna_gain
	    > (int) config.capacity_max_signal_loss)
		return false;

	return true;
}

/*
 * A node is over its target when the use ratio derived from its AP class
 * capacity weight is at least 100%: every client above that only lowers
 * the share of the clients that actually need it.
 */
static bool
capacity_above_load_target(struct usteer_node *node)
{
	if (!config.ap_class_weighting || !node->capacity_weight)
		return false;

	return node->use_pct >= 100;
}

static bool
above_load_threshold(struct usteer_node *node)
{
	int n_assoc = node_radio_n_assoc(node);
	int load = node_radio_load(node);

	return n_assoc >= config.load_kick_min_clients &&
	       load > config.load_kick_threshold;
}

static bool
has_better_load(struct usteer_node *node_cur, struct usteer_node *node_new)
{
	return above_load_threshold(node_cur) && !above_load_threshold(node_new);
}

bool
usteer_policy_node_below_max_assoc(struct usteer_node *node)
{
	return !node->max_assoc || node->n_assoc < node->max_assoc;
}

static bool
over_min_signal(struct usteer_node *node, int signal)
{
	if (!usteer_signal_valid(signal))
		return false;

	if (config.min_snr && signal < usteer_snr_to_signal(node, config.min_snr))
		return false;

	if (config.roam_trigger_snr && signal < usteer_snr_to_signal(node, config.roam_trigger_snr))
		return false;
	
	return true;
}

static uint32_t
is_better_candidate(struct sta_info *si_cur, struct sta_info *si_new)
{
	struct usteer_node *current_node = si_cur->node;
	struct usteer_node *new_node = si_new->node;
	int new_signal = si_new->signal;
	uint32_t reasons = 0;

	if (!usteer_signal_valid(si_cur->signal) ||
	    !usteer_signal_valid(si_new->signal))
		return 0;

	if (!usteer_policy_node_below_max_assoc(new_node))
		return 0;

	if (!over_min_signal(new_node, new_signal))
		return 0;

	if (!class_candidate_ok(si_new, new_node))
		return 0;

	if (below_assoc_threshold(current_node, new_node) &&
	    !below_assoc_threshold(new_node, current_node))
		reasons |= (1 << UEV_SELECT_REASON_NUM_ASSOC);

	reasons |= better_signal_strength(si_cur, si_new);

	if (has_better_load(current_node, new_node))
		reasons |= (1 << UEV_SELECT_REASON_LOAD);

	if (has_better_capacity(si_cur, si_new))
		reasons |= (1 << UEV_SELECT_REASON_LOAD);

	return reasons;
}

static int
candidate_rank(struct sta_info *si, uint32_t reasons)
{
	int weight = config.ap_class_weighting;

	if (!usteer_signal_valid(si->signal))
		return INT_MIN;

	if (!weight)
		return si->signal;

	return si->signal + si->node->antenna_gain +
	       class_signal_offset(si->node) - capacity_penalty(si->node);
}

static struct sta_info *
find_better_candidate(struct sta_info *si_ref, struct uevent *ev, uint32_t required_criteria, uint64_t max_age)
{
	struct sta_info *si, *candidate = NULL;
	struct sta *sta = si_ref->sta;
	uint32_t reasons, candidate_reasons = 0;

	if (!usteer_signal_valid(si_ref->signal))
		return NULL;

	list_for_each_entry(si, &sta->nodes, list) {
		if (si == si_ref)
			continue;

		if (!usteer_signal_valid(si->signal))
			continue;

		if (current_time - si->seen > config.seen_policy_timeout)
			continue;

		if (strcmp(si->node->ssid, si_ref->node->ssid) != 0)
			continue;

		if (max_age && max_age < current_time - si->seen)
			continue;

		reasons = is_better_candidate(si_ref, si);
		if (!reasons)
			continue;

		if (!(reasons & required_criteria))
			continue;

		if (ev) {
			ev->si_other = si;
			ev->select_reasons = reasons;
		}

		if (!candidate ||
		    ((reasons & (1 << UEV_SELECT_REASON_BAND)) &&
		     !(candidate_reasons & (1 << UEV_SELECT_REASON_BAND))) ||
		    ((reasons & (1 << UEV_SELECT_REASON_BAND)) ==
		     (candidate_reasons & (1 << UEV_SELECT_REASON_BAND)) &&
		     candidate_rank(si, reasons) > candidate_rank(candidate, candidate_reasons))) {
			candidate = si;
			candidate_reasons = reasons;
		}
	}

	return candidate;
}

struct sta_info *
usteer_policy_find_better_candidate(struct sta_info *si, struct uevent *ev,
				    uint32_t criteria)
{
	return find_better_candidate(si, ev, criteria, 0);
}

int
usteer_snr_to_signal(struct usteer_node *node, int snr)
{
	int noise = -95;

	if (snr < 0)
		return snr;

	if (usteer_noise_valid(node->noise))
		noise = node->noise;

	return noise + snr;
}

bool
usteer_check_request(struct sta_info *si, enum usteer_event_type type)
{
	struct uevent ev = {
		.si_cur = si,
	};
	int min_signal;
	bool ret = true;

	if (type == EVENT_TYPE_PROBE && !config.probe_steering)
		goto out;

	if (type == EVENT_TYPE_AUTH)
		goto out;

	if (type == EVENT_TYPE_ASSOC) {
		/* Check if assoc request has lower signal than min_signal.
		 * If this is the case, block assoc even when assoc steering is enabled.
		 *
		 * Otherwise, the client potentially ends up in a assoc - kick loop.
		 */
		if (usteer_signal_valid(si->signal) && config.min_snr &&
		    si->signal < usteer_snr_to_signal(si->node, config.min_snr)) {
			ev.reason = UEV_REASON_LOW_SIGNAL;
			ev.threshold.cur = si->signal;
			ev.threshold.ref = usteer_snr_to_signal(si->node, config.min_snr);
			ret = false;
			goto out;
		} else if (!config.assoc_steering) {
			goto out;
		}
	}

	min_signal = usteer_snr_to_signal(si->node, config.min_connect_snr);
	if (usteer_signal_valid(si->signal) && si->signal < min_signal) {
		ev.reason = UEV_REASON_LOW_SIGNAL;
		ev.threshold.cur = si->signal;
		ev.threshold.ref = min_signal;
		ret = false;
		goto out;
	}

	if (current_time - si->created < config.initial_connect_delay) {
		ev.reason = UEV_REASON_CONNECT_DELAY;
		ev.threshold.cur = current_time - si->created;
		ev.threshold.ref = config.initial_connect_delay;
		ret = false;
		goto out;
	}

	if (!find_better_candidate(si, &ev, UEV_SELECT_REASON_ALL, 0))
		goto out;

	ev.reason = UEV_REASON_BETTER_CANDIDATE;
	ev.node_cur = si->node;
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

	if (!ret && si->stats[type].blocked_cur >= config.max_retry_band) {
		ev.reason = UEV_REASON_RETRY_EXCEEDED;
		ev.threshold.cur = si->stats[type].blocked_cur;
		ev.threshold.ref = config.max_retry_band;
	}
	usteer_event(&ev);

	return ret;
}

static bool
is_more_kickable(struct sta_info *si_cur, struct sta_info *si_new)
{
	if (!si_new || !usteer_signal_valid(si_new->signal))
		return false;

	if (!si_cur || !usteer_signal_valid(si_cur->signal))
		return true;

	if (si_new->kick_count > si_cur->kick_count)
		return false;

	return si_cur->signal > si_new->signal;
}

static void
usteer_roam_set_state(struct sta_info *si, enum roam_trigger_state state,
		      struct uevent *ev)
{
	/* NOP in case we remain idle */
	if (si->roam_state == state && si->roam_state == ROAM_TRIGGER_IDLE) {
		si->roam_tries = 0;
		return;
	}

	si->roam_event = current_time;

	if (si->roam_state == state) {
		si->roam_tries++;
	} else {
		si->roam_tries = 0;
	}

	si->roam_state = state;
	usteer_event(ev);
}

static void
usteer_roam_sm_start_scan(struct sta_info *si, struct uevent *ev)
{
	/* Start scanning in case we are not timeout-constrained or timeout has expired */
	if (!config.roam_scan_timeout ||
	    current_time > si->roam_scan_timeout_start + config.roam_scan_timeout) {
		usteer_roam_set_state(si, ROAM_TRIGGER_SCAN, ev);
		return;
	}

	/* We are currently in scan timeout / cooldown.
	 * Check if we are in ROAM_TRIGGER_IDLE state. Enter this state if not.
	 */
	if (si->roam_state == ROAM_TRIGGER_IDLE)
		return;

	/* Enter idle state */
	usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, ev);
}

static void usteer_policy_process_beacon_requests(struct uloop_timeout *);
static struct uloop_timeout beacon_requests_timeout = {
	.cb = usteer_policy_process_beacon_requests,
};

static void
usteer_policy_schedule_beacon_requests(void)
{
	struct sta *sta;
	uint64_t next_time = UINT64_MAX;
	uint32_t delay;

	avl_for_each_element(&stations, sta, avl) {
		if (list_empty(&sta->beacon_requests))
			continue;

		if (sta->beacon_request_time < next_time)
			next_time = sta->beacon_request_time;
	}

	if (next_time == UINT64_MAX)
		return;

	usteer_update_time();
	delay = next_time > current_time ? next_time - current_time : 0;
	uloop_timeout_set(&beacon_requests_timeout, delay);
}

static void
usteer_policy_process_beacon_request(struct sta *sta)
{
	struct usteer_beacon_request *request;

	if (list_empty(&sta->beacon_requests))
		return;

	request = list_first_entry(&sta->beacon_requests,
				   struct usteer_beacon_request, list);
	list_del(&request->list);
	usteer_ubus_beacon_request(sta, request);
	free(request);

	if (list_empty(&sta->beacon_requests)) {
		sta->beacon_request_time = 0;
		return;
	}

	sta->beacon_request_time = current_time + config.roam_beacon_req_interval ;
}

/* Beacon reports are per BSS, so pace queued requests by interval, not reports. */
static void
usteer_policy_process_beacon_requests(struct uloop_timeout *)
{
	struct sta *sta;

	usteer_update_time();
	avl_for_each_element(&stations, sta, avl) {
		if (list_empty(&sta->beacon_requests) ||
		    sta->beacon_request_time > current_time)
			continue;

		usteer_policy_process_beacon_request(sta);
	}

	usteer_policy_schedule_beacon_requests();
}

static void
usteer_policy_add_beacon_request(struct sta_info *si, struct usteer_node *node,
				 enum usteer_beacon_measurement_mode mode,
				 struct list_head *requests)
{
	struct usteer_beacon_request *request;
	struct usteer_local_node *ln;

	if (!node->channel || !node->op_class)
		return;

	list_for_each_entry(request, requests, list)
		if (!strcmp(request->ssid, node->ssid) &&
		    request->channel == node->channel &&
		    request->op_class == node->op_class)
			return;

	request = calloc(1, sizeof(*request));
	if (!request) {
		MSG(INFO, "Failed to allocate beacon request for SSID %s on channel %d\n",
		    node->ssid, node->channel);
		return;
	}

	ln = container_of(si->node, struct usteer_local_node, node);
	request->obj_id = ln->obj_id;
	memcpy(request->ssid, node->ssid, sizeof(request->ssid));
	request->channel = node->channel;
	request->op_class = node->op_class;
	request->mode = mode;
	list_add_tail(&request->list, requests);
}

static bool
usteer_policy_beacon_request_pending(struct sta *sta)
{
	if (list_empty(&sta->beacon_requests))
		return false;

	MSG(DEBUG, "Ignoring beacon request for station " MAC_ADDR_FMT
	    ": a request is already scheduled\n", MAC_ADDR_DATA(sta->addr));
	return true;
}

void
usteer_policy_trigger_client_scan(struct sta_info *si)
{
	struct usteer_beacon_request *request, *tmp;
	struct usteer_beacon_request full_scan;
	struct usteer_local_node *ln;
	struct usteer_remote_node *rn;
	struct usteer_node *node;
	enum usteer_beacon_measurement_mode mode;
	LIST_HEAD(requests);

	if (usteer_policy_beacon_request_pending(si->sta))
		return;

	usteer_update_time();
	if (usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_ACTIVE))
		mode = BEACON_MEASUREMENT_ACTIVE;
	else if (usteer_sta_supports_beacon_measurement_mode(si, BEACON_MEASUREMENT_TABLE))
		mode = BEACON_MEASUREMENT_TABLE;
	else {
		MSG(DEBUG, "STA does not support beacon measurement sta=" MAC_ADDR_FMT "\n",
			MAC_ADDR_DATA(si->sta->addr));
		return;
	}

	if (!config.roam_beacon_req_interval ) {
		ln = container_of(si->node, struct usteer_local_node, node);
		si->scan_band = !si->scan_band;
		full_scan.obj_id = ln->obj_id;
		memcpy(full_scan.ssid, si->node->ssid, sizeof(full_scan.ssid));
		full_scan.channel = 0;
		full_scan.op_class = si->scan_band ? 1 : 12;
		full_scan.mode = mode;
		usteer_ubus_beacon_request(si->sta, &full_scan);
		return;
	}

	for_each_local_node(node) {
		if (strcmp(node->ssid, si->node->ssid))
			continue;

		usteer_policy_add_beacon_request(si, node, mode, &requests);
	}

	for_each_remote_node(rn) {
		node = &rn->node;
		if (strcmp(node->ssid, si->node->ssid))
			continue;

		usteer_policy_add_beacon_request(si, node, mode, &requests);
	}

	list_for_each_entry_safe(request, tmp, &requests, list)
		list_move_tail(&request->list, &si->sta->beacon_requests);

	if (!list_empty(&si->sta->beacon_requests)) {
		si->sta->beacon_request_time = current_time;
		usteer_policy_schedule_beacon_requests();
	}
}

void
usteer_policy_sta_cleanup(struct sta *sta)
{
	struct usteer_beacon_request *request, *tmp;

	list_for_each_entry_safe(request, tmp, &sta->beacon_requests, list) {
		list_del(&request->list);
		free(request);
	}
	sta->beacon_request_time = 0;
}

static struct sta_info *
usteer_roam_sm_found_better_node(struct sta_info *si, struct uevent *ev, enum roam_trigger_state next_state)
{
	uint64_t max_age = 2 * config.roam_scan_interval;
	struct sta_info *candidate;

	if (max_age > current_time - si->roam_scan_start)
		max_age = current_time - si->roam_scan_start;

	candidate = find_better_candidate(si, ev, (1 << UEV_SELECT_REASON_SIGNAL), max_age);
	if (candidate)
		usteer_roam_set_state(si, next_state, ev);

	return candidate;
}

static bool
usteer_roam_trigger_sm(struct usteer_local_node *ln, struct sta_info *si)
{
	struct sta_info *candidate;
	uint32_t disassoc_timer;
	uint32_t validity_period;
	struct uevent ev = {
		.si_cur = si,
	};

	switch (si->roam_state) {
	case ROAM_TRIGGER_SCAN:
		if (!si->roam_tries) {
			si->roam_scan_start = current_time;
		}

		/* Check if we've found a better node regardless of the scan-interval */
		if (usteer_roam_sm_found_better_node(si, &ev, ROAM_TRIGGER_SCAN_DONE))
			break;

		/* Only scan every scan-interval */
		if (current_time - si->roam_event < config.roam_scan_interval)
			break;

		/* Check if no node was found within roam_scan_tries tries */
		if (config.roam_scan_tries && si->roam_tries >= config.roam_scan_tries) {
			if (!config.roam_scan_timeout) {
				usteer_roam_set_state(si, ROAM_TRIGGER_SCAN_DONE, &ev);
			} else {
				/* Set timeout until roam_scans are paused */
				si->roam_scan_timeout_start = current_time;
				usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, &ev);
			}
			break;
		}

		/* Send beacon-request to client */
		usteer_policy_trigger_client_scan(si);
		usteer_roam_sm_start_scan(si, &ev);
		break;

	case ROAM_TRIGGER_IDLE:
		usteer_roam_sm_start_scan(si, &ev);
		break;

	case ROAM_TRIGGER_SCAN_DONE:
		/* Roaming time over, switch back to ROAM_TRIGGER_IDLE */
		if (si->roam_transition_start && current_time - si->roam_transition_start > config.roam_kick_delay) {
			si->roam_transition_start = 0;
			usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, &ev);
			break;
		}

		candidate = usteer_roam_sm_found_better_node(si, &ev, ROAM_TRIGGER_SCAN_DONE);
		/* Kick back in case no better node is found */
		if (!candidate) {
			usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, &ev);
			break;
		}

		if (!candidate->node->rrm_nr)
			MSG(VERBOSE, "Candidates node rrm nr not returned from hostapd. Neighbor list empty!");

		if (!si->roam_transition_start)
			si->roam_transition_start = current_time;
		si->roam_transition_request_validity_end = current_time + 10000;
		validity_period = 10000 / usteer_local_node_get_beacon_interval(ln); /* ~ 10 seconds */
		if (si->sta->aggressiveness >= 2) {
			if (!si->kick_time)
				si->kick_time = current_time + config.roam_kick_delay;
			if (si->sta->aggressiveness >= 3)
				disassoc_timer = (si->kick_time - current_time) / usteer_local_node_get_beacon_interval(ln);
			else
				disassoc_timer = 0;
			usteer_ubus_bss_transition_request(si, 1, true, disassoc_timer, true, validity_period, candidate->node);
			/* Countdown end */
			if (disassoc_timer < validity_period) {
				si->roam_transition_start = 0;
				usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, &ev);
			}
		} else {
			usteer_ubus_bss_transition_request(si, 1, false, 0, true, validity_period, candidate->node);
			usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, &ev);
		}
		break;
	}

	return false;
}

bool usteer_policy_can_perform_roam(struct sta_info *si)
{
	/* Only trigger for connected STAs */
	if (si->connected != STA_CONNECTED)
		return false;

	/* Never steer using a missing / invalid signal measurement */
	if (!usteer_signal_valid(si->signal))
		return false;

	/* Only trigger for STA with active roaming */
	if (!si->sta->aggressiveness)
		return false;

	/* Skip on pending kick */
	if (si->kick_time && si->kick_time <= current_time)
		return false;

	/* Skip if in validity period */
	if (current_time < si->roam_transition_request_validity_end)
		return false;

	/* Skip on rejected transition */
	if (si->bss_transition_response.status_code && current_time - si->bss_transition_response.timestamp < config.steer_reject_timeout)
		return false;

	/* Skip if transition accepted */
	if (!si->bss_transition_response.status_code && current_time - si->bss_transition_response.timestamp < config.roam_kick_delay)
		return false;

	/* Skip on previous kick attempt */
	if (current_time - si->roam_kick < config.roam_trigger_interval)
		return false;

	/* Skip if connection is established shorter than the trigger-interval */
	if (current_time - si->connected_since < config.roam_trigger_interval)
		return false;

	return true;
}

/*
 * Kill switch used by the kick path and the band steering / pull-back
 * triggers: a connected station whose node is deliberately not a steering
 * target (see usteer_policy_class_gated) must not be pushed off it.
 * The roam scan state machine only runs for clients already below
 * roam_scan_snr, so gating it would break edge coverage.
 */
bool usteer_policy_can_kick(struct sta_info *si)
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

	/* Signal has to be below scan / roam threshold */
	if (si->signal >= min_signal)
		return false;

	return true;
}

static void
usteer_local_node_pull_back_sweep(struct usteer_local_node *ln, struct uevent *ev)
{
	struct sta_info *si;
	struct sta_info *best;
	uint32_t validity_period;

	bool over_capacity;

	if (!config.ap_class_weighting || !config.roam_scan_snr)
		return;

	over_capacity = capacity_above_load_target(&ln->node);

	usteer_update_time();
	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		if (!over_capacity || !usteer_policy_can_kick(si)) {
			si->pull_back.active = false;
			continue;
		}

		/* Require the overload to persist for pull_back_interval before
		 * touching a client, so one noisy sample cannot cause a roam. */
		if (!si->pull_back.active) {
			si->pull_back.active = true;
			si->pull_back.next = current_time + config.pull_back_interval;
			continue;
		}

		if (current_time < si->pull_back.next)
			continue;

		si->pull_back.active = false;
		si->pull_back.last = current_time;
		ev->si_cur = si;
		ev->node_cur = &ln->node;

		best = usteer_policy_find_better_candidate(si, ev,
							   1 << UEV_SELECT_REASON_LOAD);
		if (!best) {
			MSG(INFO, "pull-back station " MAC_ADDR_FMT " from %s (use %d%%): no candidate\n",
			    MAC_ADDR_DATA(si->sta->addr),
			    usteer_node_name(&ln->node), ln->node.use_pct);
			continue;
		}

		MSG(INFO, "pull-back station " MAC_ADDR_FMT " %s (use %d%%) -> %s (use %d%%)\n",
		    MAC_ADDR_DATA(si->sta->addr),
		    usteer_node_name(&ln->node), ln->node.use_pct,
		    usteer_node_name(best->node), best->node->use_pct);

		ev->reason = UEV_REASON_BETTER_CANDIDATE;

		/* Let the client look around before forcing it off */
		if (current_time - best->seen > config.seen_policy_timeout)
			usteer_policy_trigger_client_scan(si);

		validity_period = 10000 / usteer_local_node_get_beacon_interval(ln);
		si->roam_transition_request_validity_end = current_time + 10000;
		if (si->sta->aggressiveness >= 2) {
			si->kick_time = current_time + config.roam_kick_delay;
			si->roam_transition_start = current_time;
		}

		usteer_ubus_bss_transition_request(si, 0,
						   si->sta->aggressiveness >= 2,
						   0, true, validity_period,
						   best->node);
	}
}

static void
usteer_local_node_roam_check(struct usteer_local_node *ln, struct uevent *ev)
{
	struct sta_info *si;
	int min_signal;

	if (config.roam_scan_snr)
		min_signal = config.roam_scan_snr;
	else if (config.roam_trigger_snr)
		min_signal = config.roam_trigger_snr;
	else
		return;

	usteer_update_time();
	min_signal = usteer_snr_to_signal(&ln->node, min_signal);

	/* Start nudging clients off an over-capacity node */
	usteer_local_node_pull_back_sweep(ln, ev);

	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		if (!usteer_local_node_roam_sm_active(si, min_signal)) {
			usteer_roam_set_state(si, ROAM_TRIGGER_IDLE, ev);
			continue;
		}

		/*
		 * If the state machine kicked a client, other clients should wait
		 * until the next turn
		 */
		if (usteer_roam_trigger_sm(ln, si))
			return;
	}
}

static void
usteer_local_node_snr_kick(struct usteer_local_node *ln)
{
	unsigned int min_count = DIV_ROUND_UP(config.min_snr_kick_delay, config.local_sta_update);
	struct uevent ev = {
		.node_local = &ln->node,
	};
	struct sta_info *si;
	int min_signal;

	if (!config.min_snr)
		return;

	min_signal = usteer_snr_to_signal(&ln->node, config.min_snr);
	ev.threshold.ref = min_signal;

	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		if (si->connected != STA_CONNECTED)
			continue;

		if (!usteer_signal_valid(si->signal)) {
			si->below_min_snr = 0;
			continue;
		}

		if (si->signal >= min_signal) {
			si->below_min_snr = 0;
			continue;
		} else {
			si->below_min_snr++;
		}

		if (si->below_min_snr <= min_count)
			continue;

		ev.type = UEV_SIGNAL_KICK;
		ev.threshold.cur = si->signal;
		ev.count = si->kick_count;
		usteer_event(&ev);

		usteer_ubus_kick_client(si, KICK_REASON_UNSPECIFIED);
		return;
	}
}

static void
usteer_local_node_load_kick(struct usteer_local_node *ln)
{
	struct usteer_node *node = &ln->node;
	struct sta_info *kick1 = NULL, *kick2 = NULL;
	struct sta_info *candidate = NULL;
	struct sta_info *si;
	struct uevent ev = {
		.node_local = &ln->node,
	};
	unsigned int min_count = DIV_ROUND_UP(config.load_kick_delay, config.local_sta_update);

	if (!config.load_kick_enabled || !config.load_kick_threshold ||
	    !config.load_kick_delay)
		return;

	int load = node_radio_load(node);
	int n_assoc = node_radio_n_assoc(node);

	if (load < config.load_kick_threshold) {
		if (!ln->load_thr_count)
			return;

		ln->load_thr_count = 0;
		ev.type = UEV_LOAD_KICK_RESET;
		ev.threshold.cur = load;
		ev.threshold.ref = config.load_kick_threshold;
		goto out;
	}

	if (++ln->load_thr_count <= min_count) {
		if (ln->load_thr_count > 1)
			return;

		ev.type = UEV_LOAD_KICK_TRIGGER;
		ev.threshold.cur = load;
		ev.threshold.ref = config.load_kick_threshold;
		goto out;
	}

	ln->load_thr_count = 0;
	if (n_assoc < config.load_kick_min_clients) {
		ev.type = UEV_LOAD_KICK_MIN_CLIENTS;
		ev.threshold.cur = n_assoc;
		ev.threshold.ref = config.load_kick_min_clients;
		goto out;
	}

	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		struct sta_info *tmp;

		if (si->connected != STA_CONNECTED)
			continue;

		if (!usteer_signal_valid(si->signal))
			continue;

		/* A gated station does not get kicked (edge / last resort) */
		if (usteer_policy_class_gated(si))
			continue;

		if (is_more_kickable(kick1, si))
			kick1 = si;

		tmp = find_better_candidate(si, NULL, (1 << UEV_SELECT_REASON_LOAD), 0);
		if (!tmp)
			continue;

		if (is_more_kickable(kick2, si)) {
			kick2 = si;
			candidate = tmp;
		}
	}

	if (!kick1) {
		ev.type = UEV_LOAD_KICK_NO_CLIENT;
		goto out;
	}

	if (kick2)
		kick1 = kick2;

	kick1->kick_count++;

	ev.type = UEV_LOAD_KICK_CLIENT;
	ev.si_cur = kick1;
	ev.si_other = candidate;
	ev.count = kick1->kick_count;

	usteer_ubus_kick_client(kick1, config.load_kick_reason_code);

out:
	usteer_event(&ev);
}

static void
usteer_local_node_perform_kick(struct usteer_local_node *ln)
{
	struct sta_info *si;

	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		if (!si->kick_time || si->kick_time > current_time)
			continue;

		if (!usteer_signal_valid(si->signal)) {
			si->kick_time = 0;
			continue;
		}

		/* Do not force a station off an edge / last-resort node */
		if (usteer_policy_class_gated(si)) {
			si->kick_time = 0;
			continue;
		}

		usteer_ubus_kick_client(si, KICK_REASON_BSS_TRANSITION);
	}
}

void
usteer_local_node_kick(struct usteer_local_node *ln)
{
	struct uevent ev = {
		.node_local = &ln->node,
	};

	usteer_local_node_perform_kick(ln);

	usteer_local_node_snr_kick(ln);
	usteer_local_node_load_kick(ln);
	usteer_local_node_roam_check(ln, &ev);
}
