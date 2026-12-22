/*
 * Band steering trigger.  All actual action selection goes through the
 * policy core (BSS-TM first when supported, never forced kick for a band
 * preference, no steering under monitor_only or per-MAC never override).
 */
#include "usteer.h"
#include "node.h"

void
usteer_band_steering_sta_update(struct sta_info *si)
{
	int min_signal;

	if (!si || !si->node)
		return;
	if (si->connected == STA_NOT_CONNECTED) {
		si->band_steering.signal_threshold = NO_SIGNAL;
		si->band_steering.below_snr = false;
		return;
	}
	if (!policy_signal_valid(si->signal)) {
		si->band_steering.below_snr = false;
		return;
	}
	if (si->node->freq >= 4000)
		return;
	if (!si->sta || !si->sta->seen_5ghz)
		return;

	min_signal = usteer_snr_to_signal(si->node, config.band_steering_min_snr);

	if (config.band_steering_signal_threshold) {
		if (si->band_steering.signal_threshold == NO_SIGNAL)
			si->band_steering.signal_threshold = si->signal;

		if (si->signal >= si->band_steering.signal_threshold) {
			si->band_steering.signal_threshold = si->signal;
			si->band_steering.below_snr = false;
		} else if (si->band_steering.signal_threshold - si->signal >
			   (int) config.band_steering_signal_threshold) {
			si->band_steering.below_snr = true;
		}
	}
	if (si->signal < min_signal)
		si->band_steering.below_snr = true;
}

bool
usteer_band_steering_is_target(struct usteer_local_node *ln,
			       struct usteer_node *node)
{
	if (!ln || !node)
		return false;
	if (&ln->node == node)
		return false;
	if (config.monitor_only)
		return false;
	if (strcmp(ln->node.ssid, node->ssid))
		return false;
	if (node->disabled)
		return false;
	if (node->freq < 4000)
		return false;
	if (usteer_policy_last_resort(node) ||
	    node->role == AP_CLASS_LAST_RESORT)
		return false;
	if (!usteer_policy_node_below_max_assoc(node))
		return false;
	return true;
}

static struct usteer_node *
usteer_band_steering_best_target(struct usteer_local_node *ln,
				 struct usteer_node *from)
{
	struct usteer_node *node;
	struct usteer_node *best = NULL;

	for_each_local_node(node) {
		if (!usteer_band_steering_is_target(ln, node))
			continue;
		/* Prefer same SSID and a less loaded radio. */
		if (!strcmp(node->ssid, from->ssid) && node->n_assoc == 0)
			return node;
		if (!best || node->use_pct < best->use_pct ||
		    (node->use_pct == best->use_pct &&
		     node->capacity_weight > best->capacity_weight))
			best = node;
	}
	return best;
}

static bool
usteer_band_steering_has_target_iface(struct usteer_local_node *ln)
{
	struct usteer_node *target;

	for_each_local_node(target) {
		if (usteer_band_steering_is_target(ln, target))
			return true;
	}
	return false;
}

void
usteer_band_steering_perform_steer(struct usteer_local_node *ln)
{
	unsigned int min_count;
	struct sta_info *si;

	if (!config.band_steering_interval || config.monitor_only)
		return;
	if (ln->node.freq > 4000)
		return;
	if (!usteer_band_steering_has_target_iface(ln))
		return;
	min_count = config.local_sta_update ?
		DIV_ROUND_UP(config.band_steering_interval,
			     config.local_sta_update) : 1;
	if (ln->band_steering_interval < min_count) {
		ln->band_steering_interval++;
		return;
	}
	ln->band_steering_interval = 0;

	list_for_each_entry(si, &ln->node.sta_info, node_list) {
		struct usteer_node *target;

		if (!si->sta || !si->sta->seen_5ghz)
			continue;
		if (!policy_signal_valid(si->signal))
			continue;
		if (!usteer_policy_can_perform_roam(si))
			continue;
		if (usteer_policy_class_gated(si))
			continue;
		if (usteer_steering_allowed_for_sta(si, NULL) == false)
			continue;
		if (si->band_steering.below_snr) {
			si->band_steering.below_snr = false;
			continue;
		}
		if (current_time < si->roam_transition_request_validity_end)
			continue;
		target = usteer_band_steering_best_target(ln, &ln->node);
		if (!target)
			continue;
		usteer_policy_try_steer(si, target,
					POLICY_STEER_BAND_PREFERENCE,
					false, false, false);
	}
}
