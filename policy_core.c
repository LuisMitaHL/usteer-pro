#include "policy_core.h"

#include <string.h>

struct policy_role_flags policy_role_flags(enum usteer_ap_class role)
{
	struct policy_role_flags flags = { false, false };

	switch (role) {
	case USTEER_CLASS_EDGE:
		flags.protected_role = true;
		break;
	case USTEER_CLASS_LAST_RESORT:
		flags.protected_role = true;
		flags.fallback_only = true;
		break;
	default:
		break;
	}
	return flags;
}

bool policy_signal_valid(int signal)
{
	return signal < 0 && signal != 255;
}

int policy_effective_signal(int signal, int offset)
{
	return signal + offset;
}

int policy_required_signal_diff(int base_diff, enum usteer_override_mode mode)
{
	if (mode == USTEER_OVERRIDE_STICKY)
		return base_diff + USTEER_STICKY_SIGNAL_BIAS;
	return base_diff;
}

int policy_calc_use_pct(int radio_n_assoc, int capacity_weight, int max_assoc, int radio_load)
{
	int assoc_pct = 0;
	int load_pct = radio_load > 0 ? radio_load : 0;

	if (radio_n_assoc < 0)
		radio_n_assoc = 0;
	if (capacity_weight > 0) {
		assoc_pct = (radio_n_assoc * 100 + capacity_weight - 1) / capacity_weight;
	} else if (max_assoc > 0) {
		assoc_pct = (radio_n_assoc * 100 + max_assoc - 1) / max_assoc;
	}
	return assoc_pct > load_pct ? assoc_pct : load_pct;
}

bool policy_capacity_candidate_ok(int cur_use_pct, int new_use_pct, int hysteresis,
				  int cur_eff_signal, int new_eff_signal,
				  int max_signal_loss)
{
	int improvement = cur_use_pct - new_use_pct;

	if (improvement <= 0)
		return false;
	if (hysteresis < 0)
		hysteresis = 0;
	if (improvement < hysteresis)
		return false;
	if (max_signal_loss > 0 && cur_eff_signal - new_eff_signal > max_signal_loss)
		return false;
	return true;
}

bool policy_sustained_overload(bool active, uint64_t active_since, uint64_t now,
			       uint32_t interval_ms)
{
	if (!active || now < active_since)
		return false;
	return now - active_since >= interval_ms;
}

bool policy_last_resort_release_active(uint64_t left_time, uint64_t now, uint32_t release_s)
{
	if (!left_time || release_s == 0 || now < left_time)
		return false;
	return now - left_time < (uint64_t)release_s * 1000;
}

enum policy_candidate_result policy_candidate_check(const struct policy_candidate_input *in,
						    unsigned int *out_reasons)
{
	unsigned int reasons;
	int eff_cur, eff_new;
	int margin;

	if (!in)
		return POLICY_CANDIDATE_INVALID_SIGNAL;
	reasons = in->reasons;
	if (!policy_signal_valid(in->cur_signal) || !policy_signal_valid(in->new_signal)) {
		if (out_reasons)
			*out_reasons = 0;
		return POLICY_CANDIDATE_INVALID_SIGNAL;
	}

	eff_cur = policy_effective_signal(in->cur_signal, in->cur_offset);
	eff_new = policy_effective_signal(in->new_signal, in->new_offset);

	/* Protected roles are excluded from capacity/load pull-back. */
	if (in->cur_protected) {
		reasons &= ~(POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC);
		if (!reasons) {
			if (out_reasons)
				*out_reasons = 0;
			return POLICY_CANDIDATE_PROTECTED_SOURCE;
		}
	}

	if (in->new_fallback_only) {
		if ((reasons & (POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC)) &&
		    !(reasons & (POLICY_REASON_SIGNAL | POLICY_REASON_BAND))) {
			if (out_reasons)
				*out_reasons = 0;
			return POLICY_CANDIDATE_FALLBACK_CAPACITY;
		}
		if (in->has_normal_destination) {
			if (out_reasons)
				*out_reasons = 0;
			return POLICY_CANDIDATE_FALLBACK_BETTER_EXISTS;
		}
		if (in->last_resort_release_active) {
			if (out_reasons)
				*out_reasons = 0;
			return POLICY_CANDIDATE_FALLBACK_RELEASE;
		}
		reasons &= ~(POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC);
		margin = in->last_resort_signal_diff > 0 ?
			in->last_resort_signal_diff : in->signal_diff_threshold;
		if (eff_new - eff_cur < margin) {
			if (out_reasons)
				*out_reasons = 0;
			return POLICY_CANDIDATE_FALLBACK_MARGIN;
		}
		if (!(reasons & (POLICY_REASON_SIGNAL | POLICY_REASON_BAND))) {
			if (out_reasons)
				*out_reasons = 0;
			return POLICY_CANDIDATE_FALLBACK_CAPACITY;
		}
	}

	if (in->coverage_floor != 0 && eff_new < in->coverage_floor) {
		if (out_reasons)
			*out_reasons = 0;
		return POLICY_CANDIDATE_COVERAGE_FLOOR;
	}

	/*
	 * Absolute tier guard: higher tier numbers are preferred.  Moving to a
	 * lower tier (both tiers configured) is allowed only when it also wins
	 * by the normal signal margin; capacity/load or band preference alone
	 * never override the tier guard.
	 */
	if (in->new_tier > 0 && in->cur_tier > 0 && in->new_tier < in->cur_tier) {
		reasons &= ~(POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC);
		if (!(reasons & (POLICY_REASON_SIGNAL | POLICY_REASON_BAND)) ||
		    eff_new - eff_cur <= in->signal_diff_threshold) {
			if (out_reasons)
				*out_reasons = 0;
			return POLICY_CANDIDATE_TIER_GUARD;
		}
	}

	if (out_reasons)
		*out_reasons = reasons;
	return POLICY_CANDIDATE_OK;
}

const char *policy_action_name(enum policy_action action)
{
	switch (action) {
	case POLICY_ACTION_NONE: return "none";
	case POLICY_ACTION_ADMISSION_REJECT: return "admission_reject";
	case POLICY_ACTION_BSS_TM_POLITE: return "bss_tm_polite";
	case POLICY_ACTION_BSS_TM_IMMINENT: return "bss_tm_imminent";
	case POLICY_ACTION_FORCED_DISCONNECT: return "forced_disconnect";
	default: return "none";
	}
}

static bool set_skip(const char **skip_reason, const char *reason)
{
	if (skip_reason)
		*skip_reason = reason;
	return false;
}

bool policy_force_disconnect_allowed(const struct policy_action_ctx *ctx,
				     const char **skip_reason)
{
	if (skip_reason)
		*skip_reason = NULL;
	if (!ctx)
		return set_skip(skip_reason, "invalid_context");
	if (ctx->monitor_only)
		return set_skip(skip_reason, "monitor_only");
	if (ctx->override_mode == USTEER_OVERRIDE_NEVER)
		return set_skip(skip_reason, "override_never");
	if (ctx->steer_reason == POLICY_STEER_BAND_PREFERENCE)
		return set_skip(skip_reason, "band_preference_no_force");
	if (ctx->steer_reason == POLICY_STEER_CAPACITY_LOAD)
		return set_skip(skip_reason, "capacity_load_no_force");
	if (ctx->override_mode == USTEER_OVERRIDE_STICKY)
		return set_skip(skip_reason, "sticky_retain");
	if (!ctx->severely_degraded)
		return set_skip(skip_reason, "not_severely_degraded");
	if (!ctx->verified_better_candidate)
		return set_skip(skip_reason, "no_verified_candidate");
	if (ctx->current_protected)
		return set_skip(skip_reason, "protected_role");
	if (ctx->forbidden_method == USTEER_FORBID_KICK)
		return set_skip(skip_reason, "forbidden_kick");
	if (ctx->aggressiveness < 4)
		return set_skip(skip_reason, "aggressiveness_below_force");
	if (!ctx->gentler_exhausted_or_unsupported)
		return set_skip(skip_reason, "gentler_not_exhausted");
	if (!ctx->cooldown_expired)
		return set_skip(skip_reason, "cooldown");
	return true;
}

static enum policy_action bss_tm_action(const struct policy_action_ctx *ctx)
{
	if (ctx->aggressiveness >= 2 && ctx->allow_imminent &&
	    ctx->steer_reason == POLICY_STEER_SIGNAL_DEGRADED)
		return POLICY_ACTION_BSS_TM_IMMINENT;
	return POLICY_ACTION_BSS_TM_POLITE;
}

static enum policy_action choose_forced_or_none(const struct policy_action_ctx *ctx,
						const char **skip_reason,
						const char *fallback_skip)
{
	if (policy_force_disconnect_allowed(ctx, skip_reason))
		return POLICY_ACTION_FORCED_DISCONNECT;
	if (skip_reason && !*skip_reason)
		*skip_reason = fallback_skip;
	return POLICY_ACTION_NONE;
}

enum policy_action policy_select_action(const struct policy_action_ctx *ctx,
					const char **skip_reason)
{
	bool bss_tm_allowed, admission_allowed, scan_allowed;

	if (skip_reason)
		*skip_reason = NULL;
	if (!ctx) {
		set_skip(skip_reason, "invalid_context");
		return POLICY_ACTION_NONE;
	}
	if (ctx->monitor_only) {
		set_skip(skip_reason, "monitor_only");
		return POLICY_ACTION_NONE;
	}
	if (ctx->override_mode == USTEER_OVERRIDE_NEVER) {
		set_skip(skip_reason, "override_never");
		return POLICY_ACTION_NONE;
	}
	if (!ctx->cooldown_expired) {
		set_skip(skip_reason, "cooldown");
		return POLICY_ACTION_NONE;
	}
	if (ctx->aggressiveness == 0) {
		set_skip(skip_reason, "aggressiveness_zero");
		return POLICY_ACTION_NONE;
	}

	bss_tm_allowed = ctx->bss_tm_capable && ctx->aggressiveness >= 1 &&
		ctx->forbidden_method != USTEER_FORBID_BSS_TM;
	admission_allowed = ctx->admission_available && ctx->admission_steering_enabled &&
		ctx->forbidden_method != USTEER_FORBID_PROBE_AUTH_ASSOC;
	scan_allowed = ctx->scan_step_available && ctx->rrm_beacon_capable &&
		!ctx->gentler_exhausted_or_unsupported;

	if (ctx->steer_reason == POLICY_STEER_BAND_PREFERENCE) {
		if (ctx->override_mode == USTEER_OVERRIDE_STICKY) {
			set_skip(skip_reason, "sticky_retain");
			return POLICY_ACTION_NONE;
		}
		if (ctx->preferred_method == USTEER_METHOD_PROBE_AUTH_ASSOC && admission_allowed)
			return POLICY_ACTION_ADMISSION_REJECT;
		if (bss_tm_allowed)
			return POLICY_ACTION_BSS_TM_POLITE;
		if (admission_allowed)
			return POLICY_ACTION_ADMISSION_REJECT;
		if (scan_allowed)
			return POLICY_ACTION_BEACON_SCAN;
		set_skip(skip_reason, "no_compatible_action");
		return POLICY_ACTION_NONE;
	}

	if (ctx->steer_reason == POLICY_STEER_CAPACITY_LOAD) {
		if (ctx->override_mode == USTEER_OVERRIDE_STICKY) {
			set_skip(skip_reason, "sticky_retain");
			return POLICY_ACTION_NONE;
		}
		if (ctx->preferred_method == USTEER_METHOD_PROBE_AUTH_ASSOC && admission_allowed)
			return POLICY_ACTION_ADMISSION_REJECT;
		if (bss_tm_allowed)
			return POLICY_ACTION_BSS_TM_POLITE;
		if (admission_allowed)
			return POLICY_ACTION_ADMISSION_REJECT;
		if (scan_allowed)
			return POLICY_ACTION_BEACON_SCAN;
		set_skip(skip_reason, "no_compatible_action_no_force");
		return POLICY_ACTION_NONE;
	}

	/* Signal degradation: strict least-disruptive compatible ladder. */
	if (ctx->override_mode == USTEER_OVERRIDE_STICKY) {
		/* Sticky still allows signal steering, with the margin bias applied
		 * by candidate selection; method choice stays capability aware. */
	}
	if (ctx->preferred_method == USTEER_METHOD_BSS_TM) {
		if (bss_tm_allowed)
			return bss_tm_action(ctx);
		if (admission_allowed)
			return POLICY_ACTION_ADMISSION_REJECT;
		if (scan_allowed)
			return POLICY_ACTION_BEACON_SCAN;
		return choose_forced_or_none(ctx, skip_reason, "no_compatible_action");
	}
	if (ctx->preferred_method == USTEER_METHOD_PROBE_AUTH_ASSOC) {
		if (admission_allowed)
			return POLICY_ACTION_ADMISSION_REJECT;
		if (scan_allowed)
			return POLICY_ACTION_BEACON_SCAN;
		if (bss_tm_allowed)
			return bss_tm_action(ctx);
		return choose_forced_or_none(ctx, skip_reason, "no_compatible_action");
	}

	if (admission_allowed)
		return POLICY_ACTION_ADMISSION_REJECT;
	if (scan_allowed)
		return POLICY_ACTION_BEACON_SCAN;
	if (bss_tm_allowed)
		return bss_tm_action(ctx);
	return choose_forced_or_none(ctx, skip_reason, "no_compatible_action");
}
