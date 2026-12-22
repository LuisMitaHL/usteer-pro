#ifndef USTEER_POLICY_CORE_H
#define USTEER_POLICY_CORE_H

#include "config_core.h"

#include <stdbool.h>
#include <stdint.h>

#define POLICY_REASON_NUM_ASSOC (1u << 0)
#define POLICY_REASON_SIGNAL (1u << 1)
#define POLICY_REASON_BAND (1u << 2)
#define POLICY_REASON_LOAD (1u << 3)

#define USTEER_STICKY_SIGNAL_BIAS 8

struct policy_role_flags {
	bool protected_role;
	bool fallback_only;
};

struct policy_candidate_input {
	int cur_tier;
	int new_tier;
	bool cur_protected;
	bool cur_fallback_only;
	bool new_protected;
	bool new_fallback_only;
	int cur_signal;
	int new_signal;
	int cur_offset;
	int new_offset;
	int signal_diff_threshold;
	int last_resort_signal_diff;
	int coverage_floor;
	bool last_resort_release_active;
	bool has_normal_destination;
	unsigned int reasons;
};

enum policy_candidate_result {
	POLICY_CANDIDATE_OK = 0,
	POLICY_CANDIDATE_INVALID_SIGNAL,
	POLICY_CANDIDATE_PROTECTED_SOURCE,
	POLICY_CANDIDATE_FALLBACK_CAPACITY,
	POLICY_CANDIDATE_FALLBACK_RELEASE,
	POLICY_CANDIDATE_FALLBACK_BETTER_EXISTS,
	POLICY_CANDIDATE_FALLBACK_MARGIN,
	POLICY_CANDIDATE_COVERAGE_FLOOR,
	POLICY_CANDIDATE_TIER_GUARD,
};

enum policy_steer_reason {
	POLICY_STEER_BAND_PREFERENCE = 0,
	POLICY_STEER_CAPACITY_LOAD,
	POLICY_STEER_SIGNAL_DEGRADED,
};

enum policy_action {
	POLICY_ACTION_NONE = 0,
	POLICY_ACTION_ADMISSION_REJECT,
	POLICY_ACTION_BEACON_SCAN,
	POLICY_ACTION_BSS_TM_POLITE,
	POLICY_ACTION_BSS_TM_IMMINENT,
	POLICY_ACTION_FORCED_DISCONNECT,
};

struct policy_action_ctx {
	bool monitor_only;
	enum usteer_override_mode override_mode;
	enum usteer_pref_method preferred_method;
	enum usteer_forbid_method forbidden_method;
	int aggressiveness;
	bool bss_tm_capable;
	bool rrm_beacon_capable;
	bool admission_available;
	bool admission_steering_enabled;
	bool scan_step_available;
	bool allow_imminent;
	enum policy_steer_reason steer_reason;
	bool severely_degraded;
	bool verified_better_candidate;
	bool gentler_exhausted_or_unsupported;
	bool cooldown_expired;
	bool current_protected;
};

struct policy_role_flags policy_role_flags(enum usteer_ap_class role);
bool policy_signal_valid(int signal);
int policy_effective_signal(int signal, int offset);
int policy_required_signal_diff(int base_diff, enum usteer_override_mode mode);
int policy_calc_use_pct(int radio_n_assoc, int capacity_weight, int max_assoc, int radio_load);
bool policy_capacity_candidate_ok(int cur_use_pct, int new_use_pct, int hysteresis,
				  int cur_eff_signal, int new_eff_signal,
				  int max_signal_loss);
bool policy_sustained_overload(bool active, uint64_t active_since, uint64_t now,
			       uint32_t interval_ms);
bool policy_last_resort_release_active(uint64_t left_time, uint64_t now, uint32_t release_s);
enum policy_candidate_result policy_candidate_check(const struct policy_candidate_input *in,
						    unsigned int *out_reasons);
bool policy_force_disconnect_allowed(const struct policy_action_ctx *ctx,
				     const char **skip_reason);
enum policy_action policy_select_action(const struct policy_action_ctx *ctx,
					const char **skip_reason);
const char *policy_action_name(enum policy_action action);

#endif
