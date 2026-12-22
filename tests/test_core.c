#include "../config_core.h"
#include "../policy_core.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int tests_run;

#define CHECK(cond) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		return 1; \
	} \
} while (0)

#define RUN(fn) do { \
	if (fn()) return 1; \
	tests_run++; \
} while (0)

static int test_role_flags(void)
{
	struct policy_role_flags f;

	f = policy_role_flags(USTEER_CLASS_DEFAULT);
	CHECK(!f.protected_role && !f.fallback_only);
	f = policy_role_flags(USTEER_CLASS_DIRECTIONAL);
	CHECK(!f.protected_role && !f.fallback_only);
	f = policy_role_flags(USTEER_CLASS_EDGE);
	CHECK(f.protected_role && !f.fallback_only);
	f = policy_role_flags(USTEER_CLASS_LAST_RESORT);
	CHECK(f.protected_role && f.fallback_only);
	return 0;
}

static int test_candidate_guards(void)
{
	struct policy_candidate_input in;
	unsigned int out = 0;

	memset(&in, 0, sizeof(in));
	in.cur_tier = 3;
	in.new_tier = 1;
	in.cur_signal = -70;
	in.new_signal = -55;
	in.signal_diff_threshold = 8;
	in.reasons = POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_TIER_GUARD);
	CHECK(out == 0);

	in.reasons = POLICY_REASON_SIGNAL | POLICY_REASON_LOAD;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_OK);
	CHECK((out & POLICY_REASON_SIGNAL) != 0);
	CHECK((out & POLICY_REASON_LOAD) == 0);

	/* tier guard does not apply when either tier is 0 */
	in.new_tier = 0;
	in.reasons = POLICY_REASON_LOAD;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_OK);

	/* protected source excluded from capacity pull-back but allowed for signal */
	in.new_tier = 0;
	in.cur_protected = true;
	in.reasons = POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_PROTECTED_SOURCE);
	in.reasons = POLICY_REASON_SIGNAL;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_OK);

	/* edge destination uses its signal offset in ranking/margin */
	memset(&in, 0, sizeof(in));
	in.cur_signal = -70;
	in.new_signal = -64;
	in.cur_offset = 0;
	in.new_offset = 4;
	in.signal_diff_threshold = 8;
	in.reasons = POLICY_REASON_SIGNAL;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_OK);
	CHECK(policy_effective_signal(in.new_signal, in.new_offset) == -60);

	/* last_resort fallback-only guards */
	memset(&in, 0, sizeof(in));
	in.cur_signal = -80;
	in.new_signal = -50;
	in.signal_diff_threshold = 8;
	in.last_resort_signal_diff = 10;
	in.new_fallback_only = true;
	in.reasons = POLICY_REASON_LOAD | POLICY_REASON_NUM_ASSOC;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_FALLBACK_CAPACITY);
	in.reasons = POLICY_REASON_SIGNAL | POLICY_REASON_LOAD;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_OK);
	in.has_normal_destination = true;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_FALLBACK_BETTER_EXISTS);
	in.has_normal_destination = false;
	in.last_resort_release_active = true;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_FALLBACK_RELEASE);
	in.last_resort_release_active = false;
	in.new_signal = -72; /* only 8 dB, needs 10 */
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_FALLBACK_MARGIN);
	in.new_signal = -69; /* 11 dB effective */
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_OK);

	/* coverage floor */
	in.new_fallback_only = false;
	in.new_signal = -90;
	in.coverage_floor = -75;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_COVERAGE_FLOOR);
	in.coverage_floor = 0;
	CHECK(policy_candidate_check(&in, &out) == POLICY_CANDIDATE_OK);
	return 0;
}

static int test_capacity_and_release(void)
{
	CHECK(policy_calc_use_pct(20, 40, 100, 0) == 50);
	CHECK(policy_calc_use_pct(5, 10, 100, 0) == 50);
	CHECK(policy_calc_use_pct(50, 40, 100, 0) == 125);
	CHECK(policy_calc_use_pct(20, 0, 100, 0) == 20);
	CHECK(policy_calc_use_pct(20, 40, 100, 70) == 70);

	/* normalized decrease must honor hysteresis */
	CHECK(policy_capacity_candidate_ok(120, 80, 15, -60, -65, 0));
	CHECK(!policy_capacity_candidate_ok(90, 80, 15, -60, -65, 0));
	CHECK(!policy_capacity_candidate_ok(80, 80, 0, -60, -65, 0));
	CHECK(policy_capacity_candidate_ok(81, 80, 0, -60, -65, 0));

	/* max signal loss is cur_eff - new_eff; stronger candidate always passes */
	CHECK(policy_capacity_candidate_ok(120, 60, 15, -80, -50, 6));
	CHECK(!policy_capacity_candidate_ok(120, 60, 15, -50, -80, 6));
	/* class offset is part of effective signal */
	CHECK(policy_capacity_candidate_ok(120, 60, 15, -50, -55, 6));
	CHECK(!policy_capacity_candidate_ok(120, 60, 15, -50, -64, 6));

	CHECK(!policy_sustained_overload(false, 100, 500, 300));
	CHECK(!policy_sustained_overload(true, 400, 500, 300));
	CHECK(policy_sustained_overload(true, 200, 500, 300));

	CHECK(!policy_last_resort_release_active(0, 100000, 30));
	CHECK(!policy_last_resort_release_active(1000, 100000, 0));
	CHECK(policy_last_resort_release_active(1000, 20000, 30));
	CHECK(!policy_last_resort_release_active(1000, 31000, 30));
	return 0;
}

static struct policy_action_ctx base_action_ctx(void)
{
	struct policy_action_ctx ctx;

	memset(&ctx, 0, sizeof(ctx));
	ctx.override_mode = USTEER_OVERRIDE_AUTO;
	ctx.preferred_method = USTEER_METHOD_ANY;
	ctx.forbidden_method = USTEER_FORBID_NONE;
	ctx.aggressiveness = 4;
	ctx.bss_tm_capable = true;
	ctx.steer_reason = POLICY_STEER_SIGNAL_DEGRADED;
	ctx.severely_degraded = true;
	ctx.verified_better_candidate = true;
	ctx.gentler_exhausted_or_unsupported = false;
	ctx.cooldown_expired = true;
	ctx.current_protected = false;
	return ctx;
}

static int test_action_selection_and_force_guard(void)
{
	struct policy_action_ctx ctx;
	const char *skip = NULL;

	ctx = base_action_ctx();
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);
	/* Aggressiveness 1 is passive pressure: polite BSS-TM is allowed,
	 * imminent escalation and forced disconnect are not. */
	ctx.aggressiveness = 1;
	ctx.allow_imminent = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);
	ctx = base_action_ctx();
	ctx.aggressiveness = 2;
	ctx.allow_imminent = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_IMMINENT);
	ctx.allow_imminent = false;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);

	/* unsupported BSS-TM never selected; passive methods first */
	ctx = base_action_ctx();
	ctx.bss_tm_capable = false;
	ctx.rrm_beacon_capable = true;
	ctx.scan_step_available = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BEACON_SCAN);
	ctx.scan_step_available = false;
	ctx.admission_steering_enabled = true;
	ctx.admission_available = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_ADMISSION_REJECT);

	ctx = base_action_ctx();
	ctx.rrm_beacon_capable = true;
	ctx.scan_step_available = true;
	ctx.admission_steering_enabled = true;
	ctx.admission_available = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_ADMISSION_REJECT);
	ctx.admission_steering_enabled = false;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BEACON_SCAN);
	ctx.scan_step_available = false;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);

	/* Once scan guidance is exhausted, escalate to BSS-TM rather than
	 * looping on beacon scan requests forever. */
	ctx = base_action_ctx();
	ctx.rrm_beacon_capable = true;
	ctx.scan_step_available = true;
	ctx.gentler_exhausted_or_unsupported = true;
	ctx.aggressiveness = 2;
	ctx.allow_imminent = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_IMMINENT);

	/* preferred method overrides passive-first ordering when available */
	ctx = base_action_ctx();
	ctx.preferred_method = USTEER_METHOD_BSS_TM;
	ctx.rrm_beacon_capable = true;
	ctx.scan_step_available = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);
	ctx.preferred_method = USTEER_METHOD_PROBE_AUTH_ASSOC;
	ctx.admission_steering_enabled = true;
	ctx.admission_available = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_ADMISSION_REJECT);

	/* forbidden methods */
	ctx = base_action_ctx();
	ctx.forbidden_method = USTEER_FORBID_BSS_TM;
	ctx.gentler_exhausted_or_unsupported = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_FORCED_DISCONNECT);
	ctx = base_action_ctx();
	ctx.admission_steering_enabled = true;
	ctx.admission_available = true;
	ctx.forbidden_method = USTEER_FORBID_PROBE_AUTH_ASSOC;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);

	/* monitor_only and never are absolute */
	ctx = base_action_ctx();
	ctx.monitor_only = true;
	ctx.gentler_exhausted_or_unsupported = true;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_NONE);
	CHECK(skip && !strcmp(skip, "monitor_only"));
	CHECK(!policy_force_disconnect_allowed(&ctx, &skip));
	ctx = base_action_ctx();
	ctx.override_mode = USTEER_OVERRIDE_NEVER;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_NONE);
	CHECK(!policy_force_disconnect_allowed(&ctx, &skip));

	/* band preference and capacity never force-disconnect */
	ctx = base_action_ctx();
	ctx.gentler_exhausted_or_unsupported = true;
	ctx.steer_reason = POLICY_STEER_BAND_PREFERENCE;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);
	ctx.bss_tm_capable = false;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_NONE);
	CHECK(!policy_force_disconnect_allowed(&ctx, &skip));
	ctx = base_action_ctx();
	ctx.gentler_exhausted_or_unsupported = true;
	ctx.steer_reason = POLICY_STEER_CAPACITY_LOAD;
	ctx.bss_tm_capable = false;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_NONE);
	CHECK(!policy_force_disconnect_allowed(&ctx, &skip));
	ctx.bss_tm_capable = true;
	ctx.aggressiveness = 4;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);

	/* sticky skips band/capacity, still steers degraded signal */
	ctx = base_action_ctx();
	ctx.override_mode = USTEER_OVERRIDE_STICKY;
	ctx.steer_reason = POLICY_STEER_BAND_PREFERENCE;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_NONE);
	ctx.steer_reason = POLICY_STEER_CAPACITY_LOAD;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_NONE);
	ctx.steer_reason = POLICY_STEER_SIGNAL_DEGRADED;
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_BSS_TM_POLITE);
	CHECK(policy_required_signal_diff(8, USTEER_OVERRIDE_STICKY) == 16);
	CHECK(policy_required_signal_diff(8, USTEER_OVERRIDE_AUTO) == 8);

	/* forced disconnect guards: every condition must hold */
	ctx = base_action_ctx();
	ctx.bss_tm_capable = false;
	ctx.gentler_exhausted_or_unsupported = true;
	CHECK(policy_force_disconnect_allowed(&ctx, &skip));
	CHECK(policy_select_action(&ctx, &skip) == POLICY_ACTION_FORCED_DISCONNECT);
	{
		struct policy_action_ctx bad;

		bad = ctx; bad.severely_degraded = false;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.verified_better_candidate = false;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.current_protected = true;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.gentler_exhausted_or_unsupported = false;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.cooldown_expired = false;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.aggressiveness = 3;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.forbidden_method = USTEER_FORBID_KICK;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.steer_reason = POLICY_STEER_CAPACITY_LOAD;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
		bad = ctx; bad.steer_reason = POLICY_STEER_BAND_PREFERENCE;
		CHECK(!policy_force_disconnect_allowed(&bad, &skip));
	}
	return 0;
}

static int test_config_schema_and_parsing(void)
{
	struct usteer_config cfg;
	uint8_t mac[6], parsed[6];
	int level = -1;
	size_t i, j;
	const struct usteer_cfg_option_def *def;
	const struct usteer_cfg_profile_def *prof;
	const struct usteer_mac_override *ov;

	for (i = 0; i < usteer_cfg_schema_count; i++) {
		CHECK(usteer_cfg_schema[i].name && usteer_cfg_schema[i].description);
		CHECK(usteer_cfg_schema[i].group);
		for (j = i + 1; j < usteer_cfg_schema_count; j++)
			CHECK(strcmp(usteer_cfg_schema[i].name, usteer_cfg_schema[j].name) != 0);
	}
	CHECK(usteer_cfg_schema_find("monitor_only") != NULL);
	CHECK(usteer_cfg_schema_find("mac_overrides") != NULL);
	CHECK(usteer_cfg_schema_find("ap_classes") != NULL);
	CHECK(usteer_cfg_schema_find("ap_class_radios") != NULL);
	CHECK(usteer_cfg_schema_find("hostname") != NULL);
	CHECK(usteer_cfg_schema_find("aggressive_disassoc_timer") == NULL);

	usteer_config_defaults(&cfg);
	CHECK(strcmp(usteer_cfg_active_profile(&cfg), "balanced") == 0);
	CHECK(cfg.monitor_only == false);
	CHECK(cfg.capacity_hysteresis == 15);
	CHECK(cfg.last_resort_release == 0);

	/* every profile option references a canonical option and valid value,
	 * and applying the profile values activates exactly that profile */
	for (i = 0; i < usteer_cfg_profile_count; i++) {
		prof = &usteer_cfg_profiles[i];
		usteer_config_defaults(&cfg);
		for (j = 0; j < prof->n_options; j++) {
			char *ptr;
			char *end = NULL;
			long long v;

			def = usteer_cfg_schema_find(prof->options[j].name);
			CHECK(def != NULL);
			ptr = (char *)&cfg + def->offset;
			switch (def->type) {
			case USTEER_CFG_BOOL:
				*(bool *)ptr = !strcmp(prof->options[j].value, "1") ||
					!strcmp(prof->options[j].value, "true");
				break;
			case USTEER_CFG_U32:
				v = strtoll(prof->options[j].value, &end, 10);
				CHECK(end && *end == 0 && v >= 0 && v <= UINT32_MAX);
				CHECK(usteer_cfg_validate_u32(def, (uint32_t)v));
				*(uint32_t *)ptr = (uint32_t)v;
				break;
			case USTEER_CFG_I32:
				v = strtoll(prof->options[j].value, &end, 10);
				CHECK(end && *end == 0 && v >= INT32_MIN && v <= INT32_MAX);
				CHECK(usteer_cfg_validate_i32(def, (int32_t)v));
				*(int32_t *)ptr = (int32_t)v;
				break;
			default:
				CHECK(0);
				break;
			}
		}
		CHECK(usteer_cfg_profile_applies(&cfg, prof));
		CHECK(strcmp(usteer_cfg_active_profile(&cfg), prof->name) == 0);
	}
	CHECK(usteer_cfg_profile_find("monitor_only") != NULL);
	CHECK(usteer_cfg_profile_find("balanced") != NULL);
	CHECK(usteer_cfg_profile_find("temporary") != NULL);
	CHECK(usteer_cfg_profile_find("high_density") != NULL);
	CHECK(usteer_cfg_profile_find("legacy_iot") != NULL);

	def = usteer_cfg_schema_find("aggressiveness");
	CHECK(usteer_cfg_validate_u32(def, 4));
	CHECK(!usteer_cfg_validate_u32(def, 5));
	def = usteer_cfg_schema_find("last_resort_signal_diff");
	CHECK(usteer_cfg_validate_i32(def, 60));
	CHECK(!usteer_cfg_validate_i32(def, -1));

	/* AP class flag presets and explicit overrides */
	{
		struct usteer_ap_class_cfg c;
		bool prot, fallback;

		memset(&c, 0, sizeof(c));
		c.role_auto = true;
		usteer_ap_class_effective_flags(&c, &prot, &fallback);
		CHECK(!prot && !fallback);
		c.role_auto = false;
		c.role_set = true;
		c.role = USTEER_CLASS_EDGE;
		usteer_ap_class_effective_flags(&c, &prot, &fallback);
		CHECK(prot && !fallback);
		c.role = USTEER_CLASS_LAST_RESORT;
		usteer_ap_class_effective_flags(&c, &prot, &fallback);
		CHECK(prot && fallback);
		c.protected_set = true;
		c.protected_role = false;
		usteer_ap_class_effective_flags(&c, &prot, &fallback);
		CHECK(!prot && fallback);
		c.fallback_only_set = true;
		c.fallback_only = false;
		usteer_ap_class_effective_flags(&c, &prot, &fallback);
		CHECK(!prot && !fallback);
	}

	/* robust MAC parsing */
	CHECK(usteer_mac_parse("AA:bb:Cc:01:02:ff", mac));
	CHECK(mac[0] == 0xaa && mac[1] == 0xbb && mac[5] == 0xff);
	CHECK(usteer_mac_parse("aa-bb-cc-01-02-ff", parsed));
	CHECK(!memcmp(mac, parsed, 6));
	CHECK(!usteer_mac_parse("aa:bb:cc:01:02", mac));
	CHECK(!usteer_mac_parse("aa:bb:cc:01:02:zz", mac));
	CHECK(!usteer_mac_parse("aa:bb-cc:01:02:ff", mac));
	CHECK(!usteer_mac_parse(NULL, mac));
	CHECK(usteer_mac_equal_str("AA:BB:CC:01:02:FF", mac));
	{
		char out[18];
		usteer_mac_format(mac, out);
		CHECK(!strcmp(out, "aa:bb:cc:01:02:ff"));
	}

	/* CSV/aggressiveness parser fixed varargs bug */
	CHECK(usteer_aggr_entry_parse("AA:bb:CC:01:02:ff,3", parsed, &level));
	CHECK(!memcmp(mac, parsed, 6) && level == 3);
	CHECK(usteer_aggr_entry_parse(" aa:bb:cc:01:02:ff , 4 ", parsed, &level));
	CHECK(level == 4);
	CHECK(usteer_aggr_entry_parse("aa:bb:cc:01:02:ff,4", parsed, &level));
	CHECK(level == 4);
	CHECK(!usteer_aggr_entry_parse("aa:bb:cc:01:02:ff,5", parsed, &level));
	CHECK(!usteer_aggr_entry_parse("aa:bb:cc:01:02:ff", parsed, &level));

	/* overrides enum validation and lookup */
	{
		struct usteer_mac_override a, b;
		enum usteer_override_mode mode;
		enum usteer_pref_method pref;
		enum usteer_forbid_method forbid;
		enum usteer_ap_class role;

		CHECK(usteer_override_mode_parse("sticky", &mode) && mode == USTEER_OVERRIDE_STICKY);
		CHECK(!usteer_override_mode_parse("x", &mode));
		CHECK(usteer_pref_method_parse("probe_auth_assoc", &pref) &&
		      pref == USTEER_METHOD_PROBE_AUTH_ASSOC);
		CHECK(usteer_forbid_method_parse("kick", &forbid) && forbid == USTEER_FORBID_KICK);
		CHECK(usteer_ap_class_role_parse("last_resort", &role) && role == USTEER_CLASS_LAST_RESORT);
		CHECK(!usteer_ap_class_role_parse("auto", &role));

		usteer_config_defaults(&cfg);
		usteer_mac_override_defaults(&a);
		memcpy(a.mac, mac, 6);
		a.mode = USTEER_OVERRIDE_STICKY;
		a.aggressiveness = 2;
		CHECK(usteer_mac_override_validate(&a));
		cfg.mac_overrides[cfg.n_mac_overrides++] = a;
		CHECK(usteer_mac_override_lookup(&cfg, mac, &ov) && ov->mode == USTEER_OVERRIDE_STICKY);
		b = a;
		b.aggressiveness = 5;
		CHECK(!usteer_mac_override_validate(&b));
	}
	return 0;
}

int main(void)
{
	RUN(test_role_flags);
	RUN(test_candidate_guards);
	RUN(test_capacity_and_release);
	RUN(test_action_selection_and_force_guard);
	RUN(test_config_schema_and_parsing);
	printf("All %d pure core test groups passed.\n", tests_run);
	return 0;
}
