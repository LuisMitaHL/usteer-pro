#ifndef USTEER_CONFIG_CORE_H
#define USTEER_CONFIG_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define USTEER_SCHEMA_VERSION 1
#define USTEER_MAX_STR_LIST 64
#define USTEER_MAX_AP_CLASSES 32
#define USTEER_MAX_AP_CLASS_RADIOS 32
#define USTEER_MAX_MAC_OVERRIDES 64
#define USTEER_MAX_AGGR_MACS 64

#define USTEER_MAX_SSID_LEN 32
#define USTEER_MAX_IFNAME_LEN 32
#define USTEER_MAX_EVENT_NAME_LEN 32
#define USTEER_MAX_CLASS_NAME_LEN 64
#define USTEER_MAX_RADIO_NAME_LEN 32
#define USTEER_MAX_SCRIPT_LEN 255
#define USTEER_MAX_HOSTNAME_LEN 127

enum usteer_ap_class {
	USTEER_CLASS_DEFAULT = 0,
	USTEER_CLASS_DIRECTIONAL,
	USTEER_CLASS_EDGE,
	USTEER_CLASS_LAST_RESORT,
	USTEER_CLASS_MAX,
};

enum usteer_override_mode {
	USTEER_OVERRIDE_AUTO = 0,
	USTEER_OVERRIDE_NEVER,
	USTEER_OVERRIDE_STICKY,
};

enum usteer_pref_method {
	USTEER_METHOD_ANY = 0,
	USTEER_METHOD_BSS_TM,
	USTEER_METHOD_PROBE_AUTH_ASSOC,
};

enum usteer_forbid_method {
	USTEER_FORBID_NONE = 0,
	USTEER_FORBID_BSS_TM,
	USTEER_FORBID_PROBE_AUTH_ASSOC,
	USTEER_FORBID_KICK,
};

struct usteer_ap_class_cfg {
	char name[USTEER_MAX_CLASS_NAME_LEN];
	int tier;
	bool tier_auto;
	bool tier_set;
	int capacity_weight;
	bool capacity_weight_auto;
	bool capacity_weight_set;
	enum usteer_ap_class role;
	bool role_auto;
	bool role_set;
	int signal_offset;
	bool signal_offset_set;
	bool protected_role;
	bool protected_set;
	bool fallback_only;
	bool fallback_only_set;
};

struct usteer_ap_class_radio_cfg {
	char radio[USTEER_MAX_RADIO_NAME_LEN];
	char ap_class[USTEER_MAX_CLASS_NAME_LEN];
};

struct usteer_mac_override {
	uint8_t mac[6];
	enum usteer_override_mode mode;
	enum usteer_pref_method preferred_method;
	enum usteer_forbid_method forbidden_method;
	int aggressiveness; /* -1 inherits global/legacy list */
};

struct usteer_aggr_mac {
	uint8_t mac[6];
	int level;
};

struct usteer_config {
	bool syslog;
	uint32_t debug_level;
	bool ipv6;
	bool local_mode;
	bool monitor_only;

	bool assoc_steering;
	bool probe_steering;
	uint32_t sta_block_timeout;
	uint32_t local_sta_timeout;
	uint32_t local_sta_update;
	uint32_t max_retry_band;
	uint32_t seen_policy_timeout;
	uint32_t measurement_report_timeout;
	uint32_t max_neighbor_reports;
	uint32_t band_steering_threshold;
	uint32_t load_balancing_threshold;
	uint32_t remote_update_interval;
	uint32_t remote_node_timeout;
	uint32_t aggressiveness;
	uint32_t reassociation_delay;
	uint32_t min_snr_kick_delay;
	int32_t min_snr;
	uint32_t min_connect_snr;
	int32_t signal_diff_threshold;
	uint32_t steer_reject_timeout;
	int32_t roam_scan_snr;
	uint32_t roam_process_timeout;
	uint32_t roam_scan_tries;
	uint32_t roam_scan_timeout;
	uint32_t roam_scan_interval;
	int32_t roam_trigger_snr;
	uint32_t roam_trigger_interval;
	uint32_t roam_kick_delay;
	uint32_t band_steering_interval;
	int32_t band_steering_min_snr;
	int32_t band_steering_signal_threshold;
	uint32_t link_measurement_interval;
	uint32_t roam_beacon_req_interval;
	uint32_t initial_connect_delay;
	bool load_kick_enabled;
	uint32_t load_kick_threshold;
	uint32_t load_kick_delay;
	uint32_t load_kick_min_clients;
	uint32_t load_kick_reason_code;
	uint32_t ap_class_weighting;
	bool ap_class_band_gating;
	uint32_t capacity_hysteresis;
	uint32_t capacity_max_signal_loss;
	int32_t coverage_floor;
	int32_t edge_signal_offset;
	int32_t last_resort_signal_diff;
	uint32_t last_resort_release;
	uint32_t pull_back_interval;

	char node_up_script[USTEER_MAX_SCRIPT_LEN + 1];
	char hostname[USTEER_MAX_HOSTNAME_LEN + 1];

	char ssid_list[USTEER_MAX_STR_LIST][USTEER_MAX_SSID_LEN + 1];
	int n_ssid_list;
	char interfaces[USTEER_MAX_STR_LIST][USTEER_MAX_IFNAME_LEN + 1];
	int n_interfaces;
	char event_log_types[USTEER_MAX_STR_LIST][USTEER_MAX_EVENT_NAME_LEN + 1];
	int n_event_log_types;
	uint32_t event_log_mask;

	struct usteer_aggr_mac aggr_macs[USTEER_MAX_AGGR_MACS];
	int n_aggr_macs;

	struct usteer_ap_class_cfg ap_classes[USTEER_MAX_AP_CLASSES];
	int n_ap_classes;
	struct usteer_ap_class_radio_cfg ap_class_radios[USTEER_MAX_AP_CLASS_RADIOS];
	int n_ap_class_radios;
	struct usteer_mac_override mac_overrides[USTEER_MAX_MAC_OVERRIDES];
	int n_mac_overrides;
};

enum usteer_cfg_type {
	USTEER_CFG_BOOL = 0,
	USTEER_CFG_U32,
	USTEER_CFG_I32,
	USTEER_CFG_STRING,
	USTEER_CFG_STRING_ARRAY,
	USTEER_CFG_AP_CLASSES,
	USTEER_CFG_AP_CLASS_RADIOS,
	USTEER_CFG_MAC_OVERRIDES,
};

struct usteer_cfg_option_def {
	const char *name;
	enum usteer_cfg_type type;
	const char *group;
	bool advanced;
	const char *unit;
	bool has_min;
	int64_t min;
	bool has_max;
	int64_t max;
	size_t max_len;
	const char *description;
	size_t offset;
	union {
		bool b;
		uint32_t u;
		int32_t i;
		const char *s;
	} def;
};

#define USTEER_CFG_BOOL_OPT(_name, _group, _adv, _field, _def, _desc) \
	{ .name = #_name, .type = USTEER_CFG_BOOL, .group = _group, .advanced = _adv, \
	  .unit = NULL, .has_min = false, .min = 0, .has_max = false, .max = 0, .max_len = 0, \
	  .description = _desc, .offset = offsetof(struct usteer_config, _field), .def.b = _def }
#define USTEER_CFG_U32_OPT(_name, _group, _adv, _field, _def, _min, _max, _unit, _desc) \
	{ .name = #_name, .type = USTEER_CFG_U32, .group = _group, .advanced = _adv, \
	  .unit = _unit, .has_min = true, .min = _min, .has_max = true, .max = _max, .max_len = 0, \
	  .description = _desc, .offset = offsetof(struct usteer_config, _field), .def.u = _def }
#define USTEER_CFG_I32_OPT(_name, _group, _adv, _field, _def, _min, _max, _unit, _desc) \
	{ .name = #_name, .type = USTEER_CFG_I32, .group = _group, .advanced = _adv, \
	  .unit = _unit, .has_min = true, .min = _min, .has_max = true, .max = _max, .max_len = 0, \
	  .description = _desc, .offset = offsetof(struct usteer_config, _field), .def.i = _def }
#define USTEER_CFG_STRING_OPT(_name, _group, _adv, _field, _def, _maxlen, _desc) \
	{ .name = #_name, .type = USTEER_CFG_STRING, .group = _group, .advanced = _adv, \
	  .unit = NULL, .has_min = false, .min = 0, .has_max = false, .max = 0, .max_len = _maxlen, \
	  .description = _desc, .offset = offsetof(struct usteer_config, _field), .def.s = _def }
#define USTEER_CFG_ARRAY_OPT(_name, _type, _group, _adv, _field, _desc) \
	{ .name = #_name, .type = _type, .group = _group, .advanced = _adv, \
	  .unit = NULL, .has_min = false, .min = 0, .has_max = false, .max = 0, .max_len = 0, \
	  .description = _desc, .offset = offsetof(struct usteer_config, _field), .def.s = NULL }
#define USTEER_CFG_NAMED_ARRAY_OPT(_name, _type, _group, _adv, _field, _desc) \
	{ .name = _name, .type = _type, .group = _group, .advanced = _adv, \
	  .unit = NULL, .has_min = false, .min = 0, .has_max = false, .max = 0, .max_len = 0, \
	  .description = _desc, .offset = offsetof(struct usteer_config, _field), .def.s = NULL }

struct usteer_cfg_profile_option {
	const char *name;
	const char *value;
};

struct usteer_cfg_profile_def {
	const char *name;
	const char *title;
	const char *description;
	const struct usteer_cfg_profile_option *options;
	size_t n_options;
};

extern const struct usteer_cfg_option_def usteer_cfg_schema[];
extern const size_t usteer_cfg_schema_count;
extern const struct usteer_cfg_profile_def usteer_cfg_profiles[];
extern const size_t usteer_cfg_profile_count;

void usteer_config_defaults(struct usteer_config *cfg);
const struct usteer_cfg_option_def *usteer_cfg_schema_find(const char *name);
const struct usteer_cfg_profile_def *usteer_cfg_profile_find(const char *name);
bool usteer_cfg_validate_u32(const struct usteer_cfg_option_def *def, uint32_t value);
bool usteer_cfg_validate_i32(const struct usteer_cfg_option_def *def, int32_t value);
bool usteer_mac_parse(const char *str, uint8_t out[6]);
void usteer_mac_format(const uint8_t mac[6], char out[18]);
bool usteer_mac_equal_str(const char *str, const uint8_t mac[6]);
bool usteer_aggr_entry_parse(const char *str, uint8_t mac[6], int *level);

const char *usteer_ap_class_role_name(enum usteer_ap_class role);
bool usteer_ap_class_role_parse(const char *name, enum usteer_ap_class *role);
void usteer_ap_class_effective_flags(const struct usteer_ap_class_cfg *c,
				     bool *protected_role, bool *fallback_only);
const char *usteer_override_mode_name(enum usteer_override_mode mode);
bool usteer_override_mode_parse(const char *name, enum usteer_override_mode *mode);
const char *usteer_pref_method_name(enum usteer_pref_method method);
bool usteer_pref_method_parse(const char *name, enum usteer_pref_method *method);
const char *usteer_forbid_method_name(enum usteer_forbid_method method);
bool usteer_forbid_method_parse(const char *name, enum usteer_forbid_method *method);
void usteer_mac_override_defaults(struct usteer_mac_override *ov);
bool usteer_mac_override_validate(const struct usteer_mac_override *ov);
bool usteer_mac_override_lookup(const struct usteer_config *cfg, const uint8_t mac[6],
				const struct usteer_mac_override **out);
bool usteer_cfg_profile_applies(const struct usteer_config *cfg,
				const struct usteer_cfg_profile_def *profile);
const char *usteer_cfg_active_profile(const struct usteer_config *cfg);

#endif
