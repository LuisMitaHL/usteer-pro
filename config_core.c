#include "config_core.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const struct usteer_cfg_option_def usteer_cfg_schema[] = {
	USTEER_CFG_BOOL_OPT(syslog, "logging", false, syslog, true,
		"Log daemon events to syslog."),
	USTEER_CFG_U32_OPT(debug_level, "logging", true, debug_level, 0, 0, 5, "level",
		"Debug verbosity (0 fatal .. 5 debug)."),
	USTEER_CFG_BOOL_OPT(ipv6, "network", true, ipv6, true,
		"Use IPv6 multicast for local/remote node communication (recommended; IPv4 fallback broadcasts)."),
	USTEER_CFG_BOOL_OPT(local_mode, "network", true, local_mode, false,
		"Disable remote-node coordination and operate as a standalone AP."),
	USTEER_CFG_STRING_OPT(hostname, "general", false, hostname, "", USTEER_MAX_HOSTNAME_LEN,
		"Host name advertised to remote usteer-pro peers."),
	USTEER_CFG_BOOL_OPT(monitor_only, "safety", false, monitor_only, false,
		"Monitor only: never steer, disassociate, kick or ask clients to scan."),
	USTEER_CFG_ARRAY_OPT(interfaces, USTEER_CFG_STRING_ARRAY, "network", true, interfaces,
		"Network interfaces used for remote peer multicast."),
	USTEER_CFG_ARRAY_OPT(ssid_list, USTEER_CFG_STRING_ARRAY, "general", true, ssid_list,
		"SSIDs handled by this instance; empty handles every SSID."),
	USTEER_CFG_ARRAY_OPT(event_log_types, USTEER_CFG_STRING_ARRAY, "logging", true, event_log_types,
		"Event types logged/notified; empty derives defaults from debug_level."),
	USTEER_CFG_STRING_OPT(node_up_script, "general", true, node_up_script, "", USTEER_MAX_SCRIPT_LEN,
		"Optional executable run when a local node becomes ready."),
	USTEER_CFG_NAMED_ARRAY_OPT("aggressiveness_mac_list", USTEER_CFG_STRING_ARRAY, "overrides", true,
		aggr_macs, "Legacy per-MAC aggressiveness entries formatted mac,level."),
	USTEER_CFG_ARRAY_OPT(ap_classes, USTEER_CFG_AP_CLASSES, "ap_classes", false, ap_classes,
		"Named AP classes: {name,tier,capacity_weight,role,signal_offset}."),
	USTEER_CFG_ARRAY_OPT(ap_class_radios, USTEER_CFG_AP_CLASS_RADIOS, "ap_classes", true,
		ap_class_radios, "Explicit radio to AP class assignments: {radio,ap_class}."),
	USTEER_CFG_ARRAY_OPT(mac_overrides, USTEER_CFG_MAC_OVERRIDES, "overrides", false, mac_overrides,
		"Per-MAC steering overrides."),

	USTEER_CFG_BOOL_OPT(probe_steering, "steering", false, probe_steering, false,
		"Deny probe requests from clients when a clearly better candidate exists."),
	USTEER_CFG_BOOL_OPT(assoc_steering, "steering", false, assoc_steering, false,
		"Deny association requests from clients when a clearly better candidate exists."),
	USTEER_CFG_U32_OPT(sta_block_timeout, "steering", true, sta_block_timeout, 30000, 0, 3600000, "ms",
		"Duration for which a rejected probe/auth/association attempt is remembered."),
	USTEER_CFG_U32_OPT(local_sta_timeout, "roaming", true, local_sta_timeout, 120000, 0, 86400000, "ms",
		"Drop local station state after this inactivity period."),
	USTEER_CFG_U32_OPT(local_sta_update, "roaming", true, local_sta_update, 1000, 100, 3600000, "ms",
		"Hostapd station polling interval."),
	USTEER_CFG_U32_OPT(max_retry_band, "steering", true, max_retry_band, 5, 0, 100, "tries",
		"Maximum band-steering retries before a client is considered to ignore band preference."),
	USTEER_CFG_U32_OPT(seen_policy_timeout, "steering", true, seen_policy_timeout, 30000, 0, 86400000, "ms",
		"Maximum age of station measurements used for steering decisions."),
	USTEER_CFG_U32_OPT(measurement_report_timeout, "roaming", true, measurement_report_timeout, 120000, 1000, 86400000, "ms",
		"Maximum age of measurement reports."),
	USTEER_CFG_U32_OPT(max_neighbor_reports, "steering", true, max_neighbor_reports, 8, 0, 64, "entries",
		"Maximum number of neighbor reports sent in one BSS-TM request."),
	USTEER_CFG_U32_OPT(band_steering_threshold, "band_steering", false, band_steering_threshold, 5, 0, 100, "clients",
		"Minimum local client count before band steering prefers a higher band."),
	USTEER_CFG_U32_OPT(load_balancing_threshold, "load_balancing", true, load_balancing_threshold, 0, 0, 100, "clients",
		"Minimum client-count difference for load-aware candidate selection (0 disables)."),
	USTEER_CFG_U32_OPT(remote_update_interval, "network", true, remote_update_interval, 1000, 100, 3600000, "ms",
		"Interval for advertising local node state to peers."),
	USTEER_CFG_U32_OPT(remote_node_timeout, "network", true, remote_node_timeout, 10, 1, 3600, "s",
		"Expire remote node state after this period without updates."),
	USTEER_CFG_U32_OPT(aggressiveness, "steering", false, aggressiveness, 3, 0, 4, "level",
		"Default steering aggressiveness: 0 off, 1 passive, 2 BSS-TM imminent, 3 +timer, 4 forced-disconnect allowed only by policy guards."),
	USTEER_CFG_U32_OPT(reassociation_delay, "steering", true, reassociation_delay, 30, 0, 3600, "s",
		"Recommended reassociation delay advertised in BSS-TM requests."),
	USTEER_CFG_U32_OPT(min_snr_kick_delay, "roaming", true, min_snr_kick_delay, 5000, 0, 3600000, "ms",
		"How long a client must remain below min_snr before signal steering acts."),
	USTEER_CFG_I32_OPT(min_snr, "roaming", false, min_snr, 0, -120, 60, "dB",
		"Minimum acceptable signal/SNR for connected clients (0 disables)."),
	USTEER_CFG_U32_OPT(min_connect_snr, "roaming", true, min_connect_snr, 0, 0, 120, "dB",
		"Minimum SNR required for admission steering (0 disables)."),
	USTEER_CFG_I32_OPT(signal_diff_threshold, "steering", false, signal_diff_threshold, 8, 0, 60, "dB",
		"Signal advantage a candidate must provide before steering."),
	USTEER_CFG_U32_OPT(steer_reject_timeout, "steering", true, steer_reject_timeout, 60000, 0, 3600000, "ms",
		"Cooldown after a rejected or ignored steering request."),
	USTEER_CFG_I32_OPT(roam_scan_snr, "roaming", false, roam_scan_snr, -65, -120, 0, "dB",
		"Trigger client scanning/roaming below this signal (0 disables)."),
	USTEER_CFG_U32_OPT(roam_process_timeout, "roaming", true, roam_process_timeout, 5000, 100, 600000, "ms",
		"Time allowed for a client to respond to a BSS-TM request."),
	USTEER_CFG_U32_OPT(roam_scan_tries, "roaming", true, roam_scan_tries, 3, 0, 100, "tries",
		"Maximum scan/roam retry attempts."),
	USTEER_CFG_U32_OPT(roam_scan_timeout, "roaming", true, roam_scan_timeout, 0, 0, 600000, "ms",
		"Optional scan duration override."),
	USTEER_CFG_U32_OPT(roam_scan_interval, "roaming", true, roam_scan_interval, 20000, 0, 3600000, "ms",
		"Minimum interval between client scan requests."),
	USTEER_CFG_I32_OPT(roam_trigger_snr, "roaming", false, roam_trigger_snr, 0, -120, 60, "dB",
		"Trigger roaming below this signal (0 disables)."),
	USTEER_CFG_U32_OPT(roam_trigger_interval, "roaming", true, roam_trigger_interval, 30000, 0, 3600000, "ms",
		"Minimum interval between roam trigger attempts."),
	USTEER_CFG_U32_OPT(roam_kick_delay, "roaming", true, roam_kick_delay, 10000, 0, 3600000, "ms",
		"Delay before a disconnected client is eligible for association steering again."),
	USTEER_CFG_U32_OPT(band_steering_interval, "band_steering", false, band_steering_interval, 30000, 0, 3600000, "ms",
		"Band-steering evaluation interval (0 disables)."),
	USTEER_CFG_I32_OPT(band_steering_min_snr, "band_steering", false, band_steering_min_snr, -60, -120, 60, "dB",
		"Minimum 5 GHz signal for band steering consideration."),
	USTEER_CFG_I32_OPT(band_steering_signal_threshold, "band_steering", true, band_steering_signal_threshold, 5, 0, 60, "dB",
		"Required signal difference for band-steering decisions."),
	USTEER_CFG_U32_OPT(link_measurement_interval, "roaming", true, link_measurement_interval, 30000, 0, 3600000, "ms",
		"Interval for 802.11k link measurement requests (0 disables)."),
	USTEER_CFG_U32_OPT(roam_beacon_req_interval, "roaming", true, roam_beacon_req_interval, 2000, 0, 3600000, "ms",
		"Minimum interval between 802.11k beacon requests."),
	USTEER_CFG_U32_OPT(initial_connect_delay, "steering", true, initial_connect_delay, 0, 0, 3600000, "ms",
		"Delay before steering newly connected clients."),
	USTEER_CFG_BOOL_OPT(load_kick_enabled, "load_balancing", false, load_kick_enabled, false,
		"Enable load/capacity steering attempts (never forced-disconnects for load alone)."),
	USTEER_CFG_U32_OPT(load_kick_threshold, "load_balancing", true, load_kick_threshold, 75, 0, 100, "%",
		"Channel/radio load percentage that triggers load steering."),
	USTEER_CFG_U32_OPT(load_kick_delay, "load_balancing", true, load_kick_delay, 10000, 0, 3600000, "ms",
		"How long load must remain above threshold before load steering acts."),
	USTEER_CFG_U32_OPT(load_kick_min_clients, "load_balancing", true, load_kick_min_clients, 10, 0, 1000, "clients",
		"Minimum clients on a radio before load steering acts."),
	USTEER_CFG_U32_OPT(load_kick_reason_code, "load_balancing", true, load_kick_reason_code, 5, 0, 65535, "code",
		"BSS-TM/steering reason code used for load-triggered requests."),
	USTEER_CFG_U32_OPT(ap_class_weighting, "ap_classes", false, ap_class_weighting, 0, 0, 100, "%",
		"Weight of class capacity in candidate ranking (0 disables class weighting)."),
	USTEER_CFG_BOOL_OPT(ap_class_band_gating, "ap_classes", false, ap_class_band_gating, false,
		"Prefer same-band candidates unless the cross-band candidate is clearly better."),
	USTEER_CFG_U32_OPT(capacity_hysteresis, "ap_classes", true, capacity_hysteresis, 15, 0, 1000, "%",
		"Required normalized load difference before capacity pull-back or load candidate preference."),
	USTEER_CFG_U32_OPT(capacity_max_signal_loss, "ap_classes", true, capacity_max_signal_loss, 0, 0, 60, "dB",
		"Maximum allowed signal loss for capacity pull-back (0 disables the cap)."),
	USTEER_CFG_I32_OPT(coverage_floor, "ap_classes", true, coverage_floor, 0, -120, 0, "dB",
		"Absolute signal floor for destination candidates (0 disables)."),
	USTEER_CFG_I32_OPT(edge_signal_offset, "ap_classes", true, edge_signal_offset, 0, -30, 30, "dB",
		"Optional signal offset added for edge-class destinations."),
	USTEER_CFG_I32_OPT(last_resort_signal_diff, "ap_classes", true, last_resort_signal_diff, 0, 0, 60, "dB",
		"Signal margin required to enter a last_resort radio (0 uses signal_diff_threshold)."),
	USTEER_CFG_U32_OPT(last_resort_release, "ap_classes", true, last_resort_release, 0, 0, 86400, "s",
		"Hold time after leaving a last_resort radio before re-entry."),
	USTEER_CFG_U32_OPT(pull_back_interval, "ap_classes", true, pull_back_interval, 30000, 0, 3600000, "ms",
		"How long normalized overload must persist before capacity pull-back."),
};

const size_t usteer_cfg_schema_count = sizeof(usteer_cfg_schema) / sizeof(usteer_cfg_schema[0]);

static const struct usteer_cfg_profile_option balanced_options[] = {
	{ "monitor_only", "0" },
	{ "assoc_steering", "0" },
	{ "probe_steering", "0" },
	{ "aggressiveness", "3" },
	{ "band_steering_threshold", "5" },
	{ "band_steering_interval", "30000" },
	{ "load_balancing_threshold", "0" },
	{ "load_kick_enabled", "0" },
	{ "ap_class_weighting", "0" },
	{ "ap_class_band_gating", "0" },
	{ "capacity_hysteresis", "15" },
	{ "capacity_max_signal_loss", "0" },
	{ "pull_back_interval", "30000" },
	{ "signal_diff_threshold", "8" },
	{ "steer_reject_timeout", "60000" },
	{ "coverage_floor", "0" },
	{ "last_resort_signal_diff", "0" },
	{ "last_resort_release", "0" },
};

static const struct usteer_cfg_profile_option temporary_options[] = {
	{ "monitor_only", "0" },
	{ "assoc_steering", "1" },
	{ "probe_steering", "1" },
	{ "aggressiveness", "3" },
	{ "band_steering_threshold", "3" },
	{ "band_steering_interval", "15000" },
	{ "load_balancing_threshold", "2" },
	{ "load_kick_enabled", "0" },
	{ "ap_class_weighting", "50" },
	{ "ap_class_band_gating", "0" },
	{ "capacity_hysteresis", "10" },
	{ "capacity_max_signal_loss", "8" },
	{ "pull_back_interval", "15000" },
	{ "signal_diff_threshold", "6" },
	{ "steer_reject_timeout", "30000" },
	{ "coverage_floor", "0" },
	{ "last_resort_signal_diff", "6" },
	{ "last_resort_release", "5" },
};

static const struct usteer_cfg_profile_option high_density_options[] = {
	{ "monitor_only", "0" },
	{ "assoc_steering", "1" },
	{ "probe_steering", "1" },
	{ "aggressiveness", "3" },
	{ "band_steering_threshold", "3" },
	{ "band_steering_interval", "20000" },
	{ "load_balancing_threshold", "1" },
	{ "load_kick_enabled", "0" },
	{ "ap_class_weighting", "60" },
	{ "ap_class_band_gating", "1" },
	{ "capacity_hysteresis", "10" },
	{ "capacity_max_signal_loss", "6" },
	{ "pull_back_interval", "10000" },
	{ "signal_diff_threshold", "6" },
	{ "steer_reject_timeout", "45000" },
	{ "coverage_floor", "-75" },
	{ "last_resort_signal_diff", "6" },
	{ "last_resort_release", "10" },
};

static const struct usteer_cfg_profile_option legacy_iot_options[] = {
	{ "monitor_only", "0" },
	{ "assoc_steering", "0" },
	{ "probe_steering", "0" },
	{ "aggressiveness", "1" },
	{ "band_steering_threshold", "0" },
	{ "band_steering_interval", "0" },
	{ "load_balancing_threshold", "0" },
	{ "load_kick_enabled", "0" },
	{ "ap_class_weighting", "0" },
	{ "ap_class_band_gating", "0" },
	{ "capacity_hysteresis", "15" },
	{ "capacity_max_signal_loss", "0" },
	{ "pull_back_interval", "30000" },
	{ "signal_diff_threshold", "10" },
	{ "steer_reject_timeout", "90000" },
	{ "coverage_floor", "0" },
	{ "last_resort_signal_diff", "0" },
	{ "last_resort_release", "0" },
};

static const struct usteer_cfg_profile_option monitor_only_options[] = {
	{ "monitor_only", "1" },
	{ "assoc_steering", "0" },
	{ "probe_steering", "0" },
	{ "aggressiveness", "0" },
	{ "band_steering_threshold", "0" },
	{ "band_steering_interval", "0" },
	{ "load_balancing_threshold", "0" },
	{ "load_kick_enabled", "0" },
	{ "ap_class_weighting", "0" },
	{ "ap_class_band_gating", "0" },
	{ "capacity_hysteresis", "15" },
	{ "capacity_max_signal_loss", "0" },
	{ "pull_back_interval", "30000" },
	{ "signal_diff_threshold", "8" },
	{ "steer_reject_timeout", "60000" },
	{ "coverage_floor", "0" },
	{ "last_resort_signal_diff", "0" },
	{ "last_resort_release", "0" },
};

#define PROFILE_DEF(_name, _title, _desc, _opts) \
	{ .name = _name, .title = _title, .description = _desc, \
	  .options = _opts, .n_options = sizeof(_opts) / sizeof((_opts)[0]) }

const struct usteer_cfg_profile_def usteer_cfg_profiles[] = {
	PROFILE_DEF("balanced", "Balanced (default)",
		"Safe auto-balanced steering for mixed AP hardware and client pools.",
		balanced_options),
	PROFILE_DEF("temporary", "Temporary / mixed venue",
		"Faster convergence for temporary sites with mixed clients and APs.",
		temporary_options),
	PROFILE_DEF("high_density", "High density",
		"Tighter capacity and band balancing for crowded venues; never kicks for load alone.",
		high_density_options),
	PROFILE_DEF("legacy_iot", "Legacy / IoT friendly",
		"Minimal steering pressure and passive BSS-TM only for legacy or IoT clients.",
		legacy_iot_options),
	PROFILE_DEF("monitor_only", "Monitor only",
		"Observe and report only; never steer, disassociate, kick, or scan-steer.",
		monitor_only_options),
};

const size_t usteer_cfg_profile_count = sizeof(usteer_cfg_profiles) / sizeof(usteer_cfg_profiles[0]);

void usteer_config_defaults(struct usteer_config *cfg)
{
	size_t i;

	memset(cfg, 0, sizeof(*cfg));
	for (i = 0; i < usteer_cfg_schema_count; i++) {
		const struct usteer_cfg_option_def *def = &usteer_cfg_schema[i];
		char *ptr = (char *)cfg + def->offset;

		switch (def->type) {
		case USTEER_CFG_BOOL:
			*(bool *)ptr = def->def.b;
			break;
		case USTEER_CFG_U32:
			*(uint32_t *)ptr = def->def.u;
			break;
		case USTEER_CFG_I32:
			*(int32_t *)ptr = def->def.i;
			break;
		case USTEER_CFG_STRING:
			snprintf(ptr, def->max_len + 1, "%s",
				 def->def.s ? def->def.s : "");
			break;
		case USTEER_CFG_STRING_ARRAY:
		case USTEER_CFG_AP_CLASSES:
		case USTEER_CFG_AP_CLASS_RADIOS:
		case USTEER_CFG_MAC_OVERRIDES:
			break;
		}
	}
}

const struct usteer_cfg_option_def *usteer_cfg_schema_find(const char *name)
{
	size_t i;

	if (!name)
		return NULL;
	for (i = 0; i < usteer_cfg_schema_count; i++)
		if (!strcmp(usteer_cfg_schema[i].name, name))
			return &usteer_cfg_schema[i];
	return NULL;
}

const struct usteer_cfg_profile_def *usteer_cfg_profile_find(const char *name)
{
	size_t i;

	if (!name)
		return NULL;
	for (i = 0; i < usteer_cfg_profile_count; i++)
		if (!strcmp(usteer_cfg_profiles[i].name, name))
			return &usteer_cfg_profiles[i];
	return NULL;
}

bool usteer_cfg_validate_u32(const struct usteer_cfg_option_def *def, uint32_t value)
{
	if (def->has_min && (int64_t)value < def->min)
		return false;
	if (def->has_max && (int64_t)value > def->max)
		return false;
	return true;
}

bool usteer_cfg_validate_i32(const struct usteer_cfg_option_def *def, int32_t value)
{
	if (def->has_min && (int64_t)value < def->min)
		return false;
	if (def->has_max && (int64_t)value > def->max)
		return false;
	return true;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

bool usteer_mac_parse(const char *str, uint8_t out[6])
{
	size_t i;
	char sep;

	if (!str || !out || strlen(str) != 17)
		return false;
	sep = str[2];
	if (sep != ':' && sep != '-')
		return false;
	for (i = 0; i < 6; i++) {
		int hi, lo;
		const char *p = str + i * 3;

		if (i < 5 && p[2] != sep)
			return false;
		hi = hex_nibble(p[0]);
		lo = hex_nibble(p[1]);
		if (hi < 0 || lo < 0)
			return false;
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return true;
}

void usteer_mac_format(const uint8_t mac[6], char out[18])
{
	snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
		 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

bool usteer_mac_equal_str(const char *str, const uint8_t mac[6])
{
	uint8_t parsed[6];

	return str && mac && usteer_mac_parse(str, parsed) && !memcmp(parsed, mac, 6);
}

bool usteer_aggr_entry_parse(const char *str, uint8_t mac[6], int *level)
{
	char macbuf[32];
	const char *comma;
	size_t len;
	long val;
	char *end = NULL;

	if (!str || !mac || !level)
		return false;
	while (isspace((unsigned char)*str))
		str++;
	comma = strrchr(str, ',');
	if (!comma)
		comma = strrchr(str, ' ');
	if (!comma)
		return false;
	len = (size_t)(comma - str);
	while (len > 0 && isspace((unsigned char)str[len - 1]))
		len--;
	if (len == 0 || len >= sizeof(macbuf))
		return false;
	memcpy(macbuf, str, len);
	macbuf[len] = 0;
	if (!usteer_mac_parse(macbuf, mac))
		return false;
	while (isspace((unsigned char)comma[1]))
		comma++;
	errno = 0;
	val = strtol(comma + 1, &end, 10);
	if (errno || end == comma + 1)
		return false;
	while (end && isspace((unsigned char)*end))
		end++;
	if (end && *end)
		return false;
	if (val < 0 || val > 4)
		return false;
	*level = (int)val;
	return true;
}

const char *usteer_ap_class_role_name(enum usteer_ap_class role)
{
	switch (role) {
	case USTEER_CLASS_DEFAULT: return "normal";
	case USTEER_CLASS_DIRECTIONAL: return "directional";
	case USTEER_CLASS_EDGE: return "edge";
	case USTEER_CLASS_LAST_RESORT: return "last_resort";
	default: return "normal";
	}
}

bool usteer_ap_class_role_parse(const char *name, enum usteer_ap_class *role)
{
	if (!name || !role)
		return false;
	if (!strcmp(name, "normal"))
		*role = USTEER_CLASS_DEFAULT;
	else if (!strcmp(name, "directional"))
		*role = USTEER_CLASS_DIRECTIONAL;
	else if (!strcmp(name, "edge"))
		*role = USTEER_CLASS_EDGE;
	else if (!strcmp(name, "last_resort"))
		*role = USTEER_CLASS_LAST_RESORT;
	else
		return false;
	return true;
}

void usteer_ap_class_effective_flags(const struct usteer_ap_class_cfg *c,
				     bool *protected_role, bool *fallback_only)
{
	bool have_role = c && c->role_set && !c->role_auto;
	bool prot = have_role &&
		(c->role == USTEER_CLASS_EDGE || c->role == USTEER_CLASS_LAST_RESORT);
	bool fb = have_role && c->role == USTEER_CLASS_LAST_RESORT;

	if (c && c->protected_set)
		prot = c->protected_role;
	if (c && c->fallback_only_set)
		fb = c->fallback_only;
	if (protected_role)
		*protected_role = prot;
	if (fallback_only)
		*fallback_only = fb;
}

const char *usteer_override_mode_name(enum usteer_override_mode mode)
{
	switch (mode) {
	case USTEER_OVERRIDE_AUTO: return "auto";
	case USTEER_OVERRIDE_NEVER: return "never";
	case USTEER_OVERRIDE_STICKY: return "sticky";
	default: return "auto";
	}
}

bool usteer_override_mode_parse(const char *name, enum usteer_override_mode *mode)
{
	if (!name || !mode)
		return false;
	if (!strcmp(name, "auto"))
		*mode = USTEER_OVERRIDE_AUTO;
	else if (!strcmp(name, "never"))
		*mode = USTEER_OVERRIDE_NEVER;
	else if (!strcmp(name, "sticky"))
		*mode = USTEER_OVERRIDE_STICKY;
	else
		return false;
	return true;
}

const char *usteer_pref_method_name(enum usteer_pref_method method)
{
	switch (method) {
	case USTEER_METHOD_ANY: return "any";
	case USTEER_METHOD_BSS_TM: return "bss_tm";
	case USTEER_METHOD_PROBE_AUTH_ASSOC: return "probe_auth_assoc";
	default: return "any";
	}
}

bool usteer_pref_method_parse(const char *name, enum usteer_pref_method *method)
{
	if (!name || !method)
		return false;
	if (!strcmp(name, "any"))
		*method = USTEER_METHOD_ANY;
	else if (!strcmp(name, "bss_tm"))
		*method = USTEER_METHOD_BSS_TM;
	else if (!strcmp(name, "probe_auth_assoc"))
		*method = USTEER_METHOD_PROBE_AUTH_ASSOC;
	else
		return false;
	return true;
}

const char *usteer_forbid_method_name(enum usteer_forbid_method method)
{
	switch (method) {
	case USTEER_FORBID_NONE: return "none";
	case USTEER_FORBID_BSS_TM: return "bss_tm";
	case USTEER_FORBID_PROBE_AUTH_ASSOC: return "probe_auth_assoc";
	case USTEER_FORBID_KICK: return "kick";
	default: return "none";
	}
}

bool usteer_forbid_method_parse(const char *name, enum usteer_forbid_method *method)
{
	if (!name || !method)
		return false;
	if (!strcmp(name, "none"))
		*method = USTEER_FORBID_NONE;
	else if (!strcmp(name, "bss_tm"))
		*method = USTEER_FORBID_BSS_TM;
	else if (!strcmp(name, "probe_auth_assoc"))
		*method = USTEER_FORBID_PROBE_AUTH_ASSOC;
	else if (!strcmp(name, "kick"))
		*method = USTEER_FORBID_KICK;
	else
		return false;
	return true;
}

void usteer_mac_override_defaults(struct usteer_mac_override *ov)
{
	if (!ov)
		return;
	memset(ov, 0, sizeof(*ov));
	ov->mode = USTEER_OVERRIDE_AUTO;
	ov->preferred_method = USTEER_METHOD_ANY;
	ov->forbidden_method = USTEER_FORBID_NONE;
	ov->aggressiveness = -1;
}

bool usteer_mac_override_validate(const struct usteer_mac_override *ov)
{
	if (!ov)
		return false;
	if (ov->mode > USTEER_OVERRIDE_STICKY)
		return false;
	if (ov->preferred_method > USTEER_METHOD_PROBE_AUTH_ASSOC)
		return false;
	if (ov->forbidden_method > USTEER_FORBID_KICK)
		return false;
	if (ov->aggressiveness != -1 && (ov->aggressiveness < 0 || ov->aggressiveness > 4))
		return false;
	if (ov->preferred_method == USTEER_METHOD_BSS_TM &&
	    ov->forbidden_method == USTEER_FORBID_BSS_TM)
		return false;
	if (ov->preferred_method == USTEER_METHOD_PROBE_AUTH_ASSOC &&
	    ov->forbidden_method == USTEER_FORBID_PROBE_AUTH_ASSOC)
		return false;
	return true;
}

bool usteer_mac_override_lookup(const struct usteer_config *cfg, const uint8_t mac[6],
				const struct usteer_mac_override **out)
{
	int i;

	if (out)
		*out = NULL;
	if (!cfg || !mac)
		return false;
	for (i = 0; i < cfg->n_mac_overrides; i++) {
		if (!memcmp(cfg->mac_overrides[i].mac, mac, 6)) {
			if (out)
				*out = &cfg->mac_overrides[i];
			return true;
		}
	}
	return false;
}

static bool profile_value_matches(const struct usteer_config *cfg,
				  const struct usteer_cfg_option_def *def,
				  const char *value)
{
	const char *ptr = (const char *)cfg + def->offset;
	char *end = NULL;
	long long v;

	if (!def || !value)
		return false;
	switch (def->type) {
	case USTEER_CFG_BOOL:
		if (!strcmp(value, "1") || !strcmp(value, "true"))
			return *(const bool *)ptr == true;
		if (!strcmp(value, "0") || !strcmp(value, "false"))
			return *(const bool *)ptr == false;
		return false;
	case USTEER_CFG_U32:
		v = strtoll(value, &end, 0);
		if (end == value || *end || v < 0 || v > UINT32_MAX)
			return false;
		return *(const uint32_t *)ptr == (uint32_t)v;
	case USTEER_CFG_I32:
		v = strtoll(value, &end, 0);
		if (end == value || *end || v < INT32_MIN || v > INT32_MAX)
			return false;
		return *(const int32_t *)ptr == (int32_t)v;
	case USTEER_CFG_STRING:
		return !strcmp(ptr, value);
	default:
		return false;
	}
}

bool usteer_cfg_profile_applies(const struct usteer_config *cfg,
				const struct usteer_cfg_profile_def *profile)
{
	size_t i;

	if (!cfg || !profile)
		return false;
	for (i = 0; i < profile->n_options; i++) {
		const struct usteer_cfg_option_def *def =
			usteer_cfg_schema_find(profile->options[i].name);

		if (!def || !profile_value_matches(cfg, def, profile->options[i].value))
			return false;
	}
	return true;
}

const char *usteer_cfg_active_profile(const struct usteer_config *cfg)
{
	size_t i;

	for (i = 0; i < usteer_cfg_profile_count; i++)
		if (usteer_cfg_profile_applies(cfg, &usteer_cfg_profiles[i]))
			return usteer_cfg_profiles[i].name;
	return "custom";
}
