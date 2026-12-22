/*
 * Canonical blobmsg configuration API and runtime side effects for usteer-pro.
 */
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "usteer.h"

struct usteer_config config;

static char config_error[256];
static bool config_schema_mismatch;

static void
set_config_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(config_error, sizeof(config_error), fmt, ap);
	va_end(ap);
}

const char *
usteer_config_last_error(void)
{
	return config_error[0] ? config_error : NULL;
}

bool
usteer_config_last_schema_mismatch(void)
{
	return config_schema_mismatch;
}

static bool
blobmsg_to_i64(struct blob_attr *attr, int64_t *out)
{
	if (!attr || !out || !blobmsg_data(attr))
		return false;

	switch (blobmsg_type(attr)) {
	case BLOBMSG_TYPE_INT8:
		if (blobmsg_data_len(attr) < sizeof(uint8_t))
			return false;
		*out = (int8_t)blobmsg_get_u8(attr);
		return true;
	case BLOBMSG_TYPE_INT16:
		if (blobmsg_data_len(attr) < sizeof(uint16_t))
			return false;
		*out = (int16_t)blobmsg_get_u16(attr);
		return true;
	case BLOBMSG_TYPE_INT32:
		if (blobmsg_data_len(attr) < sizeof(uint32_t))
			return false;
		*out = (int32_t)blobmsg_get_u32(attr);
		return true;
	case BLOBMSG_TYPE_INT64:
		if (blobmsg_data_len(attr) < sizeof(uint64_t))
			return false;
		*out = (int64_t)blobmsg_get_u64(attr);
		return true;
	default:
		return false;
	}
}

static bool
blobmsg_to_bool(struct blob_attr *attr, bool *out)
{
	int64_t v;

	if (!blobmsg_to_i64(attr, &v))
		return false;
	if (v != 0 && v != 1)
		return false;
	*out = v != 0;
	return true;
}

static void
add_profile_value(struct blob_buf *buf, const char *name,
		  const struct usteer_cfg_option_def *def,
		  const char *value)
{
	char *end = NULL;
	long long v;

	switch (def->type) {
	case USTEER_CFG_BOOL:
		blobmsg_add_u8(buf, name,
			       !strcmp(value, "1") || !strcmp(value, "true"));
		break;
	case USTEER_CFG_U32:
		v = strtoll(value, &end, 0);
		(void)end;
		blobmsg_add_u32(buf, name, (uint32_t)v);
		break;
	case USTEER_CFG_I32:
		v = strtoll(value, &end, 0);
		(void)end;
		blobmsg_add_u32(buf, name, (uint32_t)(int32_t)v);
		break;
	case USTEER_CFG_STRING:
		blobmsg_add_string(buf, name, value);
		break;
	default:
		blobmsg_add_string(buf, name, value);
		break;
	}
}

static const char *
config_type_name(enum usteer_cfg_type type)
{
	switch (type) {
	case USTEER_CFG_BOOL: return "bool";
	case USTEER_CFG_U32: return "u32";
	case USTEER_CFG_I32: return "i32";
	case USTEER_CFG_STRING: return "string";
	case USTEER_CFG_STRING_ARRAY: return "string_array";
	case USTEER_CFG_AP_CLASSES: return "ap_classes";
	case USTEER_CFG_AP_CLASS_RADIOS: return "ap_class_radios";
	case USTEER_CFG_MAC_OVERRIDES: return "mac_overrides";
	}
	return "unknown";
}

void
usteer_config_get_schema(struct blob_buf *buf)
{
	size_t i, j;
	void *arr;

	blobmsg_add_u32(buf, "schema_version", USTEER_SCHEMA_VERSION);

	arr = blobmsg_open_array(buf, "options");
	for (i = 0; i < usteer_cfg_schema_count; i++) {
		const struct usteer_cfg_option_def *def = &usteer_cfg_schema[i];
		void *o = blobmsg_open_table(buf, NULL);

		blobmsg_add_string(buf, "name", def->name);
		blobmsg_add_string(buf, "type", config_type_name(def->type));
		switch (def->type) {
		case USTEER_CFG_BOOL:
			blobmsg_add_u8(buf, "default", def->def.b);
			break;
		case USTEER_CFG_U32:
			blobmsg_add_u32(buf, "default", def->def.u);
			break;
		case USTEER_CFG_I32:
			blobmsg_add_u32(buf, "default", (uint32_t)def->def.i);
			break;
		case USTEER_CFG_STRING:
			blobmsg_add_string(buf, "default", def->def.s ? def->def.s : "");
			break;
		default: {
			void *a = blobmsg_open_array(buf, "default");
			blobmsg_close_array(buf, a);
			break;
		}
		}
		blobmsg_add_string(buf, "group", def->group);
		blobmsg_add_u8(buf, "advanced", def->advanced);
		if (def->unit)
			blobmsg_add_string(buf, "unit", def->unit);
		if (def->has_min)
			blobmsg_add_u32(buf, "min", (uint32_t)def->min);
		if (def->has_max)
			blobmsg_add_u32(buf, "max", (uint32_t)def->max);
		blobmsg_add_string(buf, "description", def->description);
		blobmsg_close_table(buf, o);
	}
	blobmsg_close_array(buf, arr);

	arr = blobmsg_open_array(buf, "profiles");
	for (i = 0; i < usteer_cfg_profile_count; i++) {
		const struct usteer_cfg_profile_def *prof = &usteer_cfg_profiles[i];
		void *p = blobmsg_open_table(buf, NULL);
		void *opts;

		blobmsg_add_string(buf, "name", prof->name);
		blobmsg_add_string(buf, "title", prof->title);
		blobmsg_add_string(buf, "description", prof->description);
		opts = blobmsg_open_table(buf, "options");
		for (j = 0; j < prof->n_options; j++) {
			const struct usteer_cfg_option_def *def =
				usteer_cfg_schema_find(prof->options[j].name);
			if (!def)
				continue;
			add_profile_value(buf, def->name, def,
					  prof->options[j].value);
		}
		blobmsg_close_table(buf, opts);
		blobmsg_close_table(buf, p);
	}
	blobmsg_close_array(buf, arr);
}

static void
add_option_value(struct blob_buf *buf, const struct usteer_cfg_option_def *def)
{
	const void *ptr = (const char *)&config + def->offset;

	switch (def->type) {
	case USTEER_CFG_BOOL:
		blobmsg_add_u8(buf, def->name, *(const bool *)ptr);
		break;
	case USTEER_CFG_U32:
		blobmsg_add_u32(buf, def->name, *(const uint32_t *)ptr);
		break;
	case USTEER_CFG_I32:
		blobmsg_add_u32(buf, def->name, (uint32_t)*(const int32_t *)ptr);
		break;
	case USTEER_CFG_STRING:
		blobmsg_add_string(buf, def->name, (const char *)ptr);
		break;
	case USTEER_CFG_STRING_ARRAY: {
		void *a = blobmsg_open_array(buf, def->name);
		int i, n = 0;
		char (*items)[USTEER_MAX_SSID_LEN + 1] = NULL;

		if (def->offset == offsetof(struct usteer_config, ssid_list)) {
			items = config.ssid_list;
			n = config.n_ssid_list;
		} else if (def->offset == offsetof(struct usteer_config, interfaces)) {
			items = config.interfaces;
			n = config.n_interfaces;
		} else if (def->offset == offsetof(struct usteer_config, event_log_types)) {
			items = config.event_log_types;
			n = config.n_event_log_types;
		} else if (def->offset == offsetof(struct usteer_config, aggr_macs)) {
			for (i = 0; i < config.n_aggr_macs; i++) {
				char mac[18];
				char tmp[32];
				usteer_mac_format(config.aggr_macs[i].mac, mac);
				snprintf(tmp, sizeof(tmp), "%s,%d", mac,
					 config.aggr_macs[i].level);
				blobmsg_add_string(buf, NULL, tmp);
			}
		}
		if (items) {
			for (i = 0; i < n; i++)
				blobmsg_add_string(buf, NULL, items[i]);
		}
		blobmsg_close_array(buf, a);
		break;
	}
	case USTEER_CFG_AP_CLASSES: {
		void *a = blobmsg_open_array(buf, def->name);
		int i;

		for (i = 0; i < config.n_ap_classes; i++) {
			const struct usteer_ap_class_cfg *c = &config.ap_classes[i];
			void *t = blobmsg_open_table(buf, NULL);

			blobmsg_add_string(buf, "name", c->name);
			if (c->tier_auto || !c->tier_set)
				blobmsg_add_string(buf, "tier", "auto");
			else
				blobmsg_add_u32(buf, "tier", (uint32_t)c->tier);
			if (c->capacity_weight_auto || !c->capacity_weight_set)
				blobmsg_add_string(buf, "capacity_weight", "auto");
			else
				blobmsg_add_u32(buf, "capacity_weight", (uint32_t)c->capacity_weight);
			if (c->role_auto || !c->role_set)
				blobmsg_add_string(buf, "role", "auto");
			else
				blobmsg_add_string(buf, "role",
						   usteer_ap_class_role_name(c->role));
			blobmsg_add_u32(buf, "signal_offset", (uint32_t)c->signal_offset);
			{
				bool protected_role, fallback_only;

				usteer_ap_class_effective_flags(c, &protected_role,
							       &fallback_only);
				blobmsg_add_u8(buf, "protected", protected_role);
				blobmsg_add_u8(buf, "fallback_only", fallback_only);
			}
			blobmsg_close_table(buf, t);
		}
		blobmsg_close_array(buf, a);
		break;
	}
	case USTEER_CFG_AP_CLASS_RADIOS: {
		void *a = blobmsg_open_array(buf, def->name);
		int i;

		for (i = 0; i < config.n_ap_class_radios; i++) {
			const struct usteer_ap_class_radio_cfg *r =
				&config.ap_class_radios[i];
			void *t = blobmsg_open_table(buf, NULL);

			blobmsg_add_string(buf, "radio", r->radio);
			blobmsg_add_string(buf, "ap_class", r->ap_class);
			blobmsg_close_table(buf, t);
		}
		blobmsg_close_array(buf, a);
		break;
	}
	case USTEER_CFG_MAC_OVERRIDES: {
		void *a = blobmsg_open_array(buf, def->name);
		int i;

		for (i = 0; i < config.n_mac_overrides; i++) {
			const struct usteer_mac_override *ov = &config.mac_overrides[i];
			char mac[18];
			void *t = blobmsg_open_table(buf, NULL);

			usteer_mac_format(ov->mac, mac);
			blobmsg_add_string(buf, "mac", mac);
			blobmsg_add_string(buf, "mode", usteer_override_mode_name(ov->mode));
			blobmsg_add_string(buf, "preferred_method",
					   usteer_pref_method_name(ov->preferred_method));
			blobmsg_add_string(buf, "forbidden_method",
					   usteer_forbid_method_name(ov->forbidden_method));
			blobmsg_add_u32(buf, "aggressiveness",
					(uint32_t)(ov->aggressiveness >= 0 ?
						   ov->aggressiveness : (int)config.aggressiveness));
			blobmsg_close_table(buf, t);
		}
		blobmsg_close_array(buf, a);
		break;
	}
	}
}

void
usteer_config_get_canonical(struct blob_buf *buf)
{
	size_t i;

	blobmsg_add_u32(buf, "schema_version", USTEER_SCHEMA_VERSION);
	for (i = 0; i < usteer_cfg_schema_count; i++)
		add_option_value(buf, &usteer_cfg_schema[i]);
}

static bool
parse_string_array(struct blob_attr *attr, char (*dst)[USTEER_MAX_SSID_LEN + 1],
		   int *count, size_t max_count, size_t max_str_len,
		   const char *name)
{
	struct blob_attr *cur;
	int rem, n = 0;
	if (blobmsg_type(attr) != BLOBMSG_TYPE_ARRAY) {
		set_config_error("%s must be an array of strings", name);
		return false;
	}
	blobmsg_for_each_attr(cur, attr, rem) {
		const char *s;
		size_t len;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING) {
			set_config_error("%s entries must be strings", name);
			return false;
		}
		if (n >= (int)max_count) {
			set_config_error("%s has too many entries", name);
			return false;
		}
		s = blobmsg_get_string(cur);
		len = blobmsg_data_len(cur);
		if (!s || !*s || len == 0 || len - 1 > max_str_len ||
		    strlen(s) != len - 1) {
			set_config_error("%s contains an invalid string", name);
			return false;
		}
		snprintf(dst[n], USTEER_MAX_SSID_LEN + 1, "%s", s);
		n++;
	}
	*count = n;
	return true;
}

static bool
parse_aggr_list(struct blob_attr *attr, struct usteer_config *cfg)
{
	struct blob_attr *cur;
	int rem, i;

	if (blobmsg_type(attr) != BLOBMSG_TYPE_ARRAY) {
		set_config_error("aggressiveness_mac_list must be an array");
		return false;
	}
	blobmsg_for_each_attr(cur, attr, rem) {
		uint8_t mac[6];
		int level;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_STRING) {
			set_config_error("aggressiveness_mac_list entries must be strings");
			return false;
		}
		if (!usteer_aggr_entry_parse(blobmsg_get_string(cur), mac, &level)) {
			set_config_error("invalid aggressiveness_mac_list entry '%s'",
					 blobmsg_get_string(cur));
			return false;
		}
		if (cfg->n_aggr_macs >= USTEER_MAX_AGGR_MACS) {
			set_config_error("aggressiveness_mac_list has too many entries");
			return false;
		}
		for (i = 0; i < cfg->n_aggr_macs; i++) {
			if (!memcmp(cfg->aggr_macs[i].mac, mac, 6)) {
				set_config_error("duplicate MAC in aggressiveness_mac_list");
				return false;
			}
		}
		memcpy(cfg->aggr_macs[cfg->n_aggr_macs].mac, mac, 6);
		cfg->aggr_macs[cfg->n_aggr_macs].level = level;
		cfg->n_aggr_macs++;
	}
	return true;
}

static bool
parse_ap_classes(struct blob_attr *attr, struct usteer_config *cfg)
{
	struct blob_attr *cur;
	int rem, i;

	if (blobmsg_type(attr) != BLOBMSG_TYPE_ARRAY) {
		set_config_error("ap_classes must be an array");
		return false;
	}
	blobmsg_for_each_attr(cur, attr, rem) {
		struct usteer_ap_class_cfg c;
		struct blob_attr *field;
		int frem;
		bool have_name = false;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_TABLE) {
			set_config_error("ap_classes entries must be objects");
			return false;
		}
		if (cfg->n_ap_classes >= USTEER_MAX_AP_CLASSES) {
			set_config_error("too many ap_classes entries");
			return false;
		}
		memset(&c, 0, sizeof(c));
		c.tier_auto = true;
		c.capacity_weight_auto = true;
		c.role_auto = true;
		blobmsg_for_each_attr(field, cur, frem) {
			const char *fname = blobmsg_name(field);
			int64_t v;
			if (!fname) {
				set_config_error("ap_classes entry has unnamed field");
				return false;
			}
			if (!strcmp(fname, "name")) {
				const char *s;
				if (blobmsg_type(field) != BLOBMSG_TYPE_STRING) {
					set_config_error("ap_classes.name must be a string");
					return false;
				}
				s = blobmsg_get_string(field);
				if (!s || !*s || strlen(s) >= sizeof(c.name)) {
					set_config_error("invalid ap_classes name");
					return false;
				}
				snprintf(c.name, sizeof(c.name), "%s", s);
				have_name = true;
			} else if (!strcmp(fname, "tier")) {
				if (blobmsg_type(field) == BLOBMSG_TYPE_STRING) {
					if (strcmp(blobmsg_get_string(field), "auto")) {
						set_config_error("ap_classes.tier must be an integer or 'auto'");
						return false;
					}
					c.tier_auto = true;
					c.tier_set = false;
				} else if (blobmsg_to_i64(field, &v)) {
					if (v < 0 || v > 10) {
						set_config_error("ap_classes.tier out of range (0..10)");
						return false;
					}
					c.tier = (int)v;
					c.tier_auto = false;
					c.tier_set = true;
				} else {
					set_config_error("ap_classes.tier has invalid type");
					return false;
				}
			} else if (!strcmp(fname, "capacity_weight")) {
				if (blobmsg_type(field) == BLOBMSG_TYPE_STRING) {
					if (strcmp(blobmsg_get_string(field), "auto")) {
						set_config_error("ap_classes.capacity_weight must be an integer or 'auto'");
						return false;
					}
					c.capacity_weight_auto = true;
					c.capacity_weight_set = false;
				} else if (blobmsg_to_i64(field, &v)) {
					if (v < 1 || v > 10000) {
						set_config_error("ap_classes.capacity_weight out of range (1..10000)");
						return false;
					}
					c.capacity_weight = (int)v;
					c.capacity_weight_auto = false;
					c.capacity_weight_set = true;
				} else {
					set_config_error("ap_classes.capacity_weight has invalid type");
					return false;
				}
			} else if (!strcmp(fname, "role")) {
				if (blobmsg_type(field) != BLOBMSG_TYPE_STRING) {
					set_config_error("ap_classes.role must be a string");
					return false;
				}
				if (!strcmp(blobmsg_get_string(field), "auto")) {
					c.role_auto = true;
					c.role_set = false;
				} else if (usteer_ap_class_role_parse(blobmsg_get_string(field), &c.role)) {
					c.role_auto = false;
					c.role_set = true;
				} else {
					set_config_error("ap_classes.role is invalid");
					return false;
				}
			} else if (!strcmp(fname, "signal_offset")) {
				if (!blobmsg_to_i64(field, &v) || v < -30 || v > 30) {
					set_config_error("ap_classes.signal_offset must be -30..30");
					return false;
				}
				c.signal_offset = (int)v;
				c.signal_offset_set = true;
			} else if (!strcmp(fname, "protected") ||
				   !strcmp(fname, "fallback_only")) {
				bool val;
				const char *s;

				if (blobmsg_type(field) == BLOBMSG_TYPE_STRING) {
					s = blobmsg_get_string(field);
					if (!strcmp(s, "1") || !strcmp(s, "true"))
						val = true;
					else if (!strcmp(s, "0") || !strcmp(s, "false"))
						val = false;
					else {
						set_config_error("ap_classes.%s must be a boolean",
								 fname);
						return false;
					}
				} else if (blobmsg_to_bool(field, &val)) {
					/* parsed above */
				} else {
					set_config_error("ap_classes.%s must be a boolean", fname);
					return false;
				}
				if (!strcmp(fname, "protected")) {
					c.protected_role = val;
					c.protected_set = true;
				} else {
					c.fallback_only = val;
					c.fallback_only_set = true;
				}
			} else {
				set_config_error("unknown ap_classes field '%s'", fname);
				return false;
			}
		}
		if (!have_name) {
			set_config_error("ap_classes entry requires name");
			return false;
		}
		for (i = 0; i < cfg->n_ap_classes; i++) {
			if (!strcmp(cfg->ap_classes[i].name, c.name)) {
				set_config_error("duplicate ap_classes name '%s'", c.name);
				return false;
			}
		}
		cfg->ap_classes[cfg->n_ap_classes++] = c;
	}
	return true;
}

static bool
parse_ap_class_radios(struct blob_attr *attr, struct usteer_config *cfg)
{
	struct blob_attr *cur;
	int rem, i;

	if (blobmsg_type(attr) != BLOBMSG_TYPE_ARRAY) {
		set_config_error("ap_class_radios must be an array");
		return false;
	}
	blobmsg_for_each_attr(cur, attr, rem) {
		struct usteer_ap_class_radio_cfg r;
		struct blob_attr *field;
		int frem;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_TABLE) {
			set_config_error("ap_class_radios entries must be objects");
			return false;
		}
		if (cfg->n_ap_class_radios >= USTEER_MAX_AP_CLASS_RADIOS) {
			set_config_error("too many ap_class_radios entries");
			return false;
		}
		memset(&r, 0, sizeof(r));
		blobmsg_for_each_attr(field, cur, frem) {
			const char *fname = blobmsg_name(field);
			const char *s;

			if (!fname || blobmsg_type(field) != BLOBMSG_TYPE_STRING) {
				set_config_error("ap_class_radios fields must be strings");
				return false;
			}
			s = blobmsg_get_string(field);
			if (!s || !*s) {
				set_config_error("ap_class_radios field is empty");
				return false;
			}
			if (!strcmp(fname, "radio")) {
				if (strlen(s) >= sizeof(r.radio)) {
					set_config_error("ap_class_radios.radio too long");
					return false;
				}
				snprintf(r.radio, sizeof(r.radio), "%s", s);
			} else if (!strcmp(fname, "ap_class")) {
				if (strlen(s) >= sizeof(r.ap_class)) {
					set_config_error("ap_class_radios.ap_class too long");
					return false;
				}
				snprintf(r.ap_class, sizeof(r.ap_class), "%s", s);
			} else {
				set_config_error("unknown ap_class_radios field '%s'", fname);
				return false;
			}
		}
		if (!r.radio[0] || !r.ap_class[0]) {
			set_config_error("ap_class_radios entry requires radio and ap_class");
			return false;
		}
		for (i = 0; i < cfg->n_ap_class_radios; i++) {
			if (!strcmp(cfg->ap_class_radios[i].radio, r.radio)) {
				set_config_error("duplicate ap_class_radios radio '%s'", r.radio);
				return false;
			}
		}
		cfg->ap_class_radios[cfg->n_ap_class_radios++] = r;
	}
	return true;
}

static bool
parse_mac_overrides(struct blob_attr *attr, struct usteer_config *cfg)
{
	struct blob_attr *cur;
	int rem, i;

	if (blobmsg_type(attr) != BLOBMSG_TYPE_ARRAY) {
		set_config_error("mac_overrides must be an array");
		return false;
	}
	blobmsg_for_each_attr(cur, attr, rem) {
		struct usteer_mac_override ov;
		struct blob_attr *field;
		int frem;
		bool have_mac = false;

		if (blobmsg_type(cur) != BLOBMSG_TYPE_TABLE) {
			set_config_error("mac_overrides entries must be objects");
			return false;
		}
		if (cfg->n_mac_overrides >= USTEER_MAX_MAC_OVERRIDES) {
			set_config_error("too many mac_overrides entries");
			return false;
		}
		usteer_mac_override_defaults(&ov);
		blobmsg_for_each_attr(field, cur, frem) {
			const char *fname = blobmsg_name(field);
			int64_t v;

			if (!fname) {
				set_config_error("mac_overrides entry has unnamed field");
				return false;
			}
			if (!strcmp(fname, "mac")) {
				if (blobmsg_type(field) != BLOBMSG_TYPE_STRING ||
				    !usteer_mac_parse(blobmsg_get_string(field), ov.mac)) {
					set_config_error("mac_overrides.mac is invalid");
					return false;
				}
				have_mac = true;
			} else if (!strcmp(fname, "mode")) {
				if (blobmsg_type(field) != BLOBMSG_TYPE_STRING ||
				    !usteer_override_mode_parse(blobmsg_get_string(field), &ov.mode)) {
					set_config_error("mac_overrides.mode is invalid");
					return false;
				}
			} else if (!strcmp(fname, "preferred_method")) {
				if (blobmsg_type(field) != BLOBMSG_TYPE_STRING ||
				    !usteer_pref_method_parse(blobmsg_get_string(field),
							      &ov.preferred_method)) {
					set_config_error("mac_overrides.preferred_method is invalid");
					return false;
				}
			} else if (!strcmp(fname, "forbidden_method")) {
				if (blobmsg_type(field) != BLOBMSG_TYPE_STRING ||
				    !usteer_forbid_method_parse(blobmsg_get_string(field),
								&ov.forbidden_method)) {
					set_config_error("mac_overrides.forbidden_method is invalid");
					return false;
				}
			} else if (!strcmp(fname, "aggressiveness")) {
				if (!blobmsg_to_i64(field, &v) || v < 0 || v > 4) {
					set_config_error("mac_overrides.aggressiveness must be 0..4");
					return false;
				}
				ov.aggressiveness = (int)v;
			} else {
				set_config_error("unknown mac_overrides field '%s'", fname);
				return false;
			}
		}
		if (!have_mac) {
			set_config_error("mac_overrides entry requires mac");
			return false;
		}
		if (!usteer_mac_override_validate(&ov)) {
			set_config_error("invalid mac_overrides entry");
			return false;
		}
		for (i = 0; i < cfg->n_mac_overrides; i++) {
			if (!memcmp(cfg->mac_overrides[i].mac, ov.mac, 6)) {
				set_config_error("duplicate MAC in mac_overrides");
				return false;
			}
		}
		cfg->mac_overrides[cfg->n_mac_overrides++] = ov;
	}
	return true;
}

static bool
parse_scalar(struct blob_attr *attr, const struct usteer_cfg_option_def *def,
	     struct usteer_config *cfg)
{
	void *ptr = (char *)cfg + def->offset;
	int64_t v;
	const char *s;
	size_t len;

	switch (def->type) {
	case USTEER_CFG_BOOL: {
		bool b;
		if (!blobmsg_to_bool(attr, &b)) {
			set_config_error("%s must be a boolean", def->name);
			return false;
		}
		*(bool *)ptr = b;
		return true;
	}
	case USTEER_CFG_U32:
		if (!blobmsg_to_i64(attr, &v) || v < 0 || v > UINT32_MAX ||
		    !usteer_cfg_validate_u32(def, (uint32_t)v)) {
			set_config_error("%s out of range or invalid type", def->name);
			return false;
		}
		*(uint32_t *)ptr = (uint32_t)v;
		return true;
	case USTEER_CFG_I32:
		if (!blobmsg_to_i64(attr, &v) || v < INT32_MIN || v > INT32_MAX ||
		    !usteer_cfg_validate_i32(def, (int32_t)v)) {
			set_config_error("%s out of range or invalid type", def->name);
			return false;
		}
		*(int32_t *)ptr = (int32_t)v;
		return true;
	case USTEER_CFG_STRING:
		if (blobmsg_type(attr) != BLOBMSG_TYPE_STRING) {
			set_config_error("%s must be a string", def->name);
			return false;
		}
		s = blobmsg_get_string(attr);
		len = blobmsg_data_len(attr);
		if (!s || (len && strlen(s) != len - 1) || strlen(s) > def->max_len) {
			set_config_error("%s string invalid or too long", def->name);
			return false;
		}
		snprintf(ptr, def->max_len + 1, "%s", s);
		return true;
	default:
		return true;
	}
}

static bool
check_duplicate_fields(struct blob_attr *attr, bool root)
{
	struct blob_attr *a, *b;
	const char *an, *bn;
	int rem_a, rem_b;

	if (!attr)
		return true;
	/*
	 * The ubus method payload is wrapped in UBUS_ATTR_DATA, so the top-level
	 * attribute type is not BLOBMSG_TYPE_TABLE; treat it as a table explicitly.
	 */
	switch (root ? BLOBMSG_TYPE_TABLE : blobmsg_type(attr)) {
	case BLOBMSG_TYPE_TABLE:
		blobmsg_for_each_attr(a, attr, rem_a) {
			bool after_a = false;
			an = blobmsg_name(a);
			if (!an) {
				set_config_error("configuration has unnamed field");
				return false;
			}
			if (root && !strcmp(an, "ubus_rpc_session"))
				continue;
			blobmsg_for_each_attr(b, attr, rem_b) {
				bn = blobmsg_name(b);
				if (b == a) {
					after_a = true;
					continue;
				}
				if (after_a && bn && !strcmp(an, bn)) {
					set_config_error("duplicate configuration field '%s'", an);
					return false;
				}
			}
			if (!check_duplicate_fields(a, false))
				return false;
		}
		break;
	case BLOBMSG_TYPE_ARRAY:
		blobmsg_for_each_attr(a, attr, rem_a)
			if (!check_duplicate_fields(a, false))
				return false;
		break;
	default:
		break;
	}
	return true;
}

int
usteer_config_apply(struct blob_attr *msg)
{
	struct usteer_config next;
	struct blob_attr *cur;
	int rem;
	size_t i;

	config_error[0] = 0;
	config_schema_mismatch = false;
	/*
	 * ubus handlers receive the UBUS_ATTR_DATA wrapper as msg; its type bits
	 * are not BLOBMSG_TYPE_TABLE even though its children are JSON fields.
	 */
	if (!msg) {
		set_config_error("configuration must be an object");
		return -1;
	}
	if (!check_duplicate_fields(msg, true))
		return -1;

	usteer_config_defaults(&next);
	blobmsg_for_each_attr(cur, msg, rem) {
		const char *name = blobmsg_name(cur);
		const struct usteer_cfg_option_def *def;

		if (!name) {
			set_config_error("configuration has unnamed field");
			return -1;
		}
		if (!strcmp(name, "ubus_rpc_session"))
			continue;
		if (!strcmp(name, "schema_version")) {
			int64_t v;
			if (!blobmsg_to_i64(cur, &v) || v != USTEER_SCHEMA_VERSION) {
				config_schema_mismatch = true;
				set_config_error("unsupported schema_version (expected %u)",
						 USTEER_SCHEMA_VERSION);
				return -1;
			}
			continue;
		}
		def = usteer_cfg_schema_find(name);
		if (!def) {
			set_config_error("unknown configuration option '%s'", name);
			return -1;
		}
		switch (def->type) {
		case USTEER_CFG_BOOL:
		case USTEER_CFG_U32:
		case USTEER_CFG_I32:
		case USTEER_CFG_STRING:
			if (!parse_scalar(cur, def, &next))
				return -1;
			break;
		case USTEER_CFG_STRING_ARRAY:
			if (def->offset == offsetof(struct usteer_config, ssid_list)) {
				if (!parse_string_array(cur, next.ssid_list,
							&next.n_ssid_list,
							USTEER_MAX_STR_LIST, USTEER_MAX_SSID_LEN, name))
					return -1;
			} else if (def->offset == offsetof(struct usteer_config, interfaces)) {
				if (!parse_string_array(cur, next.interfaces,
							&next.n_interfaces,
							USTEER_MAX_STR_LIST, USTEER_MAX_IFNAME_LEN, name))
					return -1;
			} else if (def->offset == offsetof(struct usteer_config, event_log_types)) {
				if (!parse_string_array(cur, next.event_log_types,
							&next.n_event_log_types,
							USTEER_MAX_STR_LIST, USTEER_MAX_EVENT_NAME_LEN, name))
					return -1;
				for (i = 0; i < (size_t)next.n_event_log_types; i++) {
					if (!usteer_event_log_name_valid(next.event_log_types[i])) {
						set_config_error("unknown event_log_types entry '%s'",
								 next.event_log_types[i]);
						return -1;
					}
				}
			} else if (def->offset == offsetof(struct usteer_config, aggr_macs)) {
				if (!parse_aggr_list(cur, &next))
					return -1;
			}
			break;
		case USTEER_CFG_AP_CLASSES:
			if (!parse_ap_classes(cur, &next))
				return -1;
			break;
		case USTEER_CFG_AP_CLASS_RADIOS:
			if (!parse_ap_class_radios(cur, &next))
				return -1;
			break;
		case USTEER_CFG_MAC_OVERRIDES:
			if (!parse_mac_overrides(cur, &next))
				return -1;
			break;
		}
	}

	for (i = 0; i < (size_t)next.n_mac_overrides; i++) {
		if (next.mac_overrides[i].aggressiveness < 0)
			next.mac_overrides[i].aggressiveness = (int)next.aggressiveness;
	}

	for (i = 0; i < (size_t)next.n_ap_class_radios; i++) {
		bool found = false;
		size_t j;

		for (j = 0; j < (size_t)next.n_ap_classes; j++) {
			if (!strcmp(next.ap_class_radios[i].ap_class,
				    next.ap_classes[j].name)) {
				found = true;
				break;
			}
		}
		if (!found) {
			set_config_error("ap_class_radios references unknown ap_class '%s'",
					 next.ap_class_radios[i].ap_class);
			return -1;
		}
	}

	config = next;
	usteer_config_apply_side_effects();
	return 0;
}

void
usteer_config_init_runtime(void)
{
	usteer_config_defaults(&config);
	usteer_config_apply_side_effects();
}

void
usteer_config_build_host_info(void)
{
	struct blob_buf b = {};

	blob_buf_init(&b, 0);
	blobmsg_add_string(&b, "hostname", config.hostname);
	blobmsg_add_string(&b, "version", USTEER_PRO_VERSION);
	blobmsg_add_string(&b, "profile", usteer_cfg_active_profile(&config));
	blobmsg_add_u8(&b, "monitor_only", config.monitor_only);
	usteer_node_set_blob(&host_info_blob, b.head);
	blob_buf_free(&b);
}

void
usteer_config_apply_side_effects(void)
{
	usteer_event_log_rebuild();
	usteer_config_build_host_info();
	usteer_interface_apply_config();
	usteer_local_node_config_update();
}

const struct usteer_mac_override *
usteer_override_for_mac(const uint8_t mac[6])
{
	const struct usteer_mac_override *ov = NULL;

	usteer_mac_override_lookup(&config, mac, &ov);
	return ov;
}

uint32_t
usteer_effective_aggressiveness(const uint8_t mac[6])
{
	const struct usteer_mac_override *ov;
	int i;

	if (!mac)
		return config.aggressiveness;
	ov = usteer_override_for_mac(mac);
	if (ov && ov->aggressiveness >= 0)
		return (uint32_t)ov->aggressiveness;
	for (i = 0; i < config.n_aggr_macs; i++) {
		if (!memcmp(config.aggr_macs[i].mac, mac, 6))
			return (uint32_t)config.aggr_macs[i].level;
	}
	return config.aggressiveness;
}

bool
usteer_steering_allowed_for_mac(const uint8_t mac[6], const char **reason)
{
	const struct usteer_mac_override *ov;

	if (reason)
		*reason = NULL;
	if (config.monitor_only) {
		if (reason)
			*reason = "monitor_only";
		return false;
	}
	ov = usteer_override_for_mac(mac);
	if (ov && ov->mode == USTEER_OVERRIDE_NEVER) {
		if (reason)
			*reason = "mac_override_never";
		return false;
	}
	return true;
}

bool
usteer_steering_allowed_for_sta(struct sta_info *si, const char **reason)
{
	if (!si || !si->sta) {
		if (reason)
			*reason = "invalid_station";
		return false;
	}
	return usteer_steering_allowed_for_mac(si->sta->addr, reason);
}
