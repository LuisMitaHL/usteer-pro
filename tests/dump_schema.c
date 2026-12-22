#include "../config_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void json_string(const char *s)
{
	const unsigned char *p = (const unsigned char *)(s ? s : "");

	putchar('"');
	for (; *p; p++) {
		switch (*p) {
		case '"': fputs("\\\"", stdout); break;
		case '\\': fputs("\\\\", stdout); break;
		case '\n': fputs("\\n", stdout); break;
		case '\r': fputs("\\r", stdout); break;
		case '\t': fputs("\\t", stdout); break;
		default:
			if (*p < 0x20)
				printf("\\u%04x", *p);
			else
				putchar(*p);
			break;
		}
	}
	putchar('"');
}

static const char *type_name(enum usteer_cfg_type type)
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
	default: return "unknown";
	}
}

static void print_default(const struct usteer_cfg_option_def *def)
{
	switch (def->type) {
	case USTEER_CFG_BOOL:
		fputs(def->def.b ? "true" : "false", stdout);
		break;
	case USTEER_CFG_U32:
		printf("%u", def->def.u);
		break;
	case USTEER_CFG_I32:
		printf("%d", def->def.i);
		break;
	case USTEER_CFG_STRING:
		json_string(def->def.s ? def->def.s : "");
		break;
	default:
		fputs("[]", stdout);
		break;
	}
}

static void print_option(const struct usteer_cfg_option_def *def)
{
	fputs("{\"name\":", stdout);
	json_string(def->name);
	fputs(",\"type\":", stdout);
	json_string(type_name(def->type));
	fputs(",\"default\":", stdout);
	print_default(def);
	fputs(",\"group\":", stdout);
	json_string(def->group);
	printf(",\"advanced\":%s", def->advanced ? "true" : "false");
	if (def->unit) {
		fputs(",\"unit\":", stdout);
		json_string(def->unit);
	}
	if (def->has_min)
		printf(",\"min\":%lld", (long long)def->min);
	if (def->has_max)
		printf(",\"max\":%lld", (long long)def->max);
	fputs(",\"description\":", stdout);
	json_string(def->description);
	putchar('}');
}

int main(void)
{
	size_t i, j;

	printf("{\"schema_version\":%d,\"options\":[", USTEER_SCHEMA_VERSION);
	for (i = 0; i < usteer_cfg_schema_count; i++) {
		if (i)
			putchar(',');
		print_option(&usteer_cfg_schema[i]);
	}
	fputs("],\"profiles\":[", stdout);
	for (i = 0; i < usteer_cfg_profile_count; i++) {
		const struct usteer_cfg_profile_def *p = &usteer_cfg_profiles[i];

		if (i)
			putchar(',');
		fputs("{\"name\":", stdout);
		json_string(p->name);
		fputs(",\"title\":", stdout);
		json_string(p->title);
		fputs(",\"description\":", stdout);
		json_string(p->description);
		fputs(",\"options\":{", stdout);
		for (j = 0; j < p->n_options; j++) {
			const struct usteer_cfg_option_def *def =
				usteer_cfg_schema_find(p->options[j].name);

			if (j)
				putchar(',');
			json_string(p->options[j].name);
			putchar(':');
			if (def && def->type == USTEER_CFG_BOOL) {
				bool b = !strcmp(p->options[j].value, "1") ||
					 !strcmp(p->options[j].value, "true");
				fputs(b ? "true" : "false", stdout);
			} else if (def && (def->type == USTEER_CFG_U32 || def->type == USTEER_CFG_I32)) {
				char *end = NULL;
				long long v = strtoll(p->options[j].value, &end, 10);
				if (!end || *end) {
					fprintf(stderr, "invalid profile value %s.%s\n",
						p->name, p->options[j].name);
					return 1;
				}
				printf("%lld", v);
			} else if (def && def->type == USTEER_CFG_STRING) {
				json_string(p->options[j].value);
			} else {
				fprintf(stderr, "profile option %s.%s not a scalar schema option\n",
					p->name, p->options[j].name);
				return 1;
			}
		}
		fputs("}}", stdout);
	}
	fputs("]}\n", stdout);
	return 0;
}
