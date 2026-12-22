#!/usr/bin/env python3
"""Parity checks: schema/defaults vs UCI config vs init serialization vs profiles."""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def fail(msg):
    print(f"PARITY FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def check(cond, msg):
    if not cond:
        fail(msg)


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "/tmp/usteer-pro-tests/dump_schema"
    if not os.path.exists(binary):
        fail(f"schema dumper not found: {binary}")
    schema = json.loads(subprocess.check_output([binary], text=True))
    check(schema.get("schema_version") == 1, "schema_version must be 1")
    options = schema.get("options", [])
    check(len(options) > 0, "schema has no options")
    by_name = {}
    for opt in options:
        name = opt.get("name")
        check(isinstance(name, str) and name, "option without name")
        check(name not in by_name, f"duplicate option {name}")
        by_name[name] = opt
        check(opt.get("type") in {
            "bool", "u32", "i32", "string", "string_array",
            "ap_classes", "ap_class_radios", "mac_overrides"}, f"bad type for {name}")
        check(isinstance(opt.get("description"), str) and opt["description"],
              f"missing description for {name}")
        check(isinstance(opt.get("group"), str) and opt["group"],
              f"missing group for {name}")
        for bound in ("min", "max"):
            if bound in opt:
                check(opt["type"] in ("u32", "i32"), f"{name} has {bound} on non-int type")
    required = {
        "monitor_only", "ap_classes", "ap_class_radios", "mac_overrides",
        "hostname", "interfaces", "aggressiveness", "capacity_hysteresis",
        "last_resort_release", "signal_diff_threshold",
    }
    check(required <= set(by_name), f"schema missing options: {sorted(required - set(by_name))}")
    check("aggressive_disassoc_timer" not in by_name, "legacy option in schema")

    # ---- config file ----
    cfg_path = os.path.join(ROOT, "openwrt/usteer-pro/files/etc/config/usteer-pro")
    init_path = os.path.join(ROOT, "openwrt/usteer-pro/files/etc/init.d/usteer-pro")
    check(os.path.exists(cfg_path), "missing /etc/config/usteer-pro asset")
    check(os.path.exists(init_path), "missing /etc/init.d/usteer-pro asset")
    check(not os.path.exists(os.path.join(ROOT, "openwrt/usteer-ng")),
          "legacy openwrt/usteer-ng directory must be removed")
    cfg = open(cfg_path).read()
    init = open(init_path).read()

    init_only = {"enabled", "network"}
    active = {}
    for line in cfg.splitlines():
        m = re.match(r"^\s*option\s+'([^']+)'\s+'([^']*)'\s*$", line)
        if m:
            active[m.group(1)] = m.group(2)
    unknown = set(active) - set(by_name) - init_only
    check(not unknown, f"config has unknown options: {sorted(unknown)}")
    for name, opt in by_name.items():
        check(name in cfg, f"config does not document option {name}")
        typ = opt["type"]
        if typ in ("bool", "u32", "i32", "string"):
            check(name in active, f"config lacks canonical default line for {name}")
            expected = ("1" if opt["default"] else "0") if typ == "bool" else str(opt["default"])
            check(active[name] == expected,
                  f"config default mismatch for {name}: {active[name]!r} != {expected!r}")
        elif name in ("ap_classes", "ap_class_radios", "mac_overrides"):
            check(name in cfg, f"config does not document option {name}")
        else:
            check(re.search(rf"(?m)^\s*#?\s*list\s+{re.escape(name)}(?:\s|$)", cfg),
                  f"config does not document list option {name}")

    for section in ("ap_class", "ap_class_radio", "mac_override"):
        check(re.search(rf"(?m)^\s*#?[;\s]*config\s+{section}(?:\s|$)", cfg),
              f"config does not document section {section}")
    for section in ("ap_classes", "ap_class_radios", "mac_overrides"):
        check(not re.search(rf"(?m)^\s*#?[;\s]*config\s+{section}(?:\s|$)",
                            cfg.replace("#; ", "")),
              f"config uses legacy plural {section} section")
    for field in ("protected", "fallback_only"):
        check(re.search(rf"(?m)^\s*#?[;\s]*option\s+{field}\b", cfg),
              f"config does not document ap_class field {field}")
        check(re.search(rf"\b{field}\b", init), f"init omits ap_class field {field}")
    check("usteer-ng" not in cfg and "ubus" not in cfg or "ubus call usteer-pro" in cfg,
          "config references legacy namespace")

    # ---- init script ----
    check("PROG=/usr/sbin/usteer-pro" in init, "init PROG must be /usr/sbin/usteer-pro")
    check("ubus" in init and "usteer-pro apply_config" in init,
          "init must call usteer-pro apply_config")
    check("wait_for usteer-pro" in init, "init must wait for usteer-pro ubus object")
    check("procd_open_instance" in init and "procd_close_instance" in init,
          "init must use procd")
    check("procd_add_reload_trigger usteer-pro" in init,
          "init reload trigger must use usteer-pro")
    allowed_json = {
        "json_init", "json_add_int", "json_add_string", "json_add_boolean",
        "json_add_array", "json_add_object", "json_close_array",
        "json_close_object", "json_dump",
    }
    for helper in set(re.findall(r"\bjson_[A-Za-z0-9_]+\b", init)):
        check(helper in allowed_json, f"init uses unavailable jshn helper {helper}")
    for forbidden in ("set_config", "set_node_data", "delete_node_data", "update_config",
                      "/sbin/usteerd", "/etc/usteer"):
        check(forbidden not in init, f"init contains legacy reference {forbidden}")
    for name in ("ap_classes", "ap_class_radios", "mac_overrides", "apply_config"):
        check(name in init, f"init does not serialize {name}")

    seen = {}
    for m in re.finditer(
            r'(?m)^\s*_uci_(bool|int|string)\s+"\$section"\s+(\w+)\s+(\S+)\s*$', init):
        kind, name, default = m.groups()
        check(name in by_name, f"init serializes unknown option {name}")
        check(name not in seen, f"init serializes option {name} more than once")
        typ = by_name[name]["type"]
        expected_kind = {"bool": "bool", "u32": "int", "i32": "int"}.get(typ, "string")
        check(kind == expected_kind, f"init type mismatch for {name}")
        if typ == "bool":
            expected = "1" if by_name[name]["default"] else "0"
            check(default == expected, f"init bool default mismatch for {name}")
        elif typ in ("u32", "i32"):
            check(default == str(by_name[name]["default"]),
                  f"init numeric default mismatch for {name}")
        seen[name] = kind
    for name, opt in by_name.items():
        if opt["type"] in ("bool", "u32", "i32", "string"):
            check(name in seen, f"init omits canonical option {name}")
        elif name in ("ssid_list", "event_log_types", "aggressiveness_mac_list"):
            check(re.search(rf'_uci_list\s+"\$section"\s+{re.escape(name)}\b', init),
                  f"init omits list option {name}")
        elif name == "interfaces":
            check('_serialize_interfaces "$section"' in init,
                  "init omits interfaces serialization")
        else:
            uci_type = {
                "ap_classes": "ap_class",
                "ap_class_radios": "ap_class_radio",
                "mac_overrides": "mac_override",
            }.get(name, name)
            check(re.search(rf"config_foreach\s+\w+\s+{re.escape(uci_type)}\b", init),
                  f"init omits section array {name} ({uci_type})")
    for name in ("ssid_list", "event_log_types", "aggressiveness_mac_list"):
        check(name in by_name, f"schema changed: expected option {name}")

    # ---- profiles ----
    profiles = schema.get("profiles", [])
    names = [p.get("name") for p in profiles]
    check(names == ["balanced", "temporary", "high_density", "legacy_iot", "monitor_only"],
          f"unexpected profile names/order: {names}")
    for p in profiles:
        check(p.get("title") and p.get("description"),
              f"profile {p.get('name')} missing metadata")
        opts = p.get("options")
        check(isinstance(opts, dict) and opts, f"profile {p.get('name')} has no options")
        for name, value in opts.items():
            check(name in by_name, f"profile {p['name']} uses unknown option {name}")
            opt = by_name[name]
            typ = opt["type"]
            check(typ in ("bool", "u32", "i32", "string"),
                  f"profile {p['name']} uses non-scalar option {name}")
            if typ == "bool":
                check(isinstance(value, bool), f"profile {p['name']}.{name} must be bool")
            elif typ in ("u32", "i32"):
                check(isinstance(value, int) and not isinstance(value, bool),
                      f"profile {p['name']}.{name} must be integer")
                if "min" in opt:
                    check(value >= opt["min"], f"profile {p['name']}.{name} below min")
                if "max" in opt:
                    check(value <= opt["max"], f"profile {p['name']}.{name} above max")
            else:
                check(isinstance(value, str), f"profile {p['name']}.{name} must be string")
    mon = next(p for p in profiles if p["name"] == "monitor_only")
    check(mon["options"].get("monitor_only") is True,
          "monitor_only profile must set monitor_only=true")

    # ---- runtime namespace hygiene ----
    for root, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "tests")]
        for fn in files:
            if not fn.endswith((".c", ".h", "CMakeLists.txt")):
                continue
            path = os.path.join(root, fn)
            text = open(path, errors="replace").read()
            for legacy in ("set_config", "set_node_data", "delete_node_data", "update_config"):
                if re.search(r"\b" + legacy + r"\b", text):
                    fail(f"legacy reference {legacy} in {os.path.relpath(path, ROOT)}")
            if "/sbin/usteerd" in text:
                fail(f"legacy reference /sbin/usteerd in {os.path.relpath(path, ROOT)}")
            if fn == "CMakeLists.txt":
                check("ADD_EXECUTABLE(usteer-pro" in text, "CMake must build usteer-pro")
                check("USTEER" not in "" and "PROJECT(usteer-pro" in text,
                      "CMake project must be usteer-pro")
    ubus_text = open(os.path.join(ROOT, "ubus.c"), errors="replace").read()
    for legacy_method in ('"set_config"', '"update_config"', '"set_node_data"',
                          '"delete_node_data"'):
        check(legacy_method not in ubus_text, f"legacy ubus method {legacy_method} present")
    check('"apply_config"' in ubus_text and '"get_schema"' in ubus_text,
          "ubus API missing canonical methods")
    print(f"Parity OK: {len(options)} options, {len(profiles)} profiles, config/init/profile agree.")


if __name__ == "__main__":
    main()
