# AGENTS.md — usteer-pro

Normative behavior lives in `SPEC.md`. Runtime identity is `usteer-pro` only
(`/usr/sbin/usteer-pro`, `/etc/init.d/usteer-pro`, `/etc/config/usteer-pro`,
ubus object `usteer-pro`, syslog tag `usteer-pro`). Do not add legacy
`usteer-ng`/`usteer` runtime names, legacy ubus methods or opkg/ipk docs.

## Layout quick reference

- `config_core.{c,h}` — canonical option schema, defaults, profile presets,
  validation helpers and MAC/enum parsers (pure C, host-testable).
- `config_blob.c` — canonical `get_schema`/`get_config`/`apply_config` blobmsg
  adapter and runtime side effects.
- `policy_core.{c,h}` — pure policy decisions: role flags, tier/signal/capacity
  guards, hysteresis and release hold, action ladder and forced-kick guards.
- `policy.c` — runtime steering coordinator (scan/BSS-TM/forced/kick paths,
  load and capacity pull-back, outcome/cooldown tracking).
- `event_ring.{c,h}`, `event.c` — bounded event ring and syslog/ubus events.
- `openwrt/usteer-pro/files/` — source-owned runtime config/init assets.
- `tests/` — host unit tests, schema dumper and parity checker.
- `README.md` — user-facing configuration/API documentation.

## Verification commands

Run these from the repository root after any change:

```sh
make clean test
```

`make test` builds the pure core with host `cc` (no libubox/libubus headers
needed), runs all unit test groups, then runs the parity checker:

```sh
python3 tests/parity_check.py /tmp/usteer-pro-tests/dump_schema
```

Parity verifies that every schema option appears exactly once with defaults,
the UCI config documents and defaults every option, the init script serializes
every scalar/list/section option, profile presets only use valid canonical
options/enums/ranges, and legacy method/runtime names are absent.

Additional hygiene checks:

```sh
git grep -nE 'usteer-ng|/sbin/usteerd|"(set|update)_config"|"(set|delete)_node_data"' -- ':!SPEC.md' ':!tests/'
git status --short
```

The full daemon cannot be compiled on a host without OpenWrt/libubox headers;
the package/feed build server compiles `CMakeLists.txt` (CMake target
`usteer-pro`, installed to `/usr/sbin/usteer-pro`). After deploying a build to
a test router, smoke-test the runtime API:

```sh
ubus wait_for usteer-pro
ubus call usteer-pro get_schema
ubus call usteer-pro get_config
ubus call usteer-pro get_status
ubus call usteer-pro get_events '{"limit":20}'
/etc/init.d/usteer-pro reload
logread -e usteer-pro | tail -50
```

For config apply failures, confirm the init script logs
`apply_config failed; keeping last valid configuration` and that the previous
configuration remains active.

## Change rules

- Schema/defaults in `config_core.c` are authoritative. Keep
  `/etc/config/usteer-pro`, the init serializer, profiles and README in parity;
  `make test` must pass.
- Policy invariants to preserve when touching steering:
  `monitor_only` blocks every steer/scan/disassoc/kick path; per-MAC `never`
  blocks steering; `edge`/`last_resort` are never kicked or force-disconnected;
  `last_resort` is fallback-only with margin/release hold; tier guards are
  absolute against capacity/load; forced disconnect is severe + verified
  candidate + gentler exhausted/unsupported + aggressiveness 4 + cooldown and
  never used for band preference or capacity alone.
- Add pure-logic tests in `tests/test_core.c` for policy/schema/parser changes.
- Do not edit `looperwrt-packages` or `laotrared-aurora-build` from this repo.
  Do not push; commit locally on `development`.
