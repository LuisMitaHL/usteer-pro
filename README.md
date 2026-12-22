# usteer-pro

`usteer-pro` is a client-steering daemon for OpenWrt 25.12+ networks. It
coordinates probe/association admission steering, band preference, BSS
Transition Management (802.11v), measurement-assisted signal steering and
load-aware steering across multiple APs.

The policy model is intentionally safe by default: automation discovers radios,
capabilities and topology, normal steering is capability-aware and least
disruptive first, and per-radio/per-client overrides remain explicit. A
`monitor_only` mode never steers, disassociates, kicks or asks clients to scan.

This project is based on the OpenWrt `usteer` steering daemon by Felix Fietkau
and contributors, and on the `usteer-ng` fork by NilsRo. Runtime identity and
APIs are `usteer-pro` only; upstream attribution is retained here and in the
license/source headers.

## Runtime namespace

| Item | Path / name |
|---|---|
| Daemon | `/usr/sbin/usteer-pro` |
| Init script | `/etc/init.d/usteer-pro` |
| UCI config | `/etc/config/usteer-pro` |
| Ubus object | `usteer-pro` |
| Syslog identity | `usteer-pro` |

The OpenWrt package recipe and `luci-app-usteer-pro` are maintained by the
downstream package feed; this repository owns the daemon sources, host tests
and source runtime assets under `openwrt/usteer-pro/files/`.

## Configuration

UCI is the external configuration interface. The binary embeds the canonical
option schema and defaults; the init script serializes every canonical option
and AP class / override section into one `ubus call usteer-pro apply_config`
request after daemon start and on reload.

```sh
# Show canonical schema, defaults and profile presets
ubus call usteer-pro get_schema

# Show the active canonical configuration and steering ring buffer
ubus call usteer-pro get_config
ubus call usteer-pro get_events '{"limit": 50}'

# Apply canonical values directly (full replacement; resets defaults first)
ubus call usteer-pro apply_config '{"schema_version":1,"monitor_only":true}'
```

Malformed or out-of-range values are rejected with an error and the last valid
configuration stays active. Configuration is reset to defaults before each
apply, so unsupported or legacy keys are never silently accepted.

### AP classes and roles

AP classes are named in the `ap_classes` configuration option, assigned to
radios in `ap_class_radios`, and map to UCI `config ap_class` and
`config ap_class_radio` sections. They can override per-radio discovery:

- `role`: `normal`, `directional`, `edge`, `last_resort` (or `auto`).
  Roles are presets for the orthogonal `protected` and `fallback_only` flags;
  both flags are stored explicitly in the class and sent to peers. Explicit
  flag values override the role preset. Protected classes are never kicked,
  force-disconnected, or pulled back for capacity/load. `edge` remains a valid
  steering destination. `fallback_only` classes are entered only when no
  better normal candidate exists, its signal margin and release-hold apply.
- `tier`: `0` disables the tier guard; higher tiers are preferred. Moving to a
  lower tier is allowed only when it wins by the normal signal margin, never
  for capacity/load alone.
- `capacity_weight`: relative capacity share used for load eligibility and
  capacity pull-back.
- `signal_offset`: class-level signal bias in dB.
- `protected` / `fallback_only`: explicit booleans (defaults derived from role
  when omitted: `edge`/`last_resort` => protected; `last_resort` =>
  fallback_only).

Automatic radio setup never silently applies `edge`, `directional` or
`last_resort`; those appear as `role_hint`/`role_hint_reason` suggestions in
node views for operator confirmation.

### Per-MAC overrides

```text
config mac_override 'printer'
	option mac 'aa:bb:cc:dd:ee:ff'
	option mode 'sticky'                  # auto|never|sticky
	option preferred_method 'any'         # any|bss_tm|probe_auth_assoc
	option forbidden_method 'none'        # none|bss_tm|probe_auth_assoc|kick
	option aggressiveness '2'             # 0..4
```

`never` disables steering for that client; `sticky` biases retaining the
current AP and refuses capacity/band-only moves. `preferred_method` and
`forbidden_method` restrict action selection, and `aggressiveness` overrides
the global level for that client. Global `monitor_only` always wins.

### Profiles

Profiles are explicit presets over documented UCI options; applying one writes
those options and the init script then applies them through `apply_config`.
Available profiles (see `get_schema` for the authoritative values):

- `balanced` - safe default for mixed sites.
- `temporary` - faster convergence for temporary/event venues.
- `high_density` - tighter load/capacity thresholds.
- `legacy_iot` - lower steering pressure and polite BSS-TM only.
- `monitor_only` - observation only; sets `monitor_only=true`.

## Ubus API

- `get_status` - version/uptime, mode, detected profile, topology counts,
  capabilities and observable warnings.
- `get_schema` - canonical `schema_version:1` JSON schema with options,
  defaults, bounds, groups and profiles.
- `get_config` - active canonical configuration.
- `apply_config` - validated full replacement.
- `get_events` - bounded in-memory event ring (`clears_on_restart:true`,
  `dropped`, `events`), filters: `client`/`mac`, `action`, `severity`, `limit`.
- `local_info`, `remote_hosts`, `remote_info`, `connected_clients`,
  `get_clients`, `get_client_info` - topology, node policy metadata and client
  protocol/override/steering state views.

Steering decisions, skips, attempts, outcomes, cooldowns and forced kicks are
also logged to syslog under the `usteer-pro` identity.

## Building and verification

Host-only unit and parity tests need only a C compiler and Python 3:

```sh
make test
```

This builds and runs the pure policy/config/event-ring tests and verifies
schema/defaults versus the UCI config, init serializer and profile tables.
The full OpenWrt package build is performed by the package feed/build server
because it requires libubox, libubus, libnl-tiny and hostapd headers.

## Submitting patches

Development happens on the `development` branch. Keep policy changes covered by
host tests and keep config/init/profile tables in schema parity.
