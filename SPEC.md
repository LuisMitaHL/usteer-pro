# usteer-pro Specification

Normative behavior and quality bar for `usteer-pro` and `luci-app-usteer-pro`. Existing code that
deviates is cleanup backlog unless called out as a deliberate implementation default.

## Purpose and scope

- Default client-steering component for OpenWrt 25.12+: daemon package `usteer-pro` and LuCI package
  `luci-app-usteer-pro`.
- Target deployments: medium-to-large multi-AP sites and temporary/event sites, with mixed AP
  hardware/roles and a very mixed STA pool (including legacy and IoT clients).
- Goals: effortless, safe-by-default setup; automatic radio/topology/capability discovery; automatic,
  capability-aware choice of the least disruptive steering method; explicit overrides for special cases.
- Non-goals: central/cloud controller; WLAN, security, or 802.11r/hostapd configuration management;
  OS/device fingerprinting; autonomous learning or switching of global thresholds/profiles; upstream
  `usteer`/`usteer-ng` config or ubus compatibility.

## Policy model

- **Radio vs BSS**: all BSS on one radio share airtime, capacity, and overload state. Auto-created
  classes may share semantics, but radio assignment is always through explicit named AP classes;
  operator edits and auto-seeded radio references stay consistent.
- **AP class fields**:
  - `tier`: `0` means no tier guard; otherwise higher tiers are preferred. Lower-tier movement is
    allowed only when the lower tier wins by the normal signal margin, never for capacity/load alone.
  - `capacity_weight`: relative capacity share for overload/load targets and capacity pull-back;
    eligibility honors hysteresis, max signal loss, and sustained-overload timing.
  - `signal_offset`: class-level signal bias (e.g. directional antennas).
  - Role presets: `normal`, `directional` (normal behavior plus signal offset), `edge` (valid
    destination, protected), `last_resort` (fallback-only, protected). Data model keeps orthogonal
    `protected=1` (edge, last_resort) and `fallback_only=1` (last_resort) flags rather than relying
    only on role names.
- **Role invariants**:
  - `edge` and `last_resort` radios are never kicked or force-disconnected, and are excluded from
    capacity/load pull-back.
  - `edge` remains a valid normal steering destination (ranked with its offset).
  - `last_resort` is entered only as a fallback when no better candidate exists within its signal
    margin, and only after the release hold permits re-entry.
  - Tier guards are absolute: capacity/load can never justify forcing a client onto a lower tier.
- **Steering ladder** (least disruptive effective action first):
  1. Passive/in-band guidance: 802.11k neighbor reports/beacon/link measurements where available,
     probe/auth/association admission steering, band preference, ESS neighbor coordination.
  2. 802.11v BSS-Transition Management (BSS-TM), polite request.
  3. BSS-TM with disassociation-imminent/timer escalation, only when configured/needed.
  4. Forced disassociation/kick as a strict last resort.
- **Capability-aware automation**:
  - Inspect protocol data and observed behavior: 802.11k/v support, supported bands/rates,
    BSS-TM responses, rejections, timeouts, and successful/ignored requests. No OS/device-type
    fingerprinting.
  - Automatically select the least-intrusive effective action the client supports; skip unavailable
    actions and fall back to compatible methods. Legacy clients without 802.11k/v must work and stay
    connected using only compatible mechanisms; never send unsupported actions.
  - Remember per-client outcomes, back off/cooldown ignored or rejected requests, and escalate only
    as needed. Per-MAC overrides (force/forbid method, aggressiveness, sticky/no-steer) take precedence.
  - Forced disconnect is permitted only when all of the following hold: client is severely degraded;
    a verified better candidate exists; gentler methods are unsupported, ignored, or exhausted; the
    client is not protected (`edge`/`last_resort`); the attempt is rate-limited/cooldown and logged.
    Never force-disconnect for band preference or capacity/load alone; otherwise keep the client
    connected and report the limitation.
- **Safety invariants**: `monitor_only` never steers, disassociates, or kicks, even if other options
  request it. Auto mode activates features only when applicable (e.g. band steering only with
  multiple usable bands, coordination only with reachable neighbors) and never simulates unsteerable
  behavior. Decisions, actions, and reasons are observable in logs/ubus/UI.

## Functional requirements

- **Automatic setup and operation**: a minimal configuration auto-discovers radios, classes, radios'
  hardware-derived tier/capacity/band capability, peers, and topology; derives balanced steering
  defaults without manual per-radio setup. `edge`, `directional`, and `last_resort` are never silently
  auto-applied: offer them as clearly marked hints/guesses requiring confirmation. Runtime adaptation
  uses measured signal/load/overload/release behavior; no persistent global learning and no autonomous
  switching of global thresholds or profiles.
- **Profiles**: profile mechanism plus core intents: default auto/balanced, temporary/mixed venue,
  high-density, legacy/IoT, and monitor-only. Exact numeric preset values are tested implementation
  defaults, not normative spec constants. Applying a profile explicitly writes the documented UCI
  options; there is no hidden runtime overlay that reverts a user's manual option edit.
- **Temporary deployments**: fast auto-detection, one-select profile/apply/reset, immediate local
  convergence, stateless local peer coordination; no controller, cloud, or long-lived learning.
- **Platform and identity**: OpenWrt 25.12+ only (`apk`, `procd`, `ubus`, `netifd`, hostapd/
  wpa_supplicant). Everything runtime-facing uses the `usteer-pro` namespace: package `usteer-pro`,
  `/etc/init.d/usteer-pro`, `/etc/config/usteer-pro`, ubus object `usteer-pro`, LuCI package/app
  `luci-app-usteer-pro`. Upstream attribution appears only in docs/README/license; no runtime
  `usteer-ng` references. No compatibility shims or legacy ubus/config formats.
- **Configuration and API**:
  - Daemon option schema/defaults are canonical. UCI is the external config interface; init script,
    config file, ubus API, LuCI JS, and profile tables are derived/checked by automated parity tests.
  - Ubus API exposes one coherent schema using `usteer-pro`; legacy `set_config`/`set_node_data`
    methods and their formats are removed. Inputs are validated; malformed/missing data and absent
    hostapd/ubus capabilities degrade gracefully with warnings, never crashes.
  - LuCI provides monitoring, warnings (e.g. unavailable action/capability, missing/uncertain
    topology), and configuration. Primary UX is intent-level (auto setup, profiles, per-class and
    per-MAC overrides, monitor-only); raw thresholds and mechanism knobs remain under an advanced/
    override surface and are never required for normal mixed-role setup.
- **Localization**: standard LuCI `po2lmo` wiring. English source messages and maintained Spanish
  (`es`) translation compile and install with the app. Other locale directories are removed/deferred
  until actually translated and shipped.

## Packaging, repository layout, and quality bar

- `usteer-pro` repo: daemon source, tests, docs, and source-owned runtime assets. No duplicate
  `openwrt/usteer-ng/Makefile` or build recipe. `looperwrt-packages` owns authoritative OpenWrt build
  recipes/packaging metadata for `usteer-pro` and `luci-app-usteer-pro`; the LuCI app remains a
  separate package. Existing review findings are cleanup backlog, not intended behavior: remove dead
  code, unused mirrors, stale identity, and unwired assets.
- Automatic verification covers policy invariants (tier/role/flags, capacity math/hysteresis/release,
  capability/action selection, forced-kick guards, config parsing), option/UI/profile parity,
  localization compile/install, and a clean feed-package build. Verification commands live in
  `AGENTS.md`.

## Acceptance scenarios

1. Fresh minimal install discovers radios/peers and runs balanced steering; standalone sites omit
   inapplicable actions; `monitor_only` never steers or kicks.
2. Mixed AP roles: `edge` works as a destination but is never kicked; `last_resort` is fallback-only
   with margin/release; capacity/load never overrides tier guards; non-normal roles are not silently
   auto-applied.
3. Mixed STAs: legacy clients without 802.11k/v receive no incompatible action and no crash; capable
   clients use BSS-TM first; rejects/ignores back off; forced disconnect only under the last-resort
   guards and is logged.
4. Applying a profile writes documented UCI options; a later manual edit persists; parity tests prove
   config/defaults/init/ubus/UI agreement.
5. Clean build from the feed recipe yields working `usteer-pro` service/config/ubus and
   `luci-app-usteer-pro` with compiled Spanish translation and no `usteer-ng` runtime references.
6. Temporary site setup uses one profile/apply/reset with immediate local convergence and no
   persistent controller/cloud state.
