# Changelog

All notable changes to this add-on are recorded here. Dates are approximate
(reconstructed from development history; there was no prior changelog).

## [2.1.0] - 2026-12-03

### Added
- `ge_monitor.py listen` redacts serial numbers by default: dongle, inverter,
  BMS and battery-pack serials are replaced with stable same-length pseudonyms
  (e.g. `TC2337G165` -> `TC0000X001`) in the log and console, so captures can be
  shared. The dongle still receives its original bytes. `--no-redact` disables it.
- `ge_monitor.py redact` to pseudonymise an existing capture log.

### Fixed
- Battery packs on AIO systems were created as separate devices under their own
  pack serial, linked to a non-existent inverter device (2.0.0). On AIO systems
  battery and BCU frames carry the serial of the device they describe, not the
  inverter's. Frames are now attributed via their dongle: the inverter serial is
  learned from the dongle's inverter frames (bus address 0x11); frames that
  arrive before it is known are skipped. Inverter and meter IDs are unchanged.
  The wrongly keyed 2.0.0 discovery configs are removed.
- Battery packs have 12 temperature sensors (IR90-101), not 24. IR102-113 hold
  the next pack's readings on Gen3 and zeros on AIO, so `t_cell_13`..`t_cell_24`
  showed another pack's temperatures or 0 degC. They are no longer published and
  their retained discovery configs are removed.

### Removed
- Compiled `__pycache__/*.pyc` files committed by mistake; added `.gitignore`.

### Notes
- Only serials in the GivEnergy format (2 letters, 4 digits, letter, 3 digits)
  are redacted. Frame CRCs no longer match after redaction; the decoder does
  not check them.

## [2.0.0] - 2026-12-02

### Changed
- **Breaking:** entity IDs, device identifiers and MQTT state topics are now
  keyed on the inverter serial number, so multiple inverters no longer overlap.
  Unique/object ID `givenergy_<serial>_<device>_<field>`, state topic
  `<base_topic>/<serial>/<device>/<field>`, device names include the serial.
  The serial is read from each frame (present in inverter, meter and battery
  pages); the dongle serial is used as fallback.
- Meters and battery packs are linked (`via_device`) to their own inverter.

### Added
- Inverter device carries `serial_number` in its discovery device block.

### Removed
- Retained 1.x discovery configs (`givenergy_<device>_<field>`) are cleared on
  first publish of each field, so old overlapping entities are removed rather
  than left stale. History and statistics of those entities are not migrated.

## 1.2.1

Added
- Add-on icon (`icon.png` / `logo.png`).

Fixed
- Removed the hardcoded `io.hass.version` (and other `io.hass.*`) LABELs from the
  Dockerfile. The supervisor injects these itself and `config.yaml` `version:` is
  authoritative; the hand-set label competed with the supervisor's value and is
  the likely cause of the "upgrading 1.0.0 -> 1.0.0" dialog. Not verified against
  a live supervisor.

Note
- If the upgrade dialog still shows the wrong version, the old image is cached:
  uninstall the add-on, reload the local repository (or restart Supervisor), then
  install fresh rather than upgrading in place.

## 1.2.0

Added
- Friendly sensor names. For fields GivTCP exposes, names are taken from
  GivTCP's own `read.py` mapping (britkat1980/giv_tcp), e.g. `v_ac1` ->
  "Grid Voltage", `battery_soc` -> "SOC". Fields GivTCP does not name fall back
  to a derived title-cased name (e.g. `v_cell_01` -> "Cell 01 Voltage"); these
  are generated, not GivTCP names.
- `object_id` in discovery payloads so entity IDs stay stable regardless of the
  friendly name.

Known limitations
- ~81 of ~378 fields have a GivTCP name; the rest use derived names.
- GivTCP name extraction takes the first assignment per field; GivTCP's
  context-dependent reuse of some names is not fully reproduced. Not verified
  against a running GivTCP instance.

## 1.1.0

Fixed
- Build failure on Supervisor 2026.04.0+: `BUILD_FROM` is no longer supplied and
  `build.yaml` is no longer read. Base image is now pinned with an explicit
  `FROM` in the Dockerfile; `build.yaml` removed.
- Battery cell temperature reported ~333 degC. Cause: the library maps
  temperature to IR76-79, but this dongle's page carries cell voltages through
  IR60-83 and the real per-cell temperatures at IR90-113. Battery map corrected
  (capture-anchored). Pack reports 24 cells / 24 temperatures, not 16.
- Cell voltages displayed as integers. Added `suggested_display_precision` to
  discovery payloads (milli -> 3, centi -> 2, deci -> 1) so Home Assistant does
  not round.
- Incorrect `%` unit on `pf_limit_load_*` / `pf_limit_pf_*` (added by a naming
  heuristic; the library assigns no unit). Unit removed; type corrected
  `int16` -> `uint16` to match the library. `p_export_limit` unit corrected
  `%` -> `W`.

Notes
- `pf_limit_*` scaling is unconfirmed. Values left raw/unitless rather than
  guessed (e.g. a raw 20000 is likely an encoded power factor, but this is not
  verified).

## 1.0.0

Initial packaging. Did not build successfully on Supervisor 2026.04.0+ (see the
`BUILD_FROM` fix in 1.1.0), so this version was never a working install.

Included
- Read-only listener on TCP 7654 for the GivEnergy dongle's plaintext upload.
- Decoder reusing the register maps from the standalone monitor script.
- MQTT publishing with Home Assistant discovery: inverter device, per-meter
  devices, per-battery-pack devices; meters/packs grouped under the inverter via
  `via_device`.
- GUI-configurable MQTT host, port, username, password, TLS, TLS-insecure, plus
  listen port, heartbeat toggle, topics, prefix, publish interval, log level.
- No writes to the inverter, no upstream forwarding to GivEnergy.
