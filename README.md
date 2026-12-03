# GivEnergy MQTT Telemetry (read-only)

Passive telemetry bridge for GivEnergy inverters. It listens for the data your
GivEnergy communications dongle already sends to the cloud, decodes it, and
publishes the values to MQTT with Home Assistant discovery. An **Inverter**
device, one device **per external meter**, and one device **per battery pack**
appear automatically.

It is designed to sit alongside **GivTCP** as an extra telemetry source —
useful when GivTCP runs in *light mode*, since this add-on surfaces meter and
per-pack battery data that light mode may not poll.

## What it does and does not do

- **Read-only.** It never writes to the inverter and constructs no write frames.
- **No upstream forwarding.** Captured data goes only to your MQTT broker. It is
  never relayed to GivEnergy.
- **No cloud dependency.** Everything stays on your LAN.
- The only bytes it sends back to the dongle are heartbeat echoes to keep the
  TCP session alive. Set `heartbeat: false` to disable even those (the dongle
  will then reconnect periodically).

## Prerequisite: redirect the dongle to this host

The dongle uploads to `comms.givenergy.cloud:7654` over plaintext TCP. For this
add-on to receive that traffic, you must redirect that hostname to the Home
Assistant host on your network. This add-on does **not** and cannot do the
redirect for you. Options:

- **Local DNS override** (recommended): on your Pi-hole / AdGuard / router,
  make `comms.givenergy.cloud` resolve to the Home Assistant host IP.
- **Firewall redirect**: DNAT traffic to `comms.givenergy.cloud:7654` to the
  Home Assistant host.

Security/privacy note: redirecting this hostname also stops the dongle reaching
GivEnergy's cloud, which disables the GivEnergy app, remote control, and OTA
firmware updates. That may be exactly what you want, but it is a deliberate
trade-off. If you want to keep cloud connectivity, this passive-capture approach
is not compatible with it on the same dongle, because the dongle opens a single
session to a single destination.

Dongle generations: the older USB-WiFi dongle uses this plaintext protocol.
The newer dongle ships an encrypted firmware image, but that does not mean an
encrypted uplink — a current-generation dongle on a Gen3 inverter (latest
chipset) has been confirmed to use the same plaintext `59590001` framing to
`comms.givenergy.cloud:7654`, and this add-on decodes it. This is confirmed for
at least that configuration (N=1 on the newer generation); it does not prove
every newer unit behaves identically or that no encrypted path exists in other
setups. If your dongle produces a connection but no decodable frames, check the
log at `log_level: debug`.

## Configuration

All options are set in the add-on's Configuration tab:

| Option | Meaning |
|--------|---------|
| `mqtt_host` | Broker host. Leave as `core-mosquitto` to auto-use the HA Mosquitto add-on. |
| `mqtt_port` | Broker port (1883 plain, 8883 typical TLS). |
| `mqtt_username` / `mqtt_password` | Broker credentials. Leave blank to inherit HA's MQTT service credentials. |
| `mqtt_tls` | Enable TLS to the broker. |
| `mqtt_tls_insecure` | Skip broker certificate verification (only if you use a self-signed cert and understand the risk). |
| `listen_port` | Port to receive the dongle (default 7654). |
| `heartbeat` | Answer the dongle's heartbeats to keep it connected. |
| `discovery_prefix` | HA discovery prefix (default `homeassistant`). |
| `base_topic` | MQTT topic root for state (default `givenergy`). State is published under `<base_topic>/<inverter serial>/...`. |
| `device_prefix` | Friendly-name prefix for the created devices. |
| `publish_interval` | Minimum seconds between publishes per field (0 = every frame). Raise to reduce broker traffic. |
| `log_level` | `debug` / `info` / `warn` / `error`. |

If `mqtt_host` is left at `core-mosquitto` (or blank) and the HA MQTT service is
available, the add-on auto-fills host, port, and credentials from Home Assistant.

## Data confidence

Register names and scalings come from the community GivTCP async library. The
inverter single-phase input registers, holding registers, external meter
registers, and battery cell block are decoded with high confidence. The
three-phase 1000-series input registers use offsets verified against real
captures; a few remain best-effort. Values that could not be confidently mapped
are omitted rather than mislabelled. If a value looks wrong, cross-check against
the inverter display before relying on it.

## Tested hardware

Based on captures from two installations; anything else is untested.

- **Gen3 three-phase hybrid** (current dongle): inverter, two meters and six
  battery packs decoded.
- **Gen1 AIO + Gateway** (WiFi dongles, also plaintext): each unit gets its own
  devices; AIO battery packs (24 cells, 12 temperatures) decoded. Not decoded
  yet: Gateway pages IR1600-1900 and the AIO battery controller pages.
- **WiFi 6 dongle** (Hi-Flying HF-WE200, firmware 1.00.04): in one report it
  connected to neither this add-on nor the GivEnergy cloud after the DNS
  redirect; cause unknown. Its web interface's network page shows the Server
  Address and Port it uses.

## Entities created

- **Inverter**: PV/AC voltages and currents, frequency, battery voltage/SOC,
  temperatures, power flows, energy accumulators, plus holding-register config
  (including grid-protection limits, read-only).
- **Meter 1..N**: per-phase voltage/current/power, power factor, frequency,
  import/export energy.
- **Battery pack 1..N**: per-cell voltages and pack temperatures.

Meters and battery packs are linked under the inverter device via `via_device`.

## Making a capture for troubleshooting

`ge_monitor.py` in this repository is a standalone listener that logs the raw
dongle frames. Stop the add-on (or point the DNS override at another machine),
then run:

```
python3 ge_monitor.py listen --port 7654 --log capture.log
```

Serial numbers (dongle, inverter, BMS and battery packs) are redacted by
default: each is replaced by a stable pseudonym such as `TC0000X001`, keeping
the two-letter type prefix. Only serials in the GivEnergy format (two letters,
four digits, a letter, three digits) are matched; check the log before sharing
it. To redact a log made earlier: `python3 ge_monitor.py redact capture.log`.

## Multiple inverters

All IDs and topics are keyed on the inverter serial number, which is present in
every frame (inverter, meter and battery pages alike), so each inverter gets its
own set of devices. If the inverter serial is missing, the dongle serial is used.

- State topic: `<base_topic>/<serial>/<device>/<field>`, e.g.
  `givenergy/tc2337g165/meter1/v_phase_1`
- Unique ID / object ID: `givenergy_<serial>_<device>_<field>`
- Device names include the serial, e.g. `GivEnergy Meter 1 (TC2337G165)`

Each dongle opens its own connection to the add-on; redirect every dongle to it.

### Upgrading from 1.x

1.x used IDs and topics without a serial (`givenergy_meter1_v_phase_1`,
`givenergy/meter1/v_phase_1`). From 2.0.0, Home Assistant creates new entities
with new entity IDs. On first publish the add-on clears each old retained
discovery config, so the old entities are removed instead of left stale. History
and long-term statistics stay attached to the old entity IDs and are not carried
over; dashboards, automations and Energy dashboard sources must be re-pointed.
