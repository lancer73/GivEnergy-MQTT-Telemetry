#!/usr/bin/env python3
"""
ge_mqtt_bridge.py — GivEnergy dongle -> MQTT bridge for Home Assistant.

Listens on TCP 7654 for the GivEnergy dongle's plaintext upload, decodes each
frame, and publishes values to an MQTT broker using Home Assistant MQTT discovery
so an Inverter device, per-meter devices, and per-battery-pack devices appear
automatically.

READ-ONLY / PRIVACY POSTURE
  * Never writes to the inverter (emits no 0x06/0x10 frame).
  * Never forwards traffic upstream to GivEnergy. Data stays on your LAN/broker.
  * The only bytes sent to the dongle are heartbeat echoes to keep the socket
    alive (disable with heartbeat=false).
  * No cloud dependency; intended to run alongside GivTCP (e.g. GivTCP in light
    mode) as a passive telemetry source.

Configuration is read from /data/options.json (Home Assistant add-on options)
when present, else from environment variables, else from CLI flags — so it runs
both as an add-on and standalone.
"""

import json
import os
import socket
import ssl
import sys
import threading
import time
import argparse

import paho.mqtt.client as mqtt

import ge_monitor as gm
from ge_structured import decode_record, device_for
from friendly_names import friendly


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

def load_config():
    cfg = {
        "listen_host": "0.0.0.0",
        "listen_port": 7654,
        "heartbeat": True,
        "mqtt_host": "core-mosquitto",
        "mqtt_port": 1883,
        "mqtt_username": "",
        "mqtt_password": "",
        "mqtt_tls": False,
        "mqtt_tls_insecure": False,
        "discovery_prefix": "homeassistant",
        "base_topic": "givenergy",
        "device_prefix": "GivEnergy",
        "publish_interval": 0,     # 0 = publish as frames arrive; >0 = min seconds between publishes per field
        "log_level": "info",
    }
    # Home Assistant add-on: options mounted at /data/options.json
    opts_path = "/data/options.json"
    if os.path.exists(opts_path):
        try:
            with open(opts_path) as f:
                cfg.update({k: v for k, v in json.load(f).items() if v is not None})
        except Exception as e:
            print("WARN: could not read %s: %s" % (opts_path, e), file=sys.stderr)
    # Environment overrides (useful for standalone/docker)
    for k in list(cfg):
        env = os.environ.get("GE_" + k.upper())
        if env is not None:
            if isinstance(cfg[k], bool):
                cfg[k] = env.lower() in ("1", "true", "yes", "on")
            elif isinstance(cfg[k], int):
                try:
                    cfg[k] = int(env)
                except ValueError:
                    pass
            else:
                cfg[k] = env
    return cfg


def log(cfg, level, msg):
    order = {"debug": 0, "info": 1, "warn": 2, "error": 3}
    if order.get(level, 1) >= order.get(cfg.get("log_level", "info"), 1):
        print("[%s] %s" % (level.upper(), msg), file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# HA discovery metadata: infer device_class / unit from field name+unit
# ---------------------------------------------------------------------------

def sensor_meta(field, unit):
    """Return (device_class, state_class, unit_of_measurement) for HA."""
    u = unit or ""
    dc = None
    sc = "measurement"
    f = field.lower()
    if u == "V":
        dc = "voltage"
    elif u == "A":
        dc = "current"
    elif u in ("W",):
        dc = "power"
    elif u in ("VA", "var"):
        dc = "apparent_power" if u == "VA" else "reactive_power"
    elif u == "Hz":
        dc = "frequency"
    elif u in ("C", "\u00b0C"):
        dc = "temperature"; u = "\u00b0C"
    elif u == "%":
        dc = "battery" if "soc" in f else None
    elif u in ("kWh", "kvarh"):
        dc = "energy"; sc = "total_increasing"
    elif u == "Ah":
        dc = None
    return dc, sc, u


def precision_for(conv):
    """Suggested HA display precision from the register's scaling."""
    if conv == "milli":
        return 3
    if conv in ("centi", "int16_centi", "pf_signed", "pf"):
        return 2
    if conv in ("deci", "int16_deci", "uint32_deci"):
        return 1
    return 0


def uniq(device, field):
    return "givenergy_%s_%s" % (device, field)


# ---------------------------------------------------------------------------
# MQTT bridge
# ---------------------------------------------------------------------------

class Bridge:
    def __init__(self, cfg):
        self.cfg = cfg
        self.discovered = set()      # (device, field) already announced
        self.device_serial = {}      # device -> serial (for names/ids)
        self.last_pub = {}           # (device, field) -> ts, for throttling
        self.lock = threading.Lock()
        self._api2 = False
        try:
            self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
            self._api2 = True
        except (AttributeError, TypeError):
            try:
                self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1)
            except (AttributeError, TypeError):
                self.client = mqtt.Client()
        if cfg["mqtt_username"]:
            self.client.username_pw_set(cfg["mqtt_username"], cfg["mqtt_password"])
        if cfg["mqtt_tls"]:
            ctx = ssl.create_default_context()
            if cfg["mqtt_tls_insecure"]:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self.client.tls_set_context(ctx)
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        avail = "%s/bridge/status" % cfg["base_topic"]
        self.avail_topic = avail
        self.client.will_set(avail, "offline", retain=True)

    def _on_connect(self, c, u, flags, rc, properties=None):
        if rc == 0:
            log(self.cfg, "info", "MQTT connected to %s:%d" %
                (self.cfg["mqtt_host"], self.cfg["mqtt_port"]))
            c.publish(self.avail_topic, "online", retain=True)
        else:
            log(self.cfg, "error", "MQTT connect failed rc=%s" % rc)

    def _on_disconnect(self, c, u, *args):
        log(self.cfg, "warn", "MQTT disconnected")

    def connect(self):
        self.client.connect(self.cfg["mqtt_host"], self.cfg["mqtt_port"], keepalive=60)
        self.client.loop_start()

    # ----- device identity -----

    def device_block(self, device):
        prefix = self.cfg["device_prefix"]
        serial = self.device_serial.get(device, "")
        names = {
            "inverter": "%s Inverter" % prefix,
            "meter1": "%s Meter 1" % prefix,
            "meter2": "%s Meter 2" % prefix,
        }
        for n in range(1, 7):
            names["battery%d" % n] = "%s Battery Pack %d" % (prefix, n)
        name = names.get(device, "%s %s" % (prefix, device))
        if serial:
            name = "%s (%s)" % (name, serial)
        ident = "givenergy_%s" % device
        block = {
            "identifiers": [ident],
            "name": name,
            "manufacturer": "GivEnergy",
        }
        # group meters/batteries under the inverter via via_device
        if device != "inverter":
            block["via_device"] = "givenergy_inverter"
        if device == "inverter":
            block["model"] = "Hybrid inverter (three-phase)"
        elif device.startswith("meter"):
            block["model"] = "External MID/CT meter"
        elif device.startswith("battery"):
            block["model"] = "Battery pack / BMS"
        return block

    # ----- discovery -----

    def announce(self, device, field, unit, conv=None):
        key = (device, field)
        if key in self.discovered:
            return
        dc, sc, uom = sensor_meta(field, unit)
        obj_id = uniq(device, field)
        disc_topic = "%s/sensor/%s/config" % (self.cfg["discovery_prefix"], obj_id)
        state_topic = "%s/%s/%s" % (self.cfg["base_topic"], device, field)
        payload = {
            "name": friendly(field),
            "unique_id": obj_id,
            "object_id": obj_id,
            "state_topic": state_topic,
            "availability_topic": self.avail_topic,
            "device": self.device_block(device),
        }
        if uom:
            payload["unit_of_measurement"] = uom
        if dc:
            payload["device_class"] = dc
        if sc and uom:
            payload["state_class"] = sc
        if conv is not None:
            payload["suggested_display_precision"] = precision_for(conv)
        self.client.publish(disc_topic, json.dumps(payload), retain=True)
        self.discovered.add(key)

    # ----- publish -----

    def publish_record(self, rec):
        device = rec["device"]
        # capture serial for the inverter device name
        if device == "inverter" and rec.get("fields", {}).get("serial_number"):
            self.device_serial["inverter"] = rec["fields"]["serial_number"]
        now = time.time()
        interval = self.cfg.get("publish_interval", 0)
        convs = rec.get("convs", {})
        for field, val in rec["fields"].items():
            unit = rec["units"].get(field, "")
            key = (device, field)
            if interval and key in self.last_pub and (now - self.last_pub[key]) < interval:
                continue
            self.announce(device, field, unit, convs.get(field))
            state_topic = "%s/%s/%s" % (self.cfg["base_topic"], device, field)
            if isinstance(val, bool):
                out = "ON" if val else "OFF"
            else:
                out = val
            self.client.publish(state_topic, str(out), retain=False)
            self.last_pub[key] = now


# ---------------------------------------------------------------------------
# Listener (reuses ge_monitor framing + heartbeat)
# ---------------------------------------------------------------------------

def handle_client(conn, peer, cfg, bridge):
    fb = gm.FrameBuffer()
    log(cfg, "info", "dongle connected from %s:%d" % (peer[0], peer[1]))
    conn.settimeout(600)
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            for h in fb.feed(data):
                b = bytes.fromhex(h)
                fid = b[7] if len(b) > 7 else None
                if fid == gm.FID_HEARTBEAT:
                    if cfg["heartbeat"]:
                        conn.sendall(b)  # echo
                    continue
                try:
                    rec = decode_record(h)
                except Exception as e:
                    log(cfg, "debug", "decode error: %s" % e)
                    rec = None
                if rec:
                    try:
                        bridge.publish_record(rec)
                        log(cfg, "debug", "pub %s: %d fields" % (rec["device"], len(rec["fields"])))
                    except Exception as e:
                        log(cfg, "warn", "publish error: %s" % e)
    except socket.timeout:
        log(cfg, "info", "%s idle timeout" % peer[0])
    except ConnectionResetError:
        log(cfg, "info", "%s reset" % peer[0])
    finally:
        conn.close()
        log(cfg, "info", "dongle disconnected %s" % peer[0])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--print-config", action="store_true", help="print resolved config and exit")
    args = ap.parse_args()

    cfg = load_config()
    if args.print_config:
        safe = dict(cfg); safe["mqtt_password"] = "***" if cfg["mqtt_password"] else ""
        print(json.dumps(safe, indent=2))
        return

    log(cfg, "info", "starting GivEnergy MQTT bridge (read-only)")
    bridge = Bridge(cfg)
    # retry MQTT connect so the add-on doesn't crash-loop if the broker starts later
    while True:
        try:
            bridge.connect()
            break
        except Exception as e:
            log(cfg, "warn", "MQTT not ready (%s); retrying in 5s" % e)
            time.sleep(5)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((cfg["listen_host"], cfg["listen_port"]))
    srv.listen(5)
    log(cfg, "info", "listening on %s:%d — redirect comms.givenergy.cloud here" %
        (cfg["listen_host"], cfg["listen_port"]))
    try:
        while True:
            conn, peer = srv.accept()
            threading.Thread(target=handle_client, args=(conn, peer, cfg, bridge),
                             daemon=True).start()
    except KeyboardInterrupt:
        log(cfg, "info", "shutting down")
    finally:
        try:
            bridge.client.publish(bridge.avail_topic, "offline", retain=True)
        except Exception:
            pass
        srv.close()


if __name__ == "__main__":
    main()
