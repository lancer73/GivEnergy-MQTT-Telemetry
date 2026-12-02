"""
ge_structured.py — turn GivEnergy dongle frames into structured per-device records.

Reuses the register maps and scaling from ge_monitor.py, but instead of rendering
console text it yields dicts suitable for MQTT publishing and Home Assistant
discovery:

    {
      "device": "inverter" | "meter1" | "meter2" | "battery1".."battery6",
      "device_name": "GivEnergy Inverter TC2337G165",
      "fields": { "battery_soc": 100, "v_ac1": 233.3, ... },
      "units":  { "battery_soc": "%", "v_ac1": "V", ... },
    }

Read-only: this module never constructs a write frame and never transmits to the
inverter. It only interprets already-captured frames.
"""

import ge_monitor as gm


# Which bus address maps to which logical HA device.
def device_for(addr):
    if addr == 0x11:
        return "inverter"
    if addr == 0x01:
        return "meter1"
    if addr == 0x02:
        return "meter2"
    if 0x50 <= addr <= 0x55:
        return "battery%d" % (addr - 0x50 + 1)
    # 0x70/0x90/0xa0 (BCU/aggregate/snapshot) fold into the inverter device
    if addr in (0x70, 0x90, 0xa0):
        return "inverter"
    return None


def _table_for(addr, func, base):
    """Return (table, anchored) for a given page, mirroring ge_monitor.render()."""
    if addr == 0x11 and func == 4 and base < 200:
        return gm.INVERTER_IR, False
    if addr == 0x11 and func == 4 and base in gm.THREEPHASE_PAGES:
        return gm.THREEPHASE_PAGES[base], True
    if addr == 0x11 and func == 3:
        return gm.INVERTER_HR, False
    if addr in (0x01, 0x02) and func == 4:
        return gm.METER_IR, False
    if 0x50 <= addr <= 0x55 and func == 4:
        return {a: v for a, v in gm.BATTERY_IR.items()
                if a <= gm.BATTERY_VERIFIED_MAX}, False
    return None, False


def _scale_field(name, conv, regs, a):
    """Compute a single scaled value; returns (value, consumed_next_word)."""
    if conv == "serial5":
        import struct
        s = b"".join(struct.pack(">H", regs.get(a + k, 0)) for k in range(5))
        return s.decode("latin1", "replace").strip("\x00"), 0
    if conv == "datetime6":
        pp = [regs.get(a + k, 0) for k in range(6)]
        return "20%02d-%02d-%02d %02d:%02d:%02d" % tuple(pp), 0
    if conv == "timeslot":
        x = regs.get(a, 0); y = regs.get(a + 1, 0)
        return "%02d:%02d-%02d:%02d" % (x // 100, x % 100, y // 100, y % 100), 1
    if conv.startswith("uint32"):
        return gm.apply_scale(conv, regs.get(a, 0), regs.get(a + 1, 0)), 1
    return gm.apply_scale(conv, regs.get(a, 0)), 0


def decode_record(frame_hex):
    """Decode one frame -> a per-device record dict, or None if not decodable."""
    d = gm.parse_frame(frame_hex)
    if not d or d.get("type") != "T":
        return None
    addr, func, base, count, regs = d["addr"], d["func"], d["base"], d["count"], d["regs"]
    dev = device_for(addr)
    if dev is None:
        return None
    table, _anchored = _table_for(addr, func, base)
    if table is None:
        return None

    fields, units, convs = {}, {}, {}
    consumed = 0
    for off in range(count):
        a = base + off
        if consumed > 0:
            consumed -= 1
            continue
        if a not in table:
            continue
        entry = table[a]
        name, conv = entry[0], entry[1]
        unit = entry[2] if len(entry) > 2 else ""
        try:
            val, consumed = _scale_field(name, conv, regs, a)
        except Exception:
            val, consumed = regs.get(a, 0), 0
        fields[name] = val
        convs[name] = conv
        if unit:
            units[name] = unit

    if not fields:
        return None
    return {"device": dev, "addr": addr, "func": func, "base": base,
            "fields": fields, "units": units, "convs": convs,
            "inv_serial": d.get("inv", ""), "adapter_serial": d.get("adapter", "")}
