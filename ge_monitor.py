#!/usr/bin/env python3
"""
ge_monitor.py — integrated GivEnergy dongle collector + live decoder (one script).

This unifies the two earlier tools:
  * the LISTENER (was ge_collector.py): accepts the dongle's TCP connection on
    port 7654, answers heartbeats so it stays connected, and logs raw frames.
  * the DECODER (was ge_decode.py): turns frames into named, scaled telemetry
    using the GivTCP async-library register maps plus capture-anchored
    three-phase offsets.

Run it in either mode:

  LISTEN (live):
    python3 ge_monitor.py listen --host 0.0.0.0 --port 7654 --log capture.log
      - Point DNS for comms.givenergy.cloud at this host first.
      - Prints decoded telemetry live as frames arrive, and appends raw hex to
        the log so you keep a replayable capture.
      - --raw         : print raw frame summaries instead of decoded telemetry
      - --no-heartbeat: pure sinkhole (don't answer heartbeats; dongle will
                        reconnect-loop). Default is to answer heartbeats.
      - --quiet       : log only, no per-frame console output
      - --no-redact   : keep real serial numbers in log and console. By
                        default serials are replaced with stable pseudonyms
                        (e.g. TC2337G165 -> TC0000X001) so a capture can be
                        shared. The dongle still receives its original bytes.

  DECODE (offline, replay a saved log — same as the old ge_decode.py):
    python3 ge_monitor.py decode capture.log
    python3 ge_monitor.py decode capture.log --all
    python3 ge_monitor.py decode capture.log --only 0x01
    python3 ge_monitor.py decode capture.log --csv out.csv

  REDACT (pseudonymise serials in an existing log, e.g. one made before
  redaction existed or with --no-redact):
    python3 ge_monitor.py redact capture.log [-o capture.redacted.log]

SAFETY (unchanged from the originals)
  * Read-only. Never writes to the inverter, never emits a register-write frame.
  * Never forwards upstream to GivEnergy. While this is the active collector,
    telemetry stays on your LAN.
  * The ONLY bytes sent back to the dongle are heartbeat acks (echo of the
    dongle's own heartbeat), required to keep the socket alive. --no-heartbeat
    disables even those.

PROVENANCE / CONFIDENCE OF THE REGISTER MAPS
  Names/scalings come from britkat1980/giv_tcp (givenergy_modbus_async). Pages
  that align 1:1 with the library (single-phase inverter IR/HR, external meter
  IR60-88, battery cell block IR60-82) are HIGH confidence. The three-phase
  1000-series pages use CAPTURE-ANCHORED offsets (verified by physical
  signatures against a real capture) and are tagged [capture-anchored]; their
  AC-voltage offset is flagged v_ac? as it can read anomalously during
  transitions. HV-BCU pages (0x70/0x90) are shown raw — not yet anchored.
"""

import argparse
import csv
import re
import socket
import struct
import sys
import threading
import datetime as dt
from collections import OrderedDict


def _ts():
    return dt.datetime.now().isoformat(timespec="milliseconds")


HEADER = bytes.fromhex("59590001")


def s16(v):
    return v if v < 0x8000 else v - 0x10000


# ---------------------------------------------------------------------------
# 1:1 library maps (address -> (name, conv, unit)).
# ---------------------------------------------------------------------------

INVERTER_IR = {
    0: ("status", "uint16", ""), 1: ("v_pv1", "deci", "V"), 2: ("v_pv2", "deci", "V"),
    5: ("v_ac1", "deci", "V"), 6: ("e_battery_throughput", "uint32_deci", "kWh"),
    8: ("i_pv1", "deci", "A"), 9: ("i_pv2", "deci", "A"), 10: ("i_ac1", "deci", "A"),
    11: ("e_pv_total", "uint32_deci", "kWh"), 13: ("f_ac1", "centi", "Hz"),
    17: ("e_pv1_day", "deci", "kWh"), 18: ("p_pv1", "uint16", "W"),
    19: ("e_pv2_day", "deci", "kWh"), 20: ("p_pv2", "uint16", "W"),
    21: ("e_grid_out_total", "uint32_deci", "kWh"), 24: ("p_grid_out_ph1", "int16", "W"),
    25: ("e_grid_out_day", "deci", "kWh"), 26: ("e_grid_in_day", "deci", "kWh"),
    27: ("e_inverter_in_total", "uint32_deci", "kWh"), 30: ("p_grid_out", "int16", "W"),
    31: ("p_backup_eps", "uint16", "W"), 32: ("e_grid_in_total", "uint32_deci", "kWh"),
    35: ("e_ac_charge_today", "deci", "kWh"), 36: ("e_battery_charge_today", "deci", "kWh"),
    37: ("e_battery_discharge_today", "deci", "kWh"), 41: ("t_inverter_heatsink", "deci", "C"),
    42: ("p_load_demand", "uint16", "W"), 43: ("p_grid_apparent", "uint16", "VA"),
    44: ("e_pv_generation_today", "deci", "kWh"), 45: ("e_pv_generation_total", "uint32_deci", "kWh"),
    49: ("system_mode", "uint16", ""), 50: ("v_battery", "centi", "V"),
    51: ("i_battery", "int16_centi", "A"), 52: ("p_battery", "int16", "W"),
    55: ("t_charger", "deci", "C"), 56: ("t_battery", "deci", "C"),
    58: ("i_grid_port", "centi", "A"), 59: ("battery_soc", "uint16", "%"),
    180: ("e_battery_discharge_total", "deci", "kWh"), 181: ("e_battery_charge_total", "deci", "kWh"),
}

INVERTER_HR = {
    # Full holding-register map from britkat1980/giv_tcp givenergy_modbus_async
    # (baseinverter.py + threephase.py). HR addresses align 1:1 with this dongle's
    # framing (verified against capture), unlike the IR 1000-series. Read-only here.
    # NOTE: a few 'time_*' fields carry the library's own unit label (V/Hz) which
    # actually denote a timer in that quantity's context; treated as raw counts.
    0: ("num_phases", "uint16", ""),
    2: ("certification_type", "uint16", ""),
    3: ("num_mppt", "uint16", ""),
    7: ("enable_ammeter", "bool", ""),
    13: ("serial_number", "serial5", ""),
    18: ("first_battery_bms_firmware_version", "int16", ""),
    19: ("firmware_version", "uint16", ""),
    20: ("enable_charge_target", "int16", ""),
    21: ("arm_firmware_version", "int16", ""),
    22: ("usb_device_inserted", "int16", ""),
    23: ("select_arm_chip", "bool", ""),
    24: ("variable_address", "int16", ""),
    25: ("variable_value", "int16", ""),
    26: ("grid_port_max_power_output", "int16", "W"),
    27: ("eco_mode", "int16", ""),
    28: ("enable_60hz_freq_mode", "int16", "Hz"),
    29: ("soc_force_adjust", "int16", "%"),
    30: ("modbus_address", "int16", ""),
    31: ("charge_slot_2_start", "int16", ""),
    32: ("charge_slot_2_end", "int16", ""),
    33: ("user_code", "int16", ""),
    34: ("modbus_version", "centi", ""),
    41: ("enable_drm_rj45_port", "int16", ""),
    42: ("enable_reversed_ct_clamp", "int16", ""),
    43: ("discharge_soc", "uint16", "%"),
    44: ("discharge_slot_2_start", "int16", ""),
    45: ("discharge_slot_2_end", "int16", ""),
    46: ("bms_firmware_version", "int16", ""),
    47: ("meter_type", "int16", ""),
    48: ("enable_reversed_115_meter", "int16", ""),
    49: ("enable_reversed_418_meter", "int16", ""),
    50: ("active_power_rate", "int16", "%"),
    51: ("reactive_power_rate", "int16", "%"),
    52: ("power_factor", "int16", "W"),
    53: ("enable_inverter", "bool", ""),
    54: ("battery_type", "int16", ""),
    55: ("battery_nominal_capacity", "uint16", "Ah"),
    56: ("discharge_slot_1_start", "int16", ""),
    57: ("discharge_slot_1_end", "int16", ""),
    58: ("enable_auto_judge_battery_type", "int16", ""),
    59: ("enable_discharge", "int16", ""),
    60: ("v_pv_start", "deci", "V"),
    61: ("start_countdown_timer", "int16", "s"),
    62: ("restart_delay_time", "int16", "s"),
    94: ("charge_slot_1_start", "int16", ""),
    95: ("charge_slot_1_end", "int16", ""),
    96: ("enable_charge", "int16", ""),
    97: ("battery_low_voltage_protection_limit", "centi", "V"),
    98: ("battery_high_voltage_protection_limit", "centi", "V"),
    105: ("battery_voltage_adjust", "centi", "V"),
    108: ("battery_low_force_charge_time", "int16", "s"),
    109: ("enable_bms_read", "int16", ""),
    110: ("battery_soc_reserve", "int16", "%"),
    111: ("battery_charge_limit", "uint16", "%"),
    112: ("battery_discharge_limit", "uint16", "%"),
    113: ("enable_buzzer", "int16", ""),
    116: ("charge_target_soc", "int16", "%"),
    117: ("charge_soc_stop_2", "int16", "%"),
    118: ("discharge_soc_stop_2", "int16", "%"),
    119: ("charge_soc_stop_1", "int16", "%"),
    120: ("discharge_soc_stop_1", "int16", "%"),
    121: ("enable_local_command_test", "int16", ""),
    122: ("power_factor_function_model", "int16", "W"),
    123: ("frequency_load_limit_rate", "int16", "Hz"),
    124: ("enable_low_voltage_fault_ride_through", "int16", "V"),
    125: ("enable_frequency_derating", "int16", "Hz"),
    126: ("enable_above_6kw_system", "int16", ""),
    127: ("start_system_auto_test", "bool", ""),
    128: ("enable_spi", "int16", ""),
    163: ("inverter_reboot", "int16", ""),
    166: ("rtc_enable", "int16", ""),
    167: ("threephase_balance_mode", "int16", ""),
    168: ("threephase_abc", "int16", ""),
    169: ("threephase_balance_1", "int16", ""),
    170: ("threephase_balance_2", "int16", ""),
    171: ("threephase_balance_3", "int16", ""),
    175: ("enable_battery_on_pv_or_grid", "int16", ""),
    176: ("debug_inverter", "int16", ""),
    177: ("enable_ups_mode", "int16", ""),
    178: ("enable_g100_limit_switch", "bool", ""),
    179: ("enable_battery_cable_impedance_alarm", "bool", ""),
    180: ("e_battery_discharge_total_2", "deci", ""),
    199: ("enable_standard_self_consumption_logic", "int16", ""),
    200: ("cmd_bms_flash_update", "bool", ""),
    223: ("inverter_errors", "uint32", ""),
    242: ("charge_target_soc_1", "int16", "%"),
    243: ("charge_slot_2_start", "int16", ""),
    244: ("charge_slot_2_end", "int16", ""),
    245: ("charge_target_soc_2", "int16", "%"),
    246: ("charge_slot_3_start", "int16", ""),
    247: ("charge_slot_3_end", "int16", ""),
    248: ("charge_target_soc_3", "int16", "%"),
    249: ("charge_slot_4_start", "int16", ""),
    250: ("charge_slot_4_end", "int16", ""),
    251: ("charge_target_soc_4", "int16", "%"),
    252: ("charge_slot_5_start", "int16", ""),
    253: ("charge_slot_5_end", "int16", ""),
    254: ("charge_target_soc_5", "int16", "%"),
    255: ("charge_slot_6_start", "int16", ""),
    256: ("charge_slot_6_end", "int16", ""),
    257: ("charge_target_soc_6", "int16", "%"),
    258: ("charge_slot_7_start", "int16", ""),
    259: ("charge_slot_7_end", "int16", ""),
    260: ("charge_target_soc_7", "int16", "%"),
    261: ("charge_slot_8_start", "int16", ""),
    262: ("charge_slot_8_end", "int16", ""),
    263: ("charge_target_soc_8", "int16", "%"),
    264: ("charge_slot_9_start", "int16", ""),
    265: ("charge_slot_9_end", "int16", ""),
    266: ("charge_target_soc_9", "int16", "%"),
    267: ("charge_slot_10_start", "int16", ""),
    268: ("charge_slot_10_end", "int16", ""),
    269: ("charge_target_soc_10", "int16", "%"),
    272: ("discharge_target_soc_1", "int16", "%"),
    275: ("discharge_target_soc_2", "int16", "%"),
    276: ("discharge_slot_3_start", "int16", ""),
    277: ("discharge_slot_3_end", "int16", ""),
    278: ("discharge_target_soc_3", "int16", "%"),
    279: ("discharge_slot_4_start", "int16", ""),
    280: ("discharge_slot_4_end", "int16", ""),
    281: ("discharge_target_soc_4", "int16", "%"),
    282: ("discharge_slot_5_start", "int16", ""),
    283: ("discharge_slot_5_end", "int16", ""),
    284: ("discharge_target_soc_5", "int16", "%"),
    285: ("discharge_slot_6_start", "int16", ""),
    286: ("discharge_slot_6_end", "int16", ""),
    287: ("discharge_target_soc_6", "int16", "%"),
    288: ("discharge_slot_7_start", "int16", ""),
    289: ("discharge_slot_7_end", "int16", ""),
    290: ("discharge_target_soc_7", "int16", "%"),
    291: ("discharge_slot_8_start", "int16", ""),
    292: ("discharge_slot_8_end", "int16", ""),
    293: ("discharge_target_soc_8", "int16", "%"),
    294: ("discharge_slot_9_start", "int16", ""),
    295: ("discharge_slot_9_end", "int16", ""),
    296: ("discharge_target_soc_9", "int16", "%"),
    297: ("discharge_slot_10_start", "int16", ""),
    298: ("discharge_slot_10_end", "int16", ""),
    299: ("discharge_target_soc_10", "int16", "%"),
    313: ("battery_charge_limit_ac", "uint16", "%"),
    314: ("battery_discharge_limit_ac", "uint16", "%"),
    318: ("battery_pause_mode", "int16", ""),
    319: ("battery_pause_slot_1_start", "int16", ""),
    320: ("battery_pause_slot_1_end", "int16", ""),
    1001: ("set_command_save", "bool", ""),
    1002: ("active_rate", "int16", "%"),
    1003: ("reactive_rate", "int16", "%"),
    1004: ("set_power_factor", "int16", "W"),
    1007: ("grid_connect_time", "int16", "s"),
    1008: ("grid_reconnect_time", "int16", "s"),
    1009: ("grid_connect_slope", "deci", "s"),
    1010: ("com_baud_rate", "int16", "%"),
    1011: ("grid_reconnect_slope", "int16", "s"),
    1012: ("battery_type", "uint16", ""),
    1017: ("meter_fail_enable", "int16", ""),
    1018: ("v_grid_low_limit_1", "deci", "V"),
    1019: ("v_grid_high_limit_1", "deci", "V"),
    1020: ("f_grid_low_limit_1", "centi", "Hz"),
    1021: ("f_grid_high_limit_1", "centi", "Hz"),
    1022: ("v_grid_low_limit_2", "deci", "V"),
    1023: ("v_grid_high_limit_2", "deci", "V"),
    1024: ("f_grid_low_limit_2", "centi", "Hz"),
    1025: ("f_grid_high_limit_2", "centi", "Hz"),
    1026: ("v_grid_low_limit_3", "deci", "V"),
    1027: ("v_grid_high_limit_3", "deci", "V"),
    1028: ("f_grid_low_limit_3", "centi", "Hz"),
    1029: ("f_grid_high_limit_3", "centi", "Hz"),
    1030: ("v_grid_low_limit_cee", "deci", "V"),
    1031: ("v_grid_high_limit_cee", "deci", "V"),
    1032: ("f_grid_low_limit_cee", "centi", "Hz"),
    1033: ("f_grid_high_limit_cee", "centi", "Hz"),
    1034: ("time_grid_low_voltage_limit_1", "centi", "V"),
    1035: ("time_grid_high_voltage_limit_1", "centi", "V"),
    1036: ("time_grid_low_voltage_limit_2", "centi", "V"),
    1037: ("time_grid_high_voltage_limit_2", "centi", "V"),
    1038: ("time_grid_low_freq_limit_1", "centi", "Hz"),
    1039: ("time_grid_high_freq_limit_1", "centi", "Hz"),
    1040: ("time_grid_low_freq_limit_2", "centi", "Hz"),
    1041: ("time_grid_high_freq_limit_2", "centi", "Hz"),
    1042: ("v_10min_protect", "deci", "V"),
    1043: ("pf_model", "int16", ""),
    1045: ("f_over_derate_start", "centi", "Hz"),
    1046: ("f_over_derate_slope", "int16", "Hz"),
    1047: ("q_lockin_power", "int16", "W"),
    1049: ("pf_lock_in_voltage", "deci", "V"),
    1050: ("pf_lock_out_voltage", "deci", "V"),
    1051: ("f_under_derate_slope", "milli", "Hz"),
    1052: ("v_reactive_delay_time", "milli", "V"),
    1053: ("time_over_freq_delay_time", "centi", "Hz"),
    1054: ("pf_limit_load_1", "uint16", ""),
    1055: ("pf_limit_pf_1", "uint16", ""),
    1056: ("pf_limit_load_2", "uint16", ""),
    1057: ("pf_limit_pf_2", "uint16", ""),
    1058: ("pf_limit_load_3", "uint16", ""),
    1059: ("pf_limit_pf_3", "uint16", ""),
    1060: ("pf_limit_load_4", "uint16", ""),
    1061: ("pf_limit_pf_4", "uint16", ""),
    1063: ("p_export_limit", "deci", "W"),
    1064: ("f_under_derate_start", "centi", "Hz"),
    1065: ("f_under_derate_end", "centi", "Hz"),
    1066: ("f_over_derate_end", "centi", "Hz"),
    1067: ("time_under_freq_derate_delay", "centi", "Hz"),
    1069: ("f_over_derate_stop", "centi", "Hz"),
    1070: ("f_over_derate_recovery_delay", "centi", "Hz"),
    1071: ("zero_current_low_voltage", "deci", "V"),
    1072: ("zero_current_high_voltage", "deci", "V"),
    1073: ("f_power_on_recovery", "centi", "Hz"),
    1074: ("f_under_derate_stop", "centi", "Hz"),
    1075: ("f_under_derate_recovery_delay", "centi", "Hz"),
    1078: ("battery_power_cutoff", "int16", "W"),
    1079: ("ac_power_derate_delay", "centi", "%"),
    1080: ("battery_type", "int16", ""),
    1088: ("max_charge_current", "int16", "A"),
    1091: ("lead_acid_number", "deci", ""),
    1093: ("drms_enable", "int16", ""),
    1098: ("aging_test", "int16", ""),
    1100: ("bypass_enable", "int16", ""),
    1101: ("npe_enable", "int16", ""),
    1104: ("unbalance_output_enable", "bool", ""),
    1105: ("backup_enable", "int16", ""),
    1106: ("v_backup_nominal", "uint16", "V"),
    1107: ("f_backup_nominal", "uint16", "Hz"),
    1108: ("battery_discharge_limit_ac", "uint16", "%"),
    1109: ("battery_soc_reserve", "int16", "%"),
    1110: ("battery_charge_limit_ac", "uint16", "%"),
    1111: ("charge_target_soc", "int16", "%"),
    1112: ("ac_charge_enable", "int16", ""),
    1113: ("charge_slot_1_start", "int16", ""),
    1114: ("charge_slot_1_end", "int16", ""),
    1115: ("charge_slot_2_start", "int16", ""),
    1116: ("charge_slot_2_end", "int16", ""),
    1117: ("load_compensation_enable", "int16", ""),
    1118: ("discharge_slot_1_start", "int16", ""),
    1119: ("discharge_slot_1_end", "int16", ""),
    1120: ("discharge_slot_2_start", "int16", ""),
    1121: ("discharge_slot_2_end", "int16", ""),
    1122: ("enable_discharge", "int16", ""),
    1123: ("force_charge_enable", "int16", ""),
    1124: ("battery_maintenance_mode", "int16", ""),
    4107: ("pv_power_setting", "uint32", "W"),
    4109: ("e_battery_discharge_total3", "uint32", ""),
    4111: ("e_battery_charge_total3", "uint32", ""),
    4113: ("e_battery_discharge_today3", "int16", ""),
    4114: ("e_battery_charge_today3", "int16", ""),
    4141: ("e_inverter_export_total", "uint32", ""),
}

METER_IR = {
    60: ("v_phase_1", "deci", "V"), 61: ("v_phase_2", "deci", "V"), 62: ("v_phase_3", "deci", "V"),
    63: ("i_phase_1", "centi", "A"), 64: ("i_phase_2", "centi", "A"), 65: ("i_phase_3", "centi", "A"),
    66: ("i_ln", "centi", "A"), 67: ("i_total", "centi", "A"),
    68: ("p_active_phase_1", "int16", "W"), 69: ("p_active_phase_2", "int16", "W"),
    70: ("p_active_phase_3", "int16", "W"), 71: ("p_active_total", "int16", "W"),
    72: ("p_reactive_phase_1", "int16", "var"), 73: ("p_reactive_phase_2", "int16", "var"),
    74: ("p_reactive_phase_3", "int16", "var"), 75: ("p_reactive_total", "int16", "var"),
    76: ("p_apparent_phase_1", "deci", "VA"), 77: ("p_apparent_phase_2", "deci", "VA"),
    78: ("p_apparent_phase_3", "deci", "VA"), 79: ("p_apparent_total", "deci", "VA"),
    80: ("pf_phase_1", "pf_signed", ""), 81: ("pf_phase_2", "pf_signed", ""),
    82: ("pf_phase_3", "pf_signed", ""), 83: ("pf_total", "pf_signed", ""),
    84: ("frequency", "centi", "Hz"), 85: ("e_import_active", "deci", "kWh"),
    86: ("e_import_reactive", "deci", "kvarh"), 87: ("e_export_active", "deci", "kWh"),
    88: ("e_export_reactive", "deci", "kvarh"),
}

# Battery pack page (devices 0x50-0x55). CAPTURE-ANCHORED, not library-absolute:
# the library places temps at IR76-79, but this dongle's page carries cell
# voltages through IR60-83 and 12 temperature sensors at IR90-101
# (verified: IR76-79 read identical to the voltage block ~3328mV, i.e. NOT temp).
# IR102-113 are not this pack's: on Gen3 they equal the next pack's IR90-101,
# on AIO they are zero (verified against Gen3 and AIO captures).
BATTERY_IR = {
    **{60 + i: ("v_cell_%02d" % (i + 1), "milli", "V") for i in range(24)},   # IR60-83
    **{90 + i: ("t_cell_%02d" % (i + 1), "deci", "C") for i in range(12)},    # IR90-101
}
# Only the ranges above are trusted; everything else on the page is shown raw.
BATTERY_VERIFIED_MAX = 101

# ---------------------------------------------------------------------------
# CAPTURE-ANCHORED three-phase maps (device 0x11, 1000-series pages).
# ---------------------------------------------------------------------------

TPH_IR_1000 = {
    1001: ("v_pv1", "deci", "V"), 1002: ("v_pv2", "deci", "V"), 1003: ("v_pv3", "deci", "V"),
    1004: ("i_pv1", "deci", "A"), 1005: ("i_pv2", "deci", "A"), 1006: ("i_pv3", "deci", "A"),
    1007: ("f_ac", "centi", "Hz"),
    # v_ac1-3 occupy IR1034-1036 in steady state, but this offset can carry other
    # data during transitions/startup (observed raw 35850). Treat with caution.
    1034: ("v_ac1?", "deci", "V"), 1035: ("v_ac2?", "deci", "V"), 1036: ("v_ac3?", "deci", "V"),
}
TPH_IR_1120 = {
    1128: ("t_inverter", "deci", "C"), 1129: ("t_boost", "deci", "C"),
    1130: ("t_buck_boost", "deci", "C"), 1131: ("v_battery_bms", "deci", "V"),
    1132: ("battery_soc", "uint16", "%"), 1133: ("v_battery_pcs", "deci", "V"),
    1134: ("v_dc_bus", "deci", "V"), 1135: ("v_inv_bus", "deci", "V"),
}
TPH_IR_1180 = {
    1180: ("f_nominal_eps", "centi", "Hz"), 1181: ("v_eps_ac1", "deci", "V"),
    1182: ("v_eps_ac2", "deci", "V"), 1183: ("v_eps_ac3", "deci", "V"),
    1184: ("i_eps_ac1", "deci", "A"), 1185: ("i_eps_ac2", "deci", "A"),
    1186: ("i_eps_ac3", "deci", "A"),
}
TPH_IR_1240 = {
    1245: ("p_meter2", "deci", "W"),
}
TPH_IR_1360 = {
    1360: ("e_inverter_out_today", "deci", "kWh"), 1362: ("e_inverter_out_total", "uint32_deci", "kWh"),
    1366: ("e_pv1_today", "deci", "kWh"), 1368: ("e_pv1_total", "uint32_deci", "kWh"),
    1370: ("e_pv2_today", "deci", "kWh"), 1372: ("e_pv2_total", "uint32_deci", "kWh"),
    1374: ("e_pv_total", "uint32_deci", "kWh"), 1376: ("e_ac_charge_today", "deci", "kWh"),
    1380: ("e_import_today", "deci", "kWh"), 1382: ("e_import_total", "uint32_deci", "kWh"),
    1384: ("e_export_today", "deci", "kWh"), 1386: ("e_export_total", "uint32_deci", "kWh"),
    1388: ("e_battery_discharge_today", "deci", "kWh"), 1390: ("e_battery_discharge_total", "uint32_deci", "kWh"),
    1392: ("e_battery_charge_today", "deci", "kWh"), 1394: ("e_battery_charge_total", "uint32_deci", "kWh"),
    1396: ("e_load_today", "deci", "kWh"), 1398: ("e_load_total", "uint32_deci", "kWh"),
}

THREEPHASE_PAGES = {
    1000: TPH_IR_1000, 1120: TPH_IR_1120, 1180: TPH_IR_1180,
    1240: TPH_IR_1240, 1360: TPH_IR_1360,
}

DEVICE_LABELS = {
    0x11: "inverter (three-phase, cloud-forwarded)",
    0x01: "external meter #1 (MID/CT)",
    0x02: "external meter #2 (MID/CT)",
    0xa0: "inverter status snapshot",
    0x90: "HV-BCU aggregate",
    0x70: "HV-BCU summary",
    0x50: "battery pack #1 cells", 0x51: "battery pack #2 cells",
    0x52: "battery pack #3 cells", 0x53: "battery pack #4 cells",
    0x54: "battery pack #5 cells", 0x55: "battery pack #6 cells",
}


def apply_scale(conv, raw, hi=None):
    if conv == "deci":
        return raw / 10
    if conv == "centi":
        return raw / 100
    if conv == "milli":
        return raw / 1000
    if conv == "int16":
        return s16(raw)
    if conv == "int16_centi":
        return s16(raw) / 100
    if conv == "int16_deci":
        return s16(raw) / 10
    if conv == "uint16":
        return raw
    if conv == "bool":
        return bool(raw)
    if conv == "pf":
        return round(raw / 10000 - 1, 4)
    if conv == "pf_signed":
        return round(s16(raw) / 10000, 4)
    if conv == "uint32":
        return (raw << 16) | (hi or 0)
    if conv == "uint32_deci":
        return ((raw << 16) | (hi or 0)) / 10
    return raw


def parse_frame(h):
    b = bytes.fromhex(h)
    if b[:4] != HEADER:
        return None
    fid = b[7]
    p = b[8:]
    if fid == 0x01:
        return {"type": "HEARTBEAT"}
    if fid != 0x02:
        return {"type": "OTHER"}
    if len(p) < 22:
        return {"type": "SHORT"}
    addr = p[18]; func = p[19]
    adapter = p[0:10].decode("latin1", "replace").strip("\x00")
    body = p[20:-2]
    inv = body[0:10].decode("latin1", "replace").strip("\x00")
    base = struct.unpack(">H", body[10:12])[0]
    count = struct.unpack(">H", body[12:14])[0]
    rd = body[14:]
    regs = {}
    for i in range(count):
        if (i + 1) * 2 <= len(rd):
            regs[base + i] = struct.unpack(">H", rd[i * 2:i * 2 + 2])[0]
    return {"type": "T", "addr": addr, "func": func, "inv": inv, "adapter": adapter,
            "base": base, "count": count, "regs": regs}


def emit_named(regs, base, count, table, anchored=False):
    lines = []
    consumed = set()
    for off in range(count):
        a = base + off
        if a in consumed or a not in table:
            continue
        name, conv, unit = table[a]
        try:
            if conv == "serial5":
                s = b"".join(struct.pack(">H", regs.get(a + k, 0)) for k in range(5))
                val = s.decode("latin1", "replace").strip("\x00")
                for k in range(1, 5):
                    consumed.add(a + k)
            elif conv == "datetime6":
                pp = [regs.get(a + k, 0) for k in range(6)]
                val = "20%02d-%02d-%02d %02d:%02d:%02d" % tuple(pp)
                for k in range(1, 6):
                    consumed.add(a + k)
            elif conv == "timeslot":
                x = regs.get(a, 0); y = regs.get(a + 1, 0)
                val = "%02d:%02d-%02d:%02d" % (x // 100, x % 100, y // 100, y % 100)
                consumed.add(a + 1)
            elif conv.startswith("uint32"):
                hi = regs.get(a, 0); lo = regs.get(a + 1, 0)
                val = apply_scale(conv, hi, lo)
                consumed.add(a + 1)
                raw_disp = "R%d:%d=%d" % (a, a + 1, (hi << 16) | lo)
                us = (" " + unit) if unit else ""
                tag = "  [capture-anchored]" if anchored else ""
                lines.append("   %-28s = %s%s   (%s)%s" % (name, val, us, raw_disp, tag))
                continue
            else:
                val = apply_scale(conv, regs.get(a, 0))
        except Exception:
            val = regs.get(a, 0)
        us = (" " + unit) if unit else ""
        tag = "  [capture-anchored]" if anchored else ""
        lines.append("   %-28s = %s%s   (R%d raw=%d)%s" %
                     (name, val, us, a, regs.get(a, 0), tag))
    emit_named.last_consumed = consumed
    return lines


def emit_raw(regs, base, count, note):
    lines = []
    nz = {a: r for a, r in regs.items() if r != 0}
    raw_bytes = b"".join(struct.pack(">H", regs[a]) for a in sorted(regs))
    runs = []
    cur = b""
    for ch in raw_bytes:
        if 0x20 <= ch < 0x7f:
            cur += bytes([ch])
        else:
            if len(cur) >= 6:
                runs.append(cur.decode())
            cur = b""
    if len(cur) >= 6:
        runs.append(cur.decode())
    if runs:
        lines.append("   text/serial: " + ", ".join(runs))
    if nz:
        items = sorted(nz.items())
        lines.append("   raw nonzero: " + " ".join("R%d=%d" % (a, r) for a, r in items[:24])
                     + (" ..." if len(items) > 24 else ""))
    lines.append("   [%s]" % note)
    return lines


def render(d):
    addr, func, base, count, regs = d["addr"], d["func"], d["base"], d["count"], d["regs"]
    label = DEVICE_LABELS.get(addr, "device 0x%02x (unknown)" % addr)
    bank = {3: "HOLDING", 4: "INPUT"}.get(func, "func0x%02x" % func)
    out = ["device 0x%02x — %s | %s regs %d..%d" %
           (addr, label, bank, base, base + count - 1)]

    if addr == 0x11 and func == 4 and base < 200:
        out += emit_named(regs, base, count, INVERTER_IR)
    elif addr == 0x11 and func == 4 and base in THREEPHASE_PAGES:
        out += emit_named(regs, base, count, THREEPHASE_PAGES[base], anchored=True)
    elif addr == 0x11 and func == 3:
        out += emit_named(regs, base, count, INVERTER_HR)
        used = getattr(emit_named, "last_consumed", set())
        tail = {a: r for a, r in regs.items()
                if a not in INVERTER_HR and a not in used and r != 0}
        if tail:
            out.append("   [unmapped nonzero HR on this page — raw:]")
            out.append("   " + " ".join("R%d=%d" % (a, r) for a, r in sorted(tail.items())[:20])
                        + (" ..." if len(tail) > 20 else ""))
    elif addr in (0x01, 0x02) and func == 4:
        out += emit_named(regs, base, count, METER_IR)
    elif 0x50 <= addr <= 0x55 and func == 4:
        verified = {a: v for a, v in BATTERY_IR.items() if a <= BATTERY_VERIFIED_MAX}
        out += emit_named(regs, base, count, verified)
        tail = {a: r for a, r in regs.items() if a > BATTERY_VERIFIED_MAX and r != 0}
        if tail:
            out.append("   [IR>%d on this page diverges from library layout — raw:]" % BATTERY_VERIFIED_MAX)
            out.append("   " + " ".join("R%d=%d" % (a, r) for a, r in sorted(tail.items())[:16]))
    else:
        out += emit_raw(regs, base, count, "map unverified for this device — values raw")
    return out


CSV_FIELDS = ["v_pv1", "v_pv2", "v_ac1", "v_ac2", "v_ac3", "f_ac",
              "battery_soc", "v_battery_bms", "t_inverter"]


def harvest_csv(d):
    """Pull key live fields from the three-phase 1000/1120 pages."""
    if d["addr"] != 0x11 or d["func"] != 4 or d["base"] not in (1000, 1120):
        return None
    table = THREEPHASE_PAGES[d["base"]]
    rec = {}
    for a, (name, conv, _) in table.items():
        if name in CSV_FIELDS and a in d["regs"]:
            rec[name] = apply_scale(conv if not conv.startswith("uint32") else "uint16",
                                    d["regs"][a])
    return rec or None


# ---------------------------------------------------------------------------
# LISTENER machinery (streaming frame extraction + heartbeat keepalive)
# ---------------------------------------------------------------------------

FID_HEARTBEAT = 0x01
FID_TRANSPARENT = 0x02


class FrameBuffer:
    """Accumulate TCP bytes and yield complete GivEnergy frames as hex strings.

    Outer frame: 5959 0001 [len:2] [uid:1] [fid:1] [payload...]
    'len' counts bytes from uid onward; total frame length = 6 + len.
    """

    def __init__(self):
        self.buf = b""

    def feed(self, data):
        self.buf += data
        out = []
        while True:
            i = self.buf.find(HEADER)
            if i < 0:
                self.buf = self.buf[-3:] if len(self.buf) > 3 else self.buf
                break
            if i > 0:
                self.buf = self.buf[i:]
            if len(self.buf) < 7:
                break
            length = struct.unpack(">H", self.buf[4:6])[0]
            total = 6 + length
            if len(self.buf) < total:
                break
            out.append(self.buf[:total].hex())
            self.buf = self.buf[total:]
        return out


def frame_fid(h):
    b = bytes.fromhex(h)
    return b[7] if len(b) > 7 else None


SERIAL_RE = re.compile(rb"[A-Z]{2}[0-9]{4}[A-Z][0-9]{3}")


class Redactor:
    """Replace GivEnergy serials with stable, same-length pseudonyms.

    Matches the serial format (2 letters, 4 digits, letter, 3 digits) anywhere
    in a frame: dongle (WT...), inverter (TC/SA/CE...), BMS (HB...) and battery
    pack (HY...) serials. The 2-letter type prefix is kept; the rest becomes
    0000X<nnn>, e.g. TC2337G165 -> TC0000X001. The same serial always gets the
    same pseudonym within one run, so multiple units stay distinguishable.
    Length is preserved so frames still parse; frame CRCs no longer match
    (the decoder does not check them). Serials in any other format are NOT
    redacted.
    """

    def __init__(self):
        self.map = {}
        self.lock = threading.Lock()

    def _sub(self, m):
        s = m.group()
        with self.lock:
            if s not in self.map:
                self.map[s] = s[:2] + b"0000X%03d" % (len(self.map) + 1)
            return self.map[s]

    def frame(self, h):
        """Redact a frame given as hex; returns hex."""
        return SERIAL_RE.sub(self._sub, bytes.fromhex(h)).hex()

    def text(self, t):
        return SERIAL_RE.sub(self._sub, t.encode("latin1")).decode("latin1")


def handle_client(conn, peer, logfile, send_heartbeat, console, raw_console, redactor=None):
    fb = FrameBuffer()
    print("[%s] connection from %s:%d" % (_ts(), peer[0], peer[1]))
    lf = open(logfile, "ab") if logfile else None
    if lf:
        lf.write(("# === connection %s from %s ===\n" % (_ts(), peer)).encode())
    conn.settimeout(600)
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            for raw in fb.feed(data):
                # log and display the redacted frame; the dongle gets the original
                h = redactor.frame(raw) if redactor else raw
                if lf:
                    lf.write(("%s RX %s\n" % (_ts(), h)).encode()); lf.flush()
                fid = frame_fid(h)
                if fid == FID_HEARTBEAT and send_heartbeat:
                    conn.sendall(bytes.fromhex(raw))  # echo heartbeat
                    if lf:
                        lf.write(("%s TX(hb) %s\n" % (_ts(), h)).encode()); lf.flush()
                # console output
                if console:
                    d = parse_frame(h)
                    if not d:
                        continue
                    if d.get("type") == "HEARTBEAT":
                        if not raw_console:
                            print("[%s] HEARTBEAT%s" % (_ts(), "  -> ack" if send_heartbeat else ""))
                        continue
                    if d.get("type") != "T":
                        continue
                    if raw_console:
                        print("[%s] 0x%02x %s base=%d count=%d" %
                              (_ts(), d["addr"], {3: "HR", 4: "IR"}.get(d["func"], d["func"]),
                               d["base"], d["count"]))
                    else:
                        d["ts"] = _ts()
                        print()
                        for ln in render(d):
                            print(ln)
    except socket.timeout:
        print("[%s] %s idle timeout" % (_ts(), peer[0]))
    except ConnectionResetError:
        print("[%s] %s reset" % (_ts(), peer[0]))
    finally:
        if lf:
            lf.close()
        conn.close()
        print("[%s] closed %s:%d" % (_ts(), peer[0], peer[1]))


def run_listen(args):
    send_hb = not args.no_heartbeat
    console = not args.quiet
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)
    mode = "heartbeat-ack" if send_hb else "sinkhole(no-hb)"
    out = ("decoded" if not args.raw else "raw") if console else "log-only"
    redactor = None if args.no_redact else Redactor()
    print("[%s] listening on %s:%d  mode=%s  output=%s  log=%s  serials=%s" %
          (_ts(), args.host, args.port, mode, out, args.log or "(none)",
           "redacted" if redactor else "NOT redacted"))
    print("[%s] point DNS for comms.givenergy.cloud at this host to capture." % _ts())
    try:
        while True:
            conn, peer = srv.accept()
            threading.Thread(target=handle_client,
                             args=(conn, peer, args.log, send_hb, console, args.raw, redactor),
                             daemon=True).start()
    except KeyboardInterrupt:
        print("\n[%s] shutting down" % _ts())
    finally:
        srv.close()


# ---------------------------------------------------------------------------
# DECODE mode (offline replay of a saved log)
# ---------------------------------------------------------------------------

def run_decode(args):
    only = int(args.only, 16) if args.only else None
    latest = OrderedDict()
    rows = []
    csv_by_ts = OrderedDict()
    for line in open(args.logfile, errors="ignore"):
        if " RX " not in line:
            continue
        ts, _, h = line.partition(" RX ")
        d = parse_frame(h.strip())
        if not d or d.get("type") != "T":
            continue
        if only is not None and d["addr"] != only:
            continue
        d["ts"] = ts.strip()
        latest[(d["addr"], d["func"], d["base"])] = d
        if args.all:
            rows.append(d)
        if args.csv:
            rec = harvest_csv(d)
            if rec:
                csv_by_ts.setdefault(d["ts"], {}).update(rec)
    for d in (rows if args.all else list(latest.values())):
        print("\n[%s]" % d["ts"])
        for ln in render(d):
            print(ln)
    if args.csv and csv_by_ts:
        with open(args.csv, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["ts"] + CSV_FIELDS)
            w.writeheader()
            for ts, rec in csv_by_ts.items():
                rec["ts"] = ts
                w.writerow(rec)
        print("\nWrote %d rows to %s" % (len(csv_by_ts), args.csv), file=sys.stderr)


def run_redact(args):
    """Redact serials in an existing capture log (frames and text lines)."""
    out = args.output or args.logfile + ".redacted"
    red = Redactor()
    frame_re = re.compile(r"^(.* (?:RX|TX\(hb\)) )([0-9a-fA-F]+)(\s*)$")
    with open(args.logfile, errors="ignore") as fi, open(out, "w") as fo:
        for line in fi:
            m = frame_re.match(line)
            if m:
                try:
                    line = m.group(1) + red.frame(m.group(2)) + m.group(3)
                except ValueError:
                    line = red.text(line)
            else:
                line = red.text(line)
            fo.write(line)
    print("Redacted %d distinct serial(s) -> %s" % (len(red.map), out), file=sys.stderr)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="GivEnergy dongle collector + decoder")
    sub = ap.add_subparsers(dest="mode", required=True)

    pl = sub.add_parser("listen", help="listen on TCP 7654, decode live, log raw")
    pl.add_argument("--host", default="0.0.0.0")
    pl.add_argument("--port", type=int, default=7654)
    pl.add_argument("--log", default="capture.log", help="raw frame log (use '' to disable)")
    pl.add_argument("--no-heartbeat", action="store_true", help="don't answer heartbeats (sinkhole)")
    pl.add_argument("--raw", action="store_true", help="print raw frame summaries, not decoded telemetry")
    pl.add_argument("--quiet", action="store_true", help="log only, no console output")
    pl.add_argument("--no-redact", action="store_true",
                    help="keep real serial numbers in log and console (default: redacted)")
    pl.set_defaults(func=run_listen)

    pr = sub.add_parser("redact", help="redact serial numbers in an existing capture.log")
    pr.add_argument("logfile")
    pr.add_argument("-o", "--output", help="output file (default: <logfile>.redacted)")
    pr.set_defaults(func=run_redact)

    pd = sub.add_parser("decode", help="decode a saved capture.log offline")
    pd.add_argument("logfile")
    pd.add_argument("--all", action="store_true")
    pd.add_argument("--only")
    pd.add_argument("--csv")
    pd.set_defaults(func=run_decode)

    args = ap.parse_args()
    if getattr(args, "log", None) == "":
        args.log = None
    args.func(args)


if __name__ == "__main__":
    main()
