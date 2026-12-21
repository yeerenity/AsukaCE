"""Deterministic simulated game process for testing ce-agent memory tools."""

from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
import time


class PlayerStats(ctypes.Structure):
    _fields_ = [
        ("hp", ctypes.c_int32),          # +0x00
        ("max_hp", ctypes.c_int32),      # +0x04
        ("gold", ctypes.c_int32),        # +0x08
        ("ammo", ctypes.c_int32),        # +0x0C
        ("stamina", ctypes.c_float),     # +0x10
        ("_pad", ctypes.c_int32),        # +0x14
        ("score", ctypes.c_double),      # +0x18
        ("guard_hp", ctypes.c_int32),    # +0x20 (periodically reset to 777 by tick thread)
        ("counter", ctypes.c_int32),     # +0x24 (increments every 80ms when auto_tick enabled)
        ("sig", ctypes.c_ubyte * 16),    # +0x28 (unique AoB signature)
        ("name_utf8", ctypes.c_char * 32),
        ("name_utf16", ctypes.c_ubyte * 64),
    ]


class MidNode(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint64),      # +0x00
        ("padding", ctypes.c_uint64),    # +0x08
        ("stats_ptr", ctypes.c_uint64),  # +0x10
    ]


def main() -> int:
    stats = PlayerStats()
    stats.hp = 133742
    stats.max_hp = 200000
    stats.gold = 987654
    stats.ammo = 42
    stats.stamina = ctypes.c_float(88.25).value
    stats.score = 123456.789
    stats.guard_hp = 777
    stats.counter = 10

    sig_bytes = bytes.fromhex("A1 B2 C3 D4 55 66 77 88 99 AA BB CC DE AD BE EF")
    ctypes.memmove(ctypes.addressof(stats.sig), sig_bytes, len(sig_bytes))
    stats.name_utf8 = b"AsukaTargetHero\x00"
    u16 = "EVA02_Pilot".encode("utf-16-le") + b"\x00\x00"
    ctypes.memmove(ctypes.addressof(stats.name_utf16), u16, len(u16))

    mid = MidNode()
    mid.magic = 0xCAFEBABE12345678
    mid.stats_ptr = ctypes.addressof(stats)

    root_ptr = ctypes.c_uint64(ctypes.addressof(mid))

    stop_evt = threading.Event()
    guard_enabled = threading.Event()
    auto_counter = threading.Event()

    def _bg() -> None:
        while not stop_evt.is_set():
            if guard_enabled.is_set():
                stats.guard_hp = 777
            if auto_counter.is_set():
                stats.counter += 1
            time.sleep(0.03)

    t = threading.Thread(target=_bg, daemon=True)
    t.start()

    def _state() -> dict[str, object]:
        return {
            "pid": os.getpid(),
            "stats_addr": f"0x{ctypes.addressof(stats):X}",
            "hp_addr": f"0x{ctypes.addressof(stats) + PlayerStats.hp.offset:X}",
            "gold_addr": f"0x{ctypes.addressof(stats) + PlayerStats.gold.offset:X}",
            "stamina_addr": f"0x{ctypes.addressof(stats) + PlayerStats.stamina.offset:X}",
            "score_addr": f"0x{ctypes.addressof(stats) + PlayerStats.score.offset:X}",
            "guard_hp_addr": f"0x{ctypes.addressof(stats) + PlayerStats.guard_hp.offset:X}",
            "counter_addr": f"0x{ctypes.addressof(stats) + PlayerStats.counter.offset:X}",
            "sig_addr": f"0x{ctypes.addressof(stats) + PlayerStats.sig.offset:X}",
            "name_utf8_addr": f"0x{ctypes.addressof(stats) + PlayerStats.name_utf8.offset:X}",
            "name_utf16_addr": f"0x{ctypes.addressof(stats) + PlayerStats.name_utf16.offset:X}",
            "mid_addr": f"0x{ctypes.addressof(mid):X}",
            "root_ptr_addr": f"0x{ctypes.addressof(root_ptr):X}",
            "values": {
                "hp": stats.hp,
                "gold": stats.gold,
                "ammo": stats.ammo,
                "stamina": round(stats.stamina, 4),
                "score": stats.score,
                "guard_hp": stats.guard_hp,
                "counter": stats.counter,
                "name_utf8": stats.name_utf8.decode("utf-8", errors="ignore"),
            },
        }

    print(json.dumps({"ready": True, **_state()}), flush=True)

    try:
        for line in sys.stdin:
            parts = line.strip().split()
            if not parts:
                continue
            cmd = parts[0].lower()
            if cmd == "quit":
                break
            if cmd == "state":
                print(json.dumps(_state()), flush=True)
            elif cmd == "dmg" and len(parts) >= 2:
                stats.hp -= int(parts[1])
                print(json.dumps({"ok": True, "hp": stats.hp}), flush=True)
            elif cmd == "gold" and len(parts) >= 2:
                stats.gold += int(parts[1])
                print(json.dumps({"ok": True, "gold": stats.gold}), flush=True)
            elif cmd == "stamina" and len(parts) >= 2:
                stats.stamina = float(parts[1])
                print(json.dumps({"ok": True, "stamina": round(stats.stamina, 4)}), flush=True)
            elif cmd == "guard" and len(parts) >= 2:
                if parts[1] == "on":
                    guard_enabled.set()
                else:
                    guard_enabled.clear()
                print(json.dumps({"ok": True, "guard": guard_enabled.is_set()}), flush=True)
            elif cmd == "counter" and len(parts) >= 2:
                if parts[1] == "on":
                    auto_counter.set()
                else:
                    auto_counter.clear()
                print(json.dumps({"ok": True, "counter_on": auto_counter.is_set()}), flush=True)
            else:
                print(json.dumps({"ok": False, "error": f"unknown cmd: {line.strip()}"}), flush=True)
    finally:
        stop_evt.set()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
