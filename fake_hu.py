#!/usr/bin/env python3
"""Tiny fake HU for testing the web panel without a car.

Mimics the local HU HTTP API:
  GET  /api/ping
  GET  /api/state
  POST /api/cmd   {"req_id","cmd","params","token"}
Run: python fake_hu.py --port 8765
"""
from __future__ import annotations

import argparse
import json
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE = {
    "vehicle_id": "CS75PLUS-FAKE-0001",
    "model": "Changan CS75 Plus 4gen",
    "vin": "LS4ASE2E6TD020188",
    "online": True,
    "sleep_mode": False,
    "doors_locked": True,
    "physical_doors_locked": True,
    "trunk_open": False,
    "windows": {"fl": 0, "fr": 0, "rl": 0, "rr": 0},
    "sunroof": 0,
    "engine_on": False,
    "hvac_on": False,
    "ac_on": False,
    "auto_on": False,
    "defrost_on": False,
    "recirc_on": False,
    "hvac_temp": 22.0,
    "hvac_fan": 3,
    "cabin_temp": 21.5,
    "outside_temp": 14.0,
    "seat_heat_fl": 0,
    "seat_heat_fr": 0,
    "seat_vent_fl": 0,
    "seat_vent_fr": 0,
    "steering_heat_on": False,
    "tpms": {"fl_bar": 2.4, "fr_bar": 2.4, "rl_bar": 2.3, "rr_bar": 2.3},
    "odometer_km": 17536,
    "fuel_level": 68,
    "total_range_km": 512,
    "battery_12v_raw": 12.6,
    "last_cmd_result": "Готов к работе",
    "updatedAt": int(time.time() * 1000),
}


def handle(cmd: str, p: dict) -> tuple[bool, str]:
    global STATE
    if cmd in ("lock", "doors_lock"):
        STATE["doors_locked"] = True
        STATE["physical_doors_locked"] = True
        return True, "Двери закрыты"
    if cmd in ("unlock", "doors_unlock"):
        STATE["doors_locked"] = False
        STATE["physical_doors_locked"] = False
        return True, "Двери открыты"
    if cmd in ("trunk", "trunk_toggle"):
        STATE["trunk_open"] = bool(p["open"]) if "open" in p else not STATE["trunk_open"]
        return True, "Багажник: " + ("открыт" if STATE["trunk_open"] else "закрыт")
    if cmd == "windows_open":
        STATE["windows"] = {k: 100 for k in ("fl", "fr", "rl", "rr")}
        return True, "Окна открыты"
    if cmd == "windows_close":
        STATE["windows"] = {k: 0 for k in ("fl", "fr", "rl", "rr")}
        return True, "Окна закрыты"
    if cmd == "window_set":
        for k in ("fl", "fr", "rl", "rr"):
            if k in p:
                STATE["windows"][k] = int(p[k])
        if p.get("window") in ("fl", "fr", "rl", "rr"):
            STATE["windows"][p["window"]] = int(p.get("pct", p.get("pos", 0)))
        elif p.get("window") == "all" or "pct" in p or "pos" in p:
            val = int(p.get("pct", p.get("pos", 0)))
            for k in ("fl", "fr", "rl", "rr"):
                STATE["windows"][k] = val
        return True, "Окна изменены"
    if cmd in ("engine.start", "engine_start"):
        STATE["engine_on"] = True
        return True, "Двигатель запущен"
    if cmd in ("engine.stop", "engine_stop"):
        STATE["engine_on"] = False
        return True, "Двигатель остановлен"
    if cmd == "climate_power":
        STATE["hvac_on"] = bool(p.get("power", p.get("on", not STATE["hvac_on"])))
        return True, "Климат " + ("включён" if STATE["hvac_on"] else "выключен")
    if cmd in ("climate_set_temp", "climate_temp"):
        STATE["hvac_temp"] = max(17.5, min(32.5, float(p.get("temp", 22))))
        STATE["hvac_on"] = True
        return True, f"Температура {STATE['hvac_temp']} °C"
    if cmd == "climate_fan":
        STATE["hvac_fan"] = max(1, min(8, int(p.get("fan", p.get("level", 3)))))
        return True, "Вентилятор изменён"
    if cmd == "climate_ac":
        STATE["ac_on"] = bool(p.get("on", not STATE["ac_on"]))
        return True, "AC изменён"
    if cmd == "climate_defrost":
        STATE["defrost_on"] = bool(p.get("defrost", p.get("on", not STATE.get("defrost_on"))))
        return True, "Обдув изменён"
    if cmd == "seat_heat_fl":
        STATE["seat_heat_fl"] = int(p.get("level", 0))
        return True, "Подогрев левого сиденья"
    if cmd == "seat_heat_fr":
        STATE["seat_heat_fr"] = int(p.get("level", 0))
        return True, "Подогрев правого сиденья"
    if cmd == "seat_vent_fl":
        STATE["seat_vent_fl"] = int(p.get("level", 0))
        return True, "Вентиляция левого сиденья"
    if cmd == "seat_vent_fr":
        STATE["seat_vent_fr"] = int(p.get("level", 0))
        return True, "Вентиляция правого сиденья"
    if cmd == "steering_heat":
        STATE["steering_heat_on"] = bool(p.get("on", not STATE["steering_heat_on"]))
        return True, "Обогрев руля"
    if cmd == "sunroof_set":
        STATE["sunroof"] = int(p.get("pos", p.get("pct", p.get("value", 0))))
        return True, "Люк изменён"
    if cmd in ("get_state", "ping", "refresh"):
        return True, "Состояние обновлено"
    if cmd == "wake_hu":
        STATE["sleep_mode"] = False
        STATE["online"] = True
        return True, "ГУ проснулось (fake)"
    if cmd == "sleep_hu":
        STATE["sleep_mode"] = True
        return True, "ГУ уснуло (fake)"
    if cmd == "find_car":
        return True, "Автомобиль сигналит и мигает фарами"
    if cmd == "lights_flash":
        return True, "Фары мигнули"
    if cmd == "horn_beep":
        return True, "Звуковой сигнал"
    if cmd == "lights_on":
        STATE["lights_on"] = True
        return True, "Фары включены"
    if cmd == "lights_off":
        STATE["lights_on"] = False
        return True, "Фары выключены"
    if cmd == "climate_auto":
        STATE["auto_on"] = bool(p.get("on", not STATE.get("auto_on")))
        STATE["hvac_on"] = True
        return True, "Авторежим изменён"
    if cmd == "climate_recirc":
        STATE["recirc_on"] = bool(p.get("recirc", p.get("on", not STATE.get("recirc_on"))))
        STATE["hvac_on"] = True
        return True, "Рециркуляция изменена"
    if cmd == "climate_preset":
        mode = p.get("mode", "warm")
        STATE["hvac_on"] = True
        STATE["hvac_temp"] = 18.0 if mode == "cool" else 26.0
        STATE["ac_on"] = mode == "cool"
        STATE["defrost_on"] = mode != "cool"
        return True, "Быстрый прогрев" if mode != "cool" else "Быстрое охлаждение"
    return True, "Команда принята (fake HU)"


class Handler(BaseHTTPRequestHandler):
    server_version = "FakeHU/1.0"

    def log_message(self, fmt, *args):
        print("[fake-hu]", fmt % args)

    def cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Pairing-Code, X-Device-Secret, X-Channel-Code, X-Channel-Signature")
        self.send_header("Cache-Control", "no-store")

    def send_json(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.cors()
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204)
        self.cors()
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/api/ping") or self.path.startswith("/ping"):
            return self.send_json(200, {"ok": True, "service": "Fake HU", "vehicle_id": STATE["vehicle_id"]})
        if self.path.startswith("/api/state") or self.path.startswith("/state"):
            STATE["updatedAt"] = int(time.time() * 1000)
            return self.send_json(200, {"ok": True, "state": STATE})
        return self.send_json(200, {"ok": True, "service": "Fake HU", "state": STATE})

    def do_POST(self):
        is_wake = self.path.startswith("/api/wake") or self.path.startswith("/wake")
        if not (is_wake or self.path.startswith("/api/cmd") or self.path.startswith("/cmd") or self.path.startswith("/command")):
            return self.send_json(404, {"ok": False, "error": "not found"})
        length = int(self.headers.get("Content-Length", "0") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {}
        cmd = "wake_hu" if is_wake else (body.get("cmd") or body.get("action") or "")
        params = body.get("params") or body
        ok, message = handle(cmd, params)
        STATE["last_cmd_result"] = message
        STATE["updatedAt"] = int(time.time() * 1000)
        return self.send_json(200, {"ok": ok, "req_id": body.get("req_id", ""), "message": message, "state": STATE})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    args = ap.parse_args()
    srv = ThreadingHTTPServer(("0.0.0.0", args.port), Handler)
    print(f"Fake HU: http://localhost:{args.port}/api/state")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
