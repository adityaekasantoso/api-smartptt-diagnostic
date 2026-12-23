#!/usr/bin/env python3
"""
Aplikasi Monitoring Status SmartPTT Radioserver (Python CLI).

Contoh penggunaan:
  1. Ambil snapshot status semua perangkat (tabel ringkas):
       python app.py

  2. Output status dalam format JSON:
       python app.py --json

  3. Fokus ke 1 device / repeater tertentu + ambil live diagnostic:
       python app.py --device dms:2@peers.1 --watch

  4. Pantau live diagnostic selama 10 detik:
       python app.py --device dms:2@peers.1 --watch --duration 10
"""

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from smartptt_client import SmartPTTClient


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def summarize_device(dp: Dict[str, Any]) -> Dict[str, Any]:
    """Ringkas data device_patch menjadi objek status yang mudah dibaca."""
    did = dp.get("device_id", "")
    params = dp.get("parameters", {})
    basic = params.get("Basic", {})
    adv = params.get("Advanced", {})
    diag = params.get("Diagnostic", {})
    stat = params.get("Statistic", {})
    alarms = dp.get("alarms", {})

    active_alarms = {
        name: info
        for name, info in alarms.items()
        if str(info.get("state", "ok")).lower() != "ok"
    }

    conn_str = adv.get("Connection")
    if conn_str is None:
        connected = None
    else:
        connected = str(conn_str).lower() == "true"

    if connected is False:
        overall_status = "DISCONNECTED"
    elif active_alarms:
        overall_status = "ALARM"
    else:
        overall_status = "OK"

    return {
        "device_id": did,
        "type": basic.get("Type", "Unknown"),
        "name": basic.get("Name", did),
        "address": basic.get("Address", ""),
        "serial_number": basic.get("Serial Number", ""),
        "model": basic.get("Model Number", ""),
        "connected": connected,
        "status": overall_status,
        "total_alarms": len(alarms),
        "active_alarms": active_alarms,
        "diagnostic": diag,
        "advanced_rf": {
            k: adv[k]
            for k in ("RX Frequency", "TX Frequency", "Output Power", "VSWR", "Firmware Version", "Start Time")
            if k in adv
        },
        "statistic": stat,
    }


def print_status_table(devices: List[Dict[str, Any]], device_filter: Optional[str] = None) -> None:
    filtered = [d for d in devices if not device_filter or d["device_id"] == device_filter]

    print(f"\n{'DEVICE ID':<22} {'TYPE':<15} {'NAME':<18} {'ADDRESS':<20} {'CONN':<6} {'STATUS':<12} {'ALARMS'}")
    print("-" * 112)
    for d in filtered:
        did_short = d["device_id"] if len(d["device_id"]) <= 21 else d["device_id"][:18] + "..."
        name_short = d["name"] if len(d["name"]) <= 17 else d["name"][:14] + "..."
        conn_txt = "-" if d["connected"] is None else ("UP" if d["connected"] else "DOWN")
        alarm_txt = f"{len(d['active_alarms'])}/{d['total_alarms']}"
        if d["active_alarms"]:
            alarm_txt += " (" + ", ".join(d["active_alarms"].keys()) + ")"
        print(
            f"{did_short:<22} {d['type']:<15} {name_short:<18} {d['address']:<20} "
            f"{conn_txt:<6} {d['status']:<12} {alarm_txt}"
        )

    # Tampilkan detail diagnostik untuk Repeater / Server yang memiliki data Diagnostic
    detailed = [d for d in filtered if d["diagnostic"] or d["advanced_rf"]]
    if detailed:
        print("\n=== Detail Diagnostik & RF ===")
        for d in detailed:
            print(f"\n[{d['device_id']}] {d['name']} ({d['type']}) - Status: {d['status']}")
            if d["advanced_rf"]:
                rf_str = ", ".join(f"{k}={v}" for k, v in d["advanced_rf"].items())
                print(f"  RF/Info    : {rf_str}")
            if d["diagnostic"]:
                diag_str = ", ".join(f"{k}={v}" for k, v in d["diagnostic"].items())
                print(f"  Diagnostic : {diag_str}")
            if d["active_alarms"]:
                print(f"  Active Alarms: {json.dumps(d['active_alarms'])}")


def main() -> int:
    default_cfg = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
    parser = argparse.ArgumentParser(description="SmartPTT Radioserver Status & Monitoring Client")
    parser.add_argument("-c", "--config", default=default_cfg, help="Path ke file config.json")
    parser.add_argument("--host", help="Override IP/host Radioserver")
    parser.add_argument("--port", type=int, help="Override port Radioserver (default 8888)")
    parser.add_argument("--device", help="Filter / target device_id tertentu (misal: dms:2@peers.1)")
    parser.add_argument("--watch", action="store_true", help="Mode live polling diagnostic_data_request")
    parser.add_argument("--interval", type=float, default=2.0, help="Interval polling diagnostic (detik)")
    parser.add_argument("--duration", type=float, default=0.0, help="Durasi mode --watch dalam detik (0 = tanpa batas)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output dalam format JSON")
    args = parser.parse_args()

    cfg = load_config(args.config)
    host = args.host or cfg["host"]
    port = args.port or cfg.get("port", 8888)

    client = SmartPTTClient(
        host=host,
        port=port,
        endpoint_path=cfg.get("endpoint_path", "/RS"),
        login=cfg.get("login", "Administrator"),
        password_hash=cfg.get("password_hash", ""),
        api_key=cfg.get("api_key", ""),
        operator_name=cfg.get("operator_name", "Administrator"),
        client_name=cfg.get("client_name", "PythonMonitor"),
        location=cfg.get("location", "{UNKNOWN_LOCATION}"),
        client_type=cfg.get("client_type", "Desktop"),
        version=cfg.get("version", "9.16.103.490 Enterprise"),
    )

    try:
        if not args.as_json:
            print(f"[1/4] Menghubungkan ke net.tcp://{host}:{port}{cfg.get('endpoint_path', '/RS')} ...")
        client.connect()

        if not args.as_json:
            print(f"[2/4] Login (InitState) sebagai '{client.login}' ...")
        login_res = client.init_state()
        if not login_res.get("ok"):
            raise RuntimeError(f"Login ditolak oleh server: {login_res}")

        if not args.as_json:
            print("[3/4] Inisialisasi modul monitoring:0 ...")
        mon_init = client.init_monitoring()
        if mon_init.get("result") != "ok":
            raise RuntimeError(f"monitoring:0 gagal diinisialisasi: {mon_init}")

        if not args.as_json:
            print("[4/4] Mengambil snapshot status monitoring ...")
        snapshot = client.request_monitoring_snapshot()
        devices = [summarize_device(dp) for dp in snapshot.get("device_patches", [])]

        result_payload = {
            "status": "ok",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "server": f"{host}:{port}",
            "login": login_res,
            "monitoring_init": mon_init,
            "device_count": len(devices),
            "devices": [d for d in devices if not args.device or d["device_id"] == args.device],
        }

        if args.as_json:
            print(json.dumps(result_payload, indent=2))
        else:
            print(f"Berhasil! Total perangkat terdeteksi: {len(devices)}")
            print_status_table(devices, device_filter=args.device)

        if args.watch:
            target_dev = args.device or cfg.get("default_device_id", "dms:2@peers.1")
            if not args.as_json:
                print(f"\n=== Live Monitoring Diagnostic untuk '{target_dev}' (Ctrl+C untuk berhenti) ===")
            start_t = time.monotonic()
            next_poll = 0.0
            next_keepalive = time.monotonic() + 7.0

            while True:
                now = time.monotonic()
                if args.duration > 0 and (now - start_t) >= args.duration:
                    break
                if now >= next_poll:
                    client.request_diagnostic_data(target_dev)
                    next_poll = now + args.interval
                if now >= next_keepalive:
                    client.send_ack_requested()
                    next_keepalive = now + 7.0

                msgs = client.next_messages(timeout=0.5)
                if not msgs:
                    continue
                for m in msgs:
                    if m.get("identifier") != "monitoring:0/monitoring_frame":
                        continue
                    pl = m.get("payload", {})
                    ts = pl.get("timestamp", "")
                    for dp in pl.get("device_patches", []):
                        if args.device and dp.get("device_id") != args.device:
                            continue
                        if args.as_json:
                            print(json.dumps({"timestamp": ts, "patch": dp}), flush=True)
                        else:
                            print(
                                f"[{ts}] {dp.get('device_id')} | "
                                f"params={json.dumps(dp.get('parameters', {}))} | "
                                f"alarms={json.dumps(dp.get('alarms', {}))}",
                                flush=True,
                            )

        return 0
    except KeyboardInterrupt:
        if not args.as_json:
            print("\nDihentikan oleh pengguna.")
        return 0
    except Exception as exc:
        if args.as_json:
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
