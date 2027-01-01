#!/usr/bin/env python3
"""CHANGAN CONNECT web panel server.

Serves the static panel and provides a same-origin proxy to the head unit
(`/hu?url=http://192.168.43.1:8765/api/state`) so the panel also works when
opened over HTTPS (Web Bluetooth requires a secure context, while the HU
usually exposes plain HTTP on the local network).
"""
from __future__ import annotations

import argparse
import http.server
import ipaddress
import json
import mimetypes
import os
import socket
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("image/webp", ".webp")
mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/javascript", ".mjs")
mimetypes.add_type("model/gltf-binary", ".glb")


def local_ips() -> list[str]:
    ips = set()
    try:
        host = socket.gethostname()
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ips.add(s.getsockname()[0])
        s.close()
    except Exception:
        pass
    return sorted(i for i in ips if not i.startswith("127."))


def start_discovery(http_port: int, udp_port: int, scheme: str) -> None:
    """UDP beacon for the Android client: reply with this panel's LAN URLs."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", udp_port))
    except Exception as exc:
        print(f"UDP discovery disabled on {udp_port}: {exc}")
        return

    def loop():
        while True:
            try:
                data, addr = sock.recvfrom(2048)
                if data.strip() != b"CHANGAN_WEB_DISCOVER":
                    continue
                urls = [f"{scheme}://{ip}:{http_port}/" for ip in local_ips()]
                payload = json.dumps({
                    "service": "changan-web",
                    "name": "CHANGAN CONNECT",
                    "port": http_port,
                    "urls": urls,
                }, ensure_ascii=False).encode()
                sock.sendto(payload, addr)
            except Exception:
                pass

    threading.Thread(target=loop, name="changan-web-discovery", daemon=True).start()
    print(f"  UDP-поиск: порт {udp_port} (CHANGAN_WEB_DISCOVER)")


def ensure_cert(cert: Path, key: Path) -> None:
    if cert.exists() and key.exists():
        return
    try:
        from datetime import datetime, timedelta, timezone
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except Exception as exc:
        raise SystemExit("Для --https нужен пакет cryptography: pip install cryptography") from exc

    key_obj = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "CHANGAN CONNECT local"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Changan Connect"),
    ])
    alt = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    for ip in local_ips():
        try:
            alt.append(x509.IPAddress(ipaddress.ip_address(ip)))
        except Exception:
            pass
    now = datetime.now(timezone.utc)
    cert_obj = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key_obj.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName(alt), critical=False)
        .sign(key_obj, hashes.SHA256())
    )
    cert.write_bytes(cert_obj.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(key_obj.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    print(f"Создан самоподписанный сертификат: {cert.name}, {key.name}")


class Handler(http.server.SimpleHTTPRequestHandler):
    server_version = "ChanganWeb/1.0"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def log_message(self, fmt, *args):
        # Keep the console readable: only requests, no full headers.
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers",
                         "Content-Type, X-Chan-V, X-Chan-Cid, X-Chan-Epoch, X-Chan-TS, X-Chan-Nonce, X-Chan-Env")
        self.send_header("Access-Control-Expose-Headers",
                         "X-Chan-V, X-Chan-Cid, X-Chan-Epoch, X-Chan-TS, X-Chan-Nonce, X-Chan-Env")
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/hu?"):
            return self._proxy()
        return super().do_GET()

    def do_POST(self):
        if self.path.startswith("/hu?"):
            return self._proxy()
        self.send_error(405)

    def _proxy(self):
        parsed = urllib.parse.urlparse(self.path)
        target = urllib.parse.parse_qs(parsed.query).get("url", [""])[0]
        if not target.startswith(("http://", "https://")):
            self.send_error(400, "url must be http(s)")
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else None
        req = urllib.request.Request(target, data=body, method=self.command)
        for name in ("Content-Type", "Accept", "X-Chan-V", "X-Chan-Cid", "X-Chan-Epoch",
                     "X-Chan-TS", "X-Chan-Nonce", "X-Chan-Env"):
            value = self.headers.get(name)
            if value:
                req.add_header(name, value)
        chan_hdrs = ("X-Chan-V", "X-Chan-Cid", "X-Chan-Epoch", "X-Chan-TS",
                     "X-Chan-Nonce", "X-Chan-Env")
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                data = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get("Content-Type", "application/json; charset=utf-8"))
                for name in chan_hdrs:
                    value = resp.headers.get(name)
                    if value:
                        self.send_header(name, value)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        except urllib.error.HTTPError as exc:
            data = exc.read() or json.dumps({"ok": False, "error": str(exc)}).encode()
            self.send_response(exc.code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            for name in chan_hdrs:
                value = exc.headers.get(name) if exc.headers is not None else None
                if value:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception as exc:
            data = json.dumps({"ok": False, "error": f"proxy: {exc}"}, ensure_ascii=False).encode()
            self.send_response(502)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def main() -> None:
    ap = argparse.ArgumentParser(description="CHANGAN CONNECT web panel")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--https", action="store_true", help="HTTPS с самоподписанным сертификатом (нужен для Web Bluetooth вне localhost)")
    ap.add_argument("--udp-port", type=int, default=8099, help="UDP-порт поиска для Android-клиента")
    ap.add_argument("--no-udp", action="store_true", help="Отключить UDP-поиск")
    args = ap.parse_args()
    port = args.port or (8443 if args.https else 8080)
    httpd = Server((args.bind, port), Handler)
    scheme = "http"
    if args.https:
        cert = ROOT / "cert.pem"
        key = ROOT / "key.pem"
        ensure_cert(cert, key)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert), str(key))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    if not args.no_udp:
        start_discovery(port, args.udp_port, scheme)
    print("CHANGAN CONNECT web panel")
    print(f"  локально: {scheme}://localhost:{port}/")
    for ip in local_ips():
        print(f"  в сети:  {scheme}://{ip}:{port}/")
    print("  прокси ГУ: /hu?url=http://<IP-ГУ>:8765/<path>")
    print("Остановка: Ctrl+C")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nОстановлено")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
