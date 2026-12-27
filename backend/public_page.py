"""Read a bounded sample of a public homepage without following links."""
import html
import http.client
import ipaddress
import os
import re
import socket
import ssl
import certifi


def read_page(domain):
    allowed = os.getenv("NOVALSIS_PUBLIC_DOMAINS", "example.org").split(",")
    if domain not in allowed or not re.fullmatch(r"[a-z0-9.-]+[.][a-z]{2,63}", domain):
        raise ValueError
    addresses = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
    ip = ipaddress.ip_address(addresses[0][4][0])
    if not ip.is_global or ip.is_multicast:
        raise ValueError
    # Pin the checked address while preserving hostname verification and SNI.
    conn = http.client.HTTPSConnection(domain, timeout=8)
    try:
        with socket.create_connection((str(ip), 443), timeout=8) as raw:
            context = ssl.create_default_context()
            context.load_verify_locations(certifi.where())
            conn.sock = context.wrap_socket(raw, server_hostname=domain)
            conn.request("GET", "/", headers={"Accept": "text/html", "Connection": "close"})
            with conn.getresponse() as response:
                mime = response.headers.get_content_type()
                sample = response.read(65536) if mime == "text/html" else b""
                title = re.search(r"<title\b[^>]*>(.*?)</title>", sample.decode("utf8", "replace"), re.I | re.S)
                return {"url": "https://" + domain + "/", "status": response.status,
                        "type": mime, "title": html.unescape(title[1].strip())[:160] if title else None}
    except http.client.HTTPException as exc:
        raise OSError("Invalid HTTP response") from exc
    finally:
        conn.close()
