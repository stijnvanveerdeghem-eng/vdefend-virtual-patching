"""SSP Security Intelligence client — queries flow data over the SSP REST API.

Uses the SSP URL and admin credentials entered in the UI (HTTP basic auth).
Endpoints (served by the SSP visualization/config services behind the ingress):
  GET  /intelligence/config/sites
  POST /intelligence/visualization/compute/flow-details
  POST /intelligence/visualization/compute/flow-property-info   (L7 app id, FQDN)
"""
import base64
import json
import ssl
import time
import urllib.error
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

_CTX = ssl.create_default_context()
_CTX.check_hostname = False
_CTX.verify_mode = ssl.CERT_NONE

_VIZ = "/intelligence/visualization"
_PAGE_SIZE = 200
_MAX_PAGES = 10
_MAX_FLOWS_PER_IP = 60


def _base(ssp_url: str) -> str:
    url = (ssp_url or "").strip().rstrip("/")
    if not url:
        raise Exception("SSP URL is required")
    if "://" not in url:
        url = "https://" + url
    return url


def _req(base: str, username: str, password: str, path: str, body: dict = None, timeout: int = 60):
    token = base64.b64encode(f"{username}:{password}".encode()).decode()
    headers = {"Authorization": f"Basic {token}", "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        base + path, data=data, headers=headers, method="POST" if body is not None else "GET"
    )
    try:
        with urllib.request.urlopen(req, context=_CTX, timeout=timeout) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")[:300]
        if e.code in (401, 403):
            raise Exception(f"SSP rejected the credentials (HTTP {e.code})")
        raise Exception(f"SSP API error {e.code} on {path}: {detail}")
    except urllib.error.URLError as e:
        raise Exception(f"Cannot reach SSP at {base}: {e.reason}")


def _sites(base: str, username: str, password: str) -> list:
    res = _req(base, username, password, "/intelligence/config/sites")
    return [s["site_id"] for s in res.get("results", []) if s.get("site_id")]


def connect(ssp_url: str, username: str, password: str) -> dict:
    """Verify the SSP API is reachable with these credentials and has an NSX site."""
    base = _base(ssp_url)
    res = _req(base, username, password, "/intelligence/config/sites", timeout=30)
    sites = res.get("results", [])
    if not sites:
        return {"success": False, "error": "SSP is reachable but has no onboarded NSX sites"}
    names = ", ".join(s.get("display_name", s.get("site_id", "?")) for s in sites)
    return {"success": True, "message": f"SSP API reachable — site(s): {names}"}


def _interval(hours: int) -> dict:
    now = int(time.time() * 1000)
    return {"start_time": now - hours * 3600 * 1000, "end_time": now}


def _flows_to_ip(base, user, pw, site, ip, interval) -> list:
    rows, cursor = [], "0"
    for _ in range(_MAX_PAGES):
        res = _req(base, user, pw, f"{_VIZ}/compute/flow-details", {
            "time_interval": interval,
            "page_size": _PAGE_SIZE,
            "cursor": cursor,
            "src_site_id": site,
            "dst_site_id": site,
            "filter_elements": [{"filter_type": "SIMPLE", "key": "flow.dstIp", "value": [ip]}],
        }, timeout=90)
        batch = res.get("results", [])
        rows.extend(batch)
        cursor = res.get("cursor")
        if len(batch) < _PAGE_SIZE or not cursor:
            break
    return rows


def _property(base, user, pw, site, interval, flow_key, prop) -> list:
    res = _req(base, user, pw, f"{_VIZ}/compute/flow-property-info", {
        "time_interval": interval,
        "flow_property_type": prop,
        "flow_key": flow_key,
        "src_site_id": site,
        "dst_site_id": site,
    })
    return res.get("results", [])


def _enrich(base, user, pw, site, interval, key):
    src, dst, port, proto = key
    fk = {"src_compute_id": src, "dst_compute_id": dst, "dest_port": port, "protocol": proto}
    apps, fqdns = [], []
    try:
        apps = [r.get("id", "") for r in _property(base, user, pw, site, interval, fk, "L7")]
        fqdns = [r if isinstance(r, str) else r.get("fqdn", "")
                 for r in _property(base, user, pw, site, interval, fk, "FQDN")]
    except Exception:
        pass
    return key, [a for a in apps if a], [f for f in fqdns if f]


def query_port_activity(
    ssp_url: str, username: str, password: str,
    host_ips: list, lookback_hours: int = 24,
) -> list:
    """Return per-IP destination port/protocol/app-id/FQDN rows from SSP flow data."""
    base = _base(ssp_url)
    sites = _sites(base, username, password)
    if not sites:
        raise Exception("SSP has no onboarded NSX sites")
    site = sites[0]
    interval = _interval(int(lookback_hours))

    per_ip = {}
    for ip in host_ips:
        try:
            counts = defaultdict(int)
            for r in _flows_to_ip(base, username, password, site, ip, interval):
                s, d = r.get("source", {}), r.get("destination", {})
                key = (
                    s.get("compute", {}).get("id", ""),
                    d.get("compute", {}).get("id", ""),
                    str(d.get("port", "")),
                    d.get("protocol", ""),
                )
                if key[2]:
                    counts[key] += 1
            per_ip[ip] = counts
        except Exception as e:
            per_ip[ip] = str(e)[:200]

    wanted = set()
    for counts in per_ip.values():
        if isinstance(counts, dict):
            top = sorted(counts, key=counts.get, reverse=True)[:_MAX_FLOWS_PER_IP]
            wanted.update(top)

    enriched = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        for key, apps, fqdns in pool.map(
            lambda k: _enrich(base, username, password, site, interval, k), wanted
        ):
            enriched[key] = (apps, fqdns)

    out = []
    for ip in host_ips:
        counts = per_ip.get(ip)
        if isinstance(counts, str):
            out.append({"ip": ip, "ports": [], "error": counts})
            continue
        agg = defaultdict(int)
        for key, n in counts.items():
            apps, fqdns = enriched.get(key, ([], []))
            for app in apps or [""]:
                for fqdn in fqdns or [""]:
                    agg[(key[2], key[3], app, fqdn)] += n
        ports = [
            {"dstPort": p, "protocol": proto, "appId": app, "fqdn": fqdn, "flow_count": n}
            for (p, proto, app, fqdn), n in sorted(agg.items(), key=lambda kv: -kv[1])[:20]
        ]
        out.append({"ip": ip, "ports": ports})
    return out
