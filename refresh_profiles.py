#!/usr/bin/env python3
"""Refresh virtual patch profiles after NSX signature updates.

For each profile recorded in profiles_state.json, fetches the current NSX
signature set, diffs it against the profile's existing exclusion list, and
patches in any new signatures.  Profiles that are already up to date are
skipped with no API write.

Connection settings live in refresh_config.py (NSX_URL, NSX_USER, NSX_PASSWORD env vars).
Run directly:

    python3 refresh_profiles.py

Typical cron usage (see README.md for full setup):
    0 2 * * * cd /home/rpletka/labadmin/vdefend-virtual-patching && python3 refresh_profiles.py >> /var/log/vdefend-refresh.log 2>&1
"""

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Allow running from any directory
sys.path.insert(0, str(Path(__file__).parent))
import nsx_client
import refresh_config

STATE_FILE  = Path(__file__).parent / "profiles_state.json"


def load_state() -> dict:
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text())
    return {"profiles": []}


def save_state(state: dict):
    STATE_FILE.write_text(json.dumps(state, indent=2))


def main():
    nsx_host = refresh_config.NSX_URL
    nsx_user = refresh_config.NSX_USER
    nsx_pass = refresh_config.NSX_PASSWORD

    if not nsx_host.startswith("http") or "example.com" in nsx_host or not nsx_pass:
        print("ERROR: NSX connection not configured. Edit refresh_config.py or set the "
              "NSX_URL / NSX_USER / NSX_PASSWORD environment variables.", file=sys.stderr)
        sys.exit(1)

    print(f"[{_now()}] Connecting to {nsx_host}")
    conn = nsx_client.connect(nsx_host, nsx_user, nsx_pass)
    nsx_version = conn.get("version", "")
    exclusion_mode = conn.get("exclusion_mode", False)
    print(f"[{_now()}] NSX {nsx_version} — exclusion_mode={exclusion_mode}")

    if not exclusion_mode:
        print(f"[{_now()}] NSX {nsx_version} uses CVE criteria (no refresh needed — profiles are version-independent)")
        sys.exit(0)

    state = load_state()
    profiles = state.get("profiles", [])

    if not profiles:
        print(f"[{_now()}] No profiles in {STATE_FILE}. Deploy a virtual patch via the web UI first.")
        sys.exit(0)

    print(f"[{_now()}] {len(profiles)} profile(s) to check\n")

    total_new = 0
    errors = 0

    for p in profiles:
        profile_id  = p["profile_id"]
        cve_list    = p["cve_list"]
        profile_name = p["profile_name"]
        rule_action  = p.get("rule_action", "DETECT_PREVENT")

        print(f"  [{_now()}] {profile_id}  CVEs: {', '.join(cve_list)}")

        try:
            sig_result = nsx_client.index_signatures(nsx_host, nsx_user, nsx_pass, cve_list)
            matched_cves = sig_result.get("matched_cves", {})

            if not matched_cves:
                print(f"  [{_now()}]   WARNING: no signatures found — skipping")
                continue

            result = nsx_client.create_profile(
                nsx_host, nsx_user, nsx_pass,
                run_id="refresh",
                profile_name=profile_name,
                matched_cves=matched_cves,
                rule_action=rule_action,
                nsx_version=nsx_version,
            )

            new_excl = result.get("new_exclusions_added", 0)
            total_new += new_excl
            p["last_refreshed"] = _now()

            if new_excl:
                print(f"  [{_now()}]   +{new_excl} new exclusion(s) patched in")
            else:
                print(f"  [{_now()}]   already up to date")

        except Exception as e:
            print(f"  [{_now()}]   ERROR: {e}", file=sys.stderr)
            errors += 1

    save_state(state)
    print(f"\n[{_now()}] Done — {total_new} new exclusion(s) added, {errors} error(s)")
    sys.exit(1 if errors else 0)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


if __name__ == "__main__":
    main()
