#!/usr/bin/env python3
"""Wazuh → MISP IOC enrichment

Reads a Wazuh alert JSON from stdin, extracts candidate IOCs (IP/domain/URL/hash),
queries MISP via /attributes/restSearch, and prints a JSON enrichment payload.

- No external Python dependencies (uses urllib).
- Reads config from /var/ossec/etc/custom-misp-enrich.json

Expected output is JSON on stdout. Wazuh will attach this under the integration output.
"""

from __future__ import annotations

import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from typing import Any


CONFIG_PATH = "/var/ossec/etc/custom-misp-enrich.json"


def _load_config(path: str = CONFIG_PATH) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as file_handle:
        return json.load(file_handle)


def _get_nested(alert: dict[str, Any], *keys: str) -> Any:
    current: Any = alert
    for key in keys:
        if not isinstance(current, dict) or key not in current:
            return None
        current = current[key]
    return current


def _extract_iocs(alert: dict[str, Any], max_iocs: int) -> list[str]:
    candidates: list[str] = []

    for key_path in [
        ("data", "srcip"),
        ("data", "dstip"),
        ("data", "destip"),
        ("data", "src_ip"),
        ("data", "dst_ip"),
        ("data", "url"),
        ("data", "domain"),
        ("data", "hostname"),
        ("data", "hash"),
    ]:
        value = _get_nested(alert, *key_path)
        if isinstance(value, str) and value.strip():
            candidates.append(value.strip())

    full_log = alert.get("full_log")
    if not isinstance(full_log, str):
        full_log = ""

    # Basic patterns (best-effort; avoids false positives where possible).
    ipv4_re = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b")
    sha256_re = re.compile(r"\b[a-fA-F0-9]{64}\b")
    md5_re = re.compile(r"\b[a-fA-F0-9]{32}\b")
    domain_re = re.compile(r"\b(?=.{1,253}\b)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b")
    url_re = re.compile(r"\bhttps?://[^\s\]\)\"']+\b")

    candidates.extend(ipv4_re.findall(full_log))
    candidates.extend(url_re.findall(full_log))
    candidates.extend(domain_re.findall(full_log))
    candidates.extend(sha256_re.findall(full_log))
    candidates.extend(md5_re.findall(full_log))

    # De-duplicate while preserving order.
    seen: set[str] = set()
    iocs: list[str] = []
    for value in candidates:
        if value in seen:
            continue
        seen.add(value)
        iocs.append(value)
        if len(iocs) >= max_iocs:
            break

    return iocs


def _misp_rest_search(
    misp_url: str,
    api_key: str,
    value: str,
    verify_tls: bool,
    timeout_seconds: int,
    limit: int,
) -> tuple[int, dict[str, Any]]:
    endpoint = misp_url.rstrip("/") + "/attributes/restSearch"

    body_obj = {
        "returnFormat": "json",
        "limit": limit,
        "value": value,
    }
    body = json.dumps(body_obj).encode("utf-8")

    request = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )

    context = None
    if not verify_tls:
        context = ssl._create_unverified_context()

    with urllib.request.urlopen(request, context=context, timeout=timeout_seconds) as response:
        raw = response.read().decode("utf-8", errors="replace")
        return int(response.status), json.loads(raw)


def main() -> int:
    try:
        alert_raw = sys.stdin.read()
        alert: dict[str, Any] = json.loads(alert_raw) if alert_raw.strip() else {}
    except Exception:
        # If Wazuh passes something unexpected, fail open (no enrichment).
        print(json.dumps({"misp": {"status": "error", "error": "invalid_alert_json"}}))
        return 0

    try:
        cfg = _load_config()
        misp_url = str(cfg.get("misp_url", "")).strip()
        api_key = str(cfg.get("api_key", "")).strip()
        verify_tls = bool(cfg.get("verify_tls", False))
        timeout_seconds = int(cfg.get("timeout_seconds", 5))
        max_iocs = int(cfg.get("max_iocs", 5))
        limit = int(cfg.get("limit", 1))
    except Exception:
        print(json.dumps({"misp": {"status": "error", "error": "invalid_config"}}))
        return 0

    if not misp_url or not api_key:
        print(json.dumps({"misp": {"status": "error", "error": "missing_misp_url_or_api_key"}}))
        return 0

    iocs = _extract_iocs(alert, max_iocs=max_iocs)

    out: dict[str, Any] = {
        "misp": {
            "status": "ok",
            "misp_url": misp_url,
            "searched": iocs,
            "matches": [],
        }
    }

    for ioc in iocs:
        try:
            status, data = _misp_rest_search(
                misp_url=misp_url,
                api_key=api_key,
                value=ioc,
                verify_tls=verify_tls,
                timeout_seconds=timeout_seconds,
                limit=limit,
            )

            response = data.get("response", {}) if isinstance(data, dict) else {}
            attributes = response.get("Attribute", []) if isinstance(response, dict) else []
            if isinstance(attributes, dict):
                attributes = [attributes]
            if not isinstance(attributes, list) or len(attributes) == 0:
                continue

            attribute = attributes[0] if isinstance(attributes[0], dict) else {}
            out["misp"]["matches"].append(
                {
                    "ioc": ioc,
                    "http_status": status,
                    "attribute_uuid": attribute.get("uuid"),
                    "attribute_id": attribute.get("id"),
                    "attribute_type": attribute.get("type"),
                    "category": attribute.get("category"),
                    "event_id": attribute.get("event_id"),
                    "comment": attribute.get("comment"),
                    "to_ids": attribute.get("to_ids"),
                }
            )

        except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError):
            continue
        except Exception:
            continue

    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
