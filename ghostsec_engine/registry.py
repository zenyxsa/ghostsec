from __future__ import annotations

import importlib
import requests
from typing import Any

from ai_core.integrations import build_ghostsec_registry as build_base_registry
from ai_core.targets import normalize_target
from ai_core.tools import ToolRegistry, ToolSpec
from .tools import run_dig, run_nikto, run_nmap, run_strix, run_whatweb, run_whois


def validate_target(target: Any) -> str:
    return normalize_target(target)


def run_headers(target: str) -> str:
    target = validate_target(target)
    results = []
    for scheme in ("https", "http"):
        try:
            response = requests.head(
                f"{scheme}://{target}",
                timeout=10,
                allow_redirects=False,
            )
            headers = chr(10).join(
                f"{key}: {value}" for key, value in response.headers.items()
            )
            results.append(
                f"[{scheme.upper()}] Status: {response.status_code}{chr(10)}{headers}"
            )
        except requests.RequestException as exc:
            results.append(f"[{scheme.upper()}] Request failed: {exc}")
    return (chr(10) * 2).join(results)

def validate_search_query(query: Any) -> str:
    if not isinstance(query, str) or not query.strip() or len(query) > 512:
        raise ValueError("Search query must contain 1 to 512 characters.")
    return query.strip()


def build_full_registry(port_scanner, subdomain_finder) -> ToolRegistry:
    registry = build_base_registry(port_scanner, subdomain_finder)

    target_tools = [
        ("nmap_scan", "Run a service and port assessment using Nmap.", run_nmap),
        ("whois_lookup", "Retrieve domain or IP registration information.", run_whois),
        ("whatweb_scan", "Fingerprint web technologies on an authorized host.", run_whatweb),
        ("headers_lookup", "Retrieve HTTP headers without following redirects.", run_headers),
        ("dns_lookup", "Retrieve DNS A, MX, NS and TXT records.", run_dig),
        ("nikto_scan", "Run an active web-server assessment using Nikto. Requires explicit approval.", run_nikto),
        ("strix_scan", "Run an external Strix security assessment on an authorized target. Requires explicit approval.", run_strix),
    ]

    for name, description, handler in target_tools:
        registry.register(ToolSpec(
            name=name,
            description=description,
            handler=lambda target, fn=handler: fn(validate_target(target)),
            required_args=("target",),
            allowed_args=("target",),
            target_arg="target",
        ))

    registry.register(ToolSpec(
        name="search_intel",
        description="Search public security intelligence, CVEs and remediation guidance.",
        handler=lambda query: importlib.import_module(".search", __package__).handle_search_dispatch(validate_search_query(query)),
        required_args=("query",),
        allowed_args=("query",),
        target_arg=None,
        requires_confirmation=False,
    ))

    return registry
