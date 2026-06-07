"""MCP Server for IOC (Indicators of Compromise) Analysis.

Exposes two tools to an LLM:
- analyze_ioc: Analyzes an IOC (IP, domain, or hash)
- get_threat_context: Returns threat context for an already-analyzed IOC
"""

import hashlib
import ipaddress
import re
import uuid
from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("IOC Analysis Server")

# In-memory store for analyzed IOCs
_ioc_store: dict[str, dict] = {}


def _validate_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _validate_domain(value: str) -> bool:
    return bool(re.match(r"^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$", value))


def _validate_hash(value: str) -> bool:
    return bool(re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", value))


def _classify_hash(value: str) -> str:
    length = len(value)
    if length == 32:
        return "MD5"
    elif length == 40:
        return "SHA1"
    elif length == 64:
        return "SHA256"
    return "unknown"


def _simulate_ip_analysis(value: str) -> dict:
    is_private = ipaddress.ip_address(value).is_private
    return {
        "ioc_type": "ip",
        "ioc_value": value,
        "reputation": "clean" if is_private else "suspicious",
        "score": 10 if is_private else 65,
        "country": "RFC1918" if is_private else "RU",
        "asn": "Private" if is_private else "AS4134",
        "open_ports": [] if is_private else [22, 80, 443, 8080],
        "associated_domains": [] if is_private else ["malware-c2.example.net", "phishing-kit.example.com"],
        "first_seen": "2024-01-15T00:00:00Z",
        "last_seen": datetime.now(timezone.utc).isoformat(),
    }


def _simulate_domain_analysis(value: str) -> dict:
    suspicious_tlds = {".xyz", ".top", ".buzz", ".tk", ".ml", ".ga", ".cf"}
    is_suspicious = any(value.endswith(tld) for tld in suspicious_tlds)
    return {
        "ioc_type": "domain",
        "ioc_value": value,
        "reputation": "malicious" if is_suspicious else "clean",
        "score": 85 if is_suspicious else 15,
        "registrar": "NameCheap" if is_suspicious else "GoDaddy",
        "creation_date": "2025-11-01T00:00:00Z" if is_suspicious else "2010-03-22T00:00:00Z",
        "resolved_ips": ["185.220.101.45"] if is_suspicious else ["93.184.216.34"],
        "has_ssl": not is_suspicious,
        "category": "malware-distribution" if is_suspicious else "business",
        "first_seen": "2025-11-05T00:00:00Z" if is_suspicious else "2010-03-22T00:00:00Z",
        "last_seen": datetime.now(timezone.utc).isoformat(),
    }


def _simulate_hash_analysis(value: str) -> dict:
    hash_type = _classify_hash(value)
    is_malicious = int(value[0], 16) > 7
    return {
        "ioc_type": "hash",
        "ioc_value": value,
        "hash_type": hash_type,
        "reputation": "malicious" if is_malicious else "clean",
        "score": 90 if is_malicious else 5,
        "file_name": "invoice_march.pdf.exe" if is_malicious else "setup.exe",
        "file_size": 847360 if is_malicious else 24576000,
        "file_type": "PE32 executable" if is_malicious else "PE32+ executable",
        "family": "Emotet" if is_malicious else None,
        "detections": 48 if is_malicious else 0,
        "first_seen": "2025-08-20T00:00:00Z" if is_malicious else "2023-01-10T00:00:00Z",
        "last_seen": datetime.now(timezone.utc).isoformat(),
    }


def _build_threat_context(ioc_data: dict) -> dict:
    """Build extended threat context from stored analysis data."""
    context: dict = {
        "ioc_id": ioc_data["id"],
        "ioc_value": ioc_data["ioc_value"],
        "ioc_type": ioc_data["ioc_type"],
        "analyzed_at": ioc_data["analyzed_at"],
    }

    rep = ioc_data["reputation"]
    if rep == "malicious":
        context["threat_level"] = "high"
        context["recommended_action"] = "Block immediately and investigate affected hosts"
        context["mitre_techniques"] = ["T1071 - Application Layer Protocol", "T1059 - Command and Scripting Interpreter"]
        context["related_campaigns"] = ["Operation NightScout", "APT-28 phishing wave Q3 2025"]
    elif rep == "suspicious":
        context["threat_level"] = "medium"
        context["recommended_action"] = "Monitor traffic and apply additional scrutiny"
        context["mitre_techniques"] = ["T1071 - Application Layer Protocol"]
        context["related_campaigns"] = []
    else:
        context["threat_level"] = "low"
        context["recommended_action"] = "No action required, appears benign"
        context["mitre_techniques"] = []
        context["related_campaigns"] = []

    context["raw_analysis"] = ioc_data["analysis"]
    return context


@mcp.tool()
def analyze_ioc(ioc_value: str, ioc_type: str) -> dict:
    """Analyzes a compromise indicator (IP, domain or hash).

    Args:
        ioc_value: The indicator value to analyze
        ioc_type: The type of indicator - "ip", "domain", or "hash"
    """
    ioc_type = ioc_type.lower().strip()

    if ioc_type == "ip":
        if not _validate_ip(ioc_value):
            return {"error": f"Invalid IP address: {ioc_value}"}
        analysis = _simulate_ip_analysis(ioc_value)
    elif ioc_type == "domain":
        if not _validate_domain(ioc_value):
            return {"error": f"Invalid domain: {ioc_value}"}
        analysis = _simulate_domain_analysis(ioc_value)
    elif ioc_type == "hash":
        if not _validate_hash(ioc_value):
            return {"error": f"Invalid hash: {ioc_value}. Must be MD5 (32), SHA1 (40), or SHA256 (64) hex chars."}
        analysis = _simulate_hash_analysis(ioc_value)
    else:
        return {"error": f"Unknown ioc_type: {ioc_type}. Must be 'ip', 'domain', or 'hash'."}

    ioc_id = str(uuid.uuid4())
    _ioc_store[ioc_id] = {
        "id": ioc_id,
        "ioc_value": ioc_value,
        "ioc_type": ioc_type,
        "analysis": analysis,
        "reputation": analysis["reputation"],
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }

    return {
        "ioc_id": ioc_id,
        "summary": {
            "ioc_value": ioc_value,
            "ioc_type": ioc_type,
            "reputation": analysis["reputation"],
            "score": analysis["score"],
        },
        "analysis": analysis,
    }


@mcp.tool()
def get_threat_context(ioc_id: str) -> dict:
    """Returns threat context for an already analyzed IOC.

    Args:
        ioc_id: The ID returned by a previous analyze_ioc call
    """
    ioc_data = _ioc_store.get(ioc_id)
    if not ioc_data:
        return {"error": f"IOC not found: {ioc_id}. Analyze the IOC first with analyze_ioc."}

    return _build_threat_context(ioc_data)


if __name__ == "__main__":
    mcp.run(transport="stdio")
