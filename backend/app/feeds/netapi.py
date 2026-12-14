"""NetAPI honeypot attackers feed connector — free, no API key required.

NetAPI runs a network of honeypot sensors and publishes the IPv4 addresses that
attacked them in the last 48 hours, with the kind of attack. The CSV export carries a
first and last attack time per address, the attack category and the attack types.
Data under CC BY 4.0: https://netapi.com/compromised-ips/
"""

import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.feeds.base import SHAPE_CURRENT_STATE_LIST, BaseFeed

_CSV_URL = "https://netapi.com/api2/?method=compromised&dataset_type=ip&format=csv"

# Category letters of the export: A malware (an infection attempt or a payload
# server), B password guessing, C exploit, D form spam.
_CATEGORY = {
    "A": ("malware", 85),
    "B": ("bruteforce", 65),
    "C": ("exploit", 75),
    "D": ("spam", 40),
}

# MITRE ATT&CK for the categories that map cleanly.
_MITRE = {
    "A": ["T1105"],   # Ingress Tool Transfer
    "B": ["T1110"],   # Brute Force
    "C": ["T1190"],   # Exploit Public-Facing Application
}


def _parse_time(value: str) -> Optional[datetime]:
    """'2026-12-10T16:04:24Z' -> aware UTC datetime, or None."""
    value = (value or "").strip()
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


class NetAPIAttackersFeed(BaseFeed):
    name = "NetAPI Honeypot Attackers"
    slug = "netapi-attackers"
    feed_type = "csv"
    url = _CSV_URL
    description = "IPs that attacked NetAPI's honeypot sensors in the last 48 hours"
    requires_api_key = False
    # The whole live list is republished every hour, and an address leaves it 48 hours
    # after its last attack, so presence re-asserts liveness. Timestamped per address.
    source_shape = SHAPE_CURRENT_STATE_LIST
    default_sync_frequency = 3600

    async def fetch(self) -> Any:
        response = await self._fetch_url(self.url)
        return response.text

    async def parse(self, raw_data: Any) -> List[Dict[str, Any]]:
        """Parse the NetAPI CSV.
        Columns: ip, first_seen, last_seen, category, top_threat, threats, country,
        asn, as_name, sensors
        """
        iocs = []
        reader = csv.DictReader(io.StringIO(raw_data))
        for row in reader:
            try:
                ip = (row.get("ip") or "").strip()
                if not ip or ip.startswith("#"):
                    continue
                category = (row.get("category") or "").strip().upper()
                kind, threat_score = _CATEGORY.get(category, ("attack", 60))
                top_threat = (row.get("top_threat") or "").strip()
                threats = [t for t in (row.get("threats") or "").split("|") if t]

                tags = ["netapi", "honeypot", kind]
                if top_threat:
                    tags.append(top_threat)

                iocs.append(self._make_ioc(
                    ioc_type="ip",
                    value=ip,
                    tags=tags,
                    threat_score=threat_score,
                    confidence=80,
                    first_seen=_parse_time(row.get("first_seen", "")),
                    last_seen=_parse_time(row.get("last_seen", "")),
                    metadata={
                        "source": "netapi-attackers",
                        "category": category,
                        "top_threat": top_threat,
                        "threats": threats,
                        "country": (row.get("country") or "").strip(),
                        "asn": (row.get("asn") or "").strip(),
                        "as_name": (row.get("as_name") or "").strip(),
                        "sensors": (row.get("sensors") or "").strip(),
                    },
                    mitre_techniques=_MITRE.get(category, []),
                ))
            except (AttributeError, ValueError):
                continue

        return iocs
