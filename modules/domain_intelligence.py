
import socket
from datetime import datetime, timezone


def analyze_domain(domain: str) -> dict:
    """
    Performs a basic DNS lookup for a domain.
    Returns resolved IP addresses and analysis metadata.
    """

    domain = domain.strip().lower()

    if not domain:
        return {
            "success": False,
            "error": "Domain cannot be empty."
        }

    try:
        results = socket.getaddrinfo(
            domain,
            None,
            proto=socket.IPPROTO_TCP
        )

        ip_addresses = sorted({
            result[4][0]
            for result in results
        })

        return {
            "success": True,
            "domain": domain,
            "ip_addresses": ip_addresses,
            "ip_count": len(ip_addresses),
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "source": "System DNS resolver"
        }

    except socket.gaierror:
        return {
            "success": False,
            "domain": domain,
            "error": "DNS resolution failed.",
            "analyzed_at": datetime.now(timezone.utc).isoformat()
        }
