import ipaddress
import httpx

from datetime import datetime, timezone

from modules.ip_threat_intelligence import analyze_ip_threat
from modules import config


def analyze_ip(ip_address: str) -> dict:
    """
    Analysoi IP-osoitteen perustiedot.
    """

    ip_address = ip_address.strip()

    try:
        address = ipaddress.ip_address(ip_address)

    except ValueError:
        return {
            "success": False,
            "error": "Invalid IP address."
        }

    return {
        "success": True,
        "ip_address": str(address),
        "version": address.version,
        "is_private": address.is_private,
        "is_global": address.is_global,
        "is_loopback": address.is_loopback,
        "is_multicast": address.is_multicast,
        "is_reserved": address.is_reserved,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "source": "Python ipaddress library"
    }


def analyze_ip_network(ip_address: str) -> dict:
    """
    Retrieves public IP network registration information
    through RDAP.
    """

    try:
        address = ipaddress.ip_address(ip_address.strip())

    except ValueError:
        return {
            "success": False,
            "error": "Invalid IP address."
        }

    if not address.is_global:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Network lookup is only available for global IP addresses."
        }

    url = f"https://rdap.org/ip/{address}"

    try:
        response = httpx.get(
            url,
            headers={"Accept": "application/rdap+json"},
            timeout=config.RDAP_REQUEST_TIMEOUT,
            follow_redirects=True
        )

        response.raise_for_status()
        data = response.json()

        return {
            "success": True,
            "ip_address": str(address),
            "network_name": data.get("name"),
            "network_handle": data.get("handle"),
            "start_address": data.get("startAddress"),
            "end_address": data.get("endAddress"),
            "country": data.get("country"),
            "network_type": data.get("type"),
            "status": data.get("status", []),
            "source": "RDAP",
            "analyzed_at": datetime.now(timezone.utc).isoformat()
        }

    except httpx.TimeoutException:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "RDAP request timed out."
        }

    except httpx.HTTPStatusError as error:
        return {
            "success": False,
            "ip_address": str(address),
            "error": f"RDAP server returned HTTP {error.response.status_code}."
        }

    except httpx.RequestError:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Could not connect to RDAP service."
        }

    except ValueError:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Invalid RDAP response."
        }


def analyze_asn(ip_address: str) -> dict:
    """
    Retrieves ASN and routing information
    through the RIPEstat Data API.
    """

    try:
        address = ipaddress.ip_address(ip_address.strip())

    except ValueError:
        return {
            "success": False,
            "error": "Invalid IP address."
        }

    if not address.is_global:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "ASN lookup requires a global IP address."
        }

    try:
        # Haetaan IP-osoitteen reititystiedot
        response = httpx.get(
            "https://stat.ripe.net/data/network-info/data.json",
            params={"resource": str(address)},
            timeout=config.EXTERNAL_REQUEST_TIMEOUT
        )

        response.raise_for_status()
        network_data = response.json()

        if network_data.get("status") != "ok":
            return {
                "success": False,
                "ip_address": str(address),
                "error": "RIPEstat could not retrieve network information."
            }

        data = network_data.get("data", {})
        asn_numbers = data.get("asns", [])

        asn_details = []

        # Haetaan jokaisen ASN:n organisaatiotiedot
        for asn in asn_numbers:
            asn_response = httpx.get(
                "https://stat.ripe.net/data/as-overview/data.json",
                params={"resource": f"AS{asn}"},
                timeout=config.EXTERNAL_REQUEST_TIMEOUT
            )

            asn_response.raise_for_status()
            asn_data = asn_response.json().get("data", {})

            asn_details.append({
                "asn": f"AS{asn}",
                "holder": asn_data.get("holder"),
                "announced": asn_data.get("announced")
            })

        return {
            "success": True,
            "ip_address": str(address),
            "prefix": data.get("prefix"),
            "asns": asn_details,
            "source": "RIPEstat Data API",
            "analyzed_at": datetime.now(timezone.utc).isoformat()
        }

    except httpx.TimeoutException:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "RIPEstat request timed out."
        }

    except httpx.HTTPStatusError as error:
        return {
            "success": False,
            "ip_address": str(address),
            "error": f"RIPEstat returned HTTP {error.response.status_code}."
        }

    except httpx.RequestError:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Could not connect to RIPEstat."
        }

    except ValueError:
        return {
            "success": False,
            "ip_address": str(address),
            "error": "Invalid RIPEstat response."
        }


def analyze_ip_full(ip_address: str) -> dict:
    """
    Runs a complete IP intelligence analysis.
    Combines IP, RDAP and ASN information.
    """

    basic_analysis = analyze_ip(ip_address)

    if not basic_analysis["success"]:
        return basic_analysis

    network_analysis = analyze_ip_network(ip_address)
    asn_analysis = analyze_asn(ip_address)
    threat_analysis = analyze_ip_threat(ip_address)

    return {
        "success": True,
        "ip_address": basic_analysis["ip_address"],
        "basic_analysis": basic_analysis,
        "network_analysis": network_analysis,
        "asn_analysis": asn_analysis,
        "threat_analysis": threat_analysis,
        "analyzed_at": datetime.now(timezone.utc).isoformat()
    }