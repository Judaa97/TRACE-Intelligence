import httpx
from datetime import datetime, timezone

from modules.input_classifier import classify_input
from modules import config


def analyze_rdap(domain: str) -> dict:
    """
    Retrieves publicly available domain registration
    information through RDAP.
    """

    domain = domain.strip().lower()

    # Tarkistetaan, että syöte on verkkotunnus
    classification = classify_input(domain)

    if classification["type"] != "domain":
        return {
            "success": False,
            "error": "Invalid domain name."
        }

    url = f"https://rdap.org/domain/{domain}"

    try:
        response = httpx.get(
            url,
            headers={"Accept": "application/rdap+json"},
            timeout=config.RDAP_REQUEST_TIMEOUT,
            follow_redirects=True
        )

        if response.status_code == 404:
            return {
                "success": False,
                "domain": domain,
                "error": "Domain registration record not found."
            }

        response.raise_for_status()
        data = response.json()

        # Rekisteröintitapahtumat
        events = {}

        for event in data.get("events", []):
            action = event.get("eventAction")
            date = event.get("eventDate")

            if action and date:
                events[action] = date

        # Rekisterinpitäjä
        registrar = None

        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                registrar = entity.get("handle")
                break

        # Nimipalvelimet
        nameservers = [
            server.get("ldhName")
            for server in data.get("nameservers", [])
            if server.get("ldhName")
        ]

        return {
            "success": True,
            "domain": domain,
            "registrar": registrar,
            "status": data.get("status", []),
            "events": events,
            "nameservers": nameservers,
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
            "source": "RDAP"
        }

    except httpx.TimeoutException:
        return {
            "success": False,
            "domain": domain,
            "error": "RDAP request timed out."
        }

    except httpx.HTTPStatusError as error:
        return {
            "success": False,
            "domain": domain,
            "error": f"RDAP server returned HTTP {error.response.status_code}."
        }

    except httpx.RequestError:
        return {
            "success": False,
            "domain": domain,
            "error": "Could not connect to RDAP service."
        }

    except ValueError:
        return {
            "success": False,
            "domain": domain,
            "error": "Invalid RDAP response"
        }