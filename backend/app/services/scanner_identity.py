"""Who our scanner says it is, so a site owner can allow it: one fixed User-Agent, and the scanner's public addresses when they are configured.

Only `server_public_ips` (set by the operator) is ever shown: addresses detected on this computer's own network cards are never published.
"""
import ipaddress

from app.core.config import settings

USER_AGENT = f"{settings.brand_short}-Scanner/{settings.app_version} (+https://{settings.site_domain}/scanner)"
PAGE_URL = f"https://{settings.site_domain}/scanner"


def public_ips() -> list[str]:
    found = []
    for text in str(settings.server_public_ips or "").replace(";", ",").split(","):
        try:
            address = ipaddress.ip_address(text.strip())
        except ValueError:
            continue
        if address.is_global and str(address) not in found:
            found.append(str(address))
    return found


def allow_advice() -> str:
    """The sentence shown when a firewall blocked us: both the User-Agent and (when configured) the addresses."""
    ips = public_ips()
    addresses = f" and the address{'es' if len(ips) != 1 else ''} {', '.join(ips)}" if ips else ""
    return (f"To let us check it, allow our scanner in your firewall or CDN: the User-Agent “{USER_AGENT}”{addresses}. "
            f"Details: {PAGE_URL}")
