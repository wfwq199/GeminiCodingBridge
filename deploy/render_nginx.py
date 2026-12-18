"""Render the loopback proxy from the Linux controller config. Writes only to stdout."""
import argparse
from pathlib import Path
from urllib.parse import urlsplit

from deploy.p51 import prepare as downloads
from deploy.p52 import prepare as previews
from deploy.p53 import prepare as uploads
from deploy.public import realm
from gcb.config import DNS_NAME, Settings


def render(settings):
    from gcb import capacity

    resource = urlsplit(settings.resource_url)
    issuer = urlsplit(settings.issuer_url)
    if (settings.tool_profile != "linux_development" or resource.scheme != "https"
            or not DNS_NAME.fullmatch(resource.netloc) or resource.netloc != issuer.netloc
            or settings.bind_port != 8765 or urlsplit(settings.introspection_url).port != 9180):
        raise ValueError("Expected the shared HTTPS development layout on ports 8765 and 9180")
    # Settings validates the shared issuer path and its matching loopback backchannel.
    text = downloads.BASE.read_text()
    if settings.delivery:
        text = downloads.nginx(text)
    # The first allowlist alternative follows "(?:" instead of a literal slash.
    text = text.replace("realms/" + realm.NAME, issuer.path.lstrip("/")).replace(realm.HOST, resource.netloc)
    if settings.delivery:
        if settings.delivery.preview_domain:
            text = previews.nginx(text, settings.delivery.preview_domain)
        if capacity.ENABLED:
            text = uploads.nginx(text, capacity.CHUNK)
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        settings = Settings.load(args.config)
        output = render(settings)
    except (ValueError, OSError, TypeError):
        parser.exit(2, "Check the Linux development TOML, shared HTTPS host, ports and capacity settings.\n")
    print(output, end="")


if __name__ == "__main__":
    main()
