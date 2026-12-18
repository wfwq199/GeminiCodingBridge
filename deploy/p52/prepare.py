"""Render an optional nginx route for the cloud controller."""
import re

from deploy.public.render import once

DOMAIN = "preview.example.net"


def nginx(text, domain=DOMAIN):
    if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z0-9-]+", domain):
        raise ValueError("Expected a DNS suffix")
    if "proxy_pass http://127.0.0.1:8765$uri;" not in text or "/.gcb-open/" in text:
        raise ValueError("Expected the accepted mobile-compatible P5.1 nginx config")
    # Preserve the control/original download server verbatim. No inherited control headers.
    insert = r'''
    map $http_cookie $preview_cookie {
        default "";
        "~(?:^|;\s*)__Host-gcb-preview=([0-9]{1,12}\.[a-f0-9]{64})(?:;|$)" "__Host-gcb-preview=$1";
    }
    server {
        listen 127.0.0.1:9181;
        server_name "~^p-[0-9a-f]{32}\.DOMAIN$";
        error_log /dev/null crit;
        access_log off;
        if ($http_x_forwarded_proto != https) { return 403; }
        location / {
            # /.gcb-open/ and application paths both retain the original query.
            proxy_http_version 1.1;
            proxy_pass http://127.0.0.1:8765;
            proxy_pass_request_headers off;
            proxy_pass_request_body off;
            proxy_set_header Connection "";
            proxy_set_header Content-Length "";
            proxy_set_header Host $host;
            proxy_set_header Cookie $preview_cookie;
            proxy_set_header Accept $http_accept;
            proxy_set_header Range $http_range;
            proxy_set_header If-Range $http_if_range;
            proxy_set_header Service-Worker $http_service_worker;
            proxy_set_header Sec-Fetch-Mode $http_sec_fetch_mode;
            proxy_set_header Sec-Fetch-Dest $http_sec_fetch_dest;
            proxy_buffering off;
            proxy_redirect off;
            proxy_hide_header Cache-Control;
            add_header Cache-Control "private, no-store" always;
        }
    }
'''.replace("DOMAIN", re.escape(domain))
    return once(text, "    map $request_uri", insert + "    map $request_uri")
