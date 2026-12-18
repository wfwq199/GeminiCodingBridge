"""Render an optional nginx route for the cloud controller."""
from pathlib import Path

from deploy.public.render import once

BASE = Path(__file__).resolve().parents[1] / "public/nginx.conf"


def nginx(text):
    baseline = BASE.read_text()
    buffers = "proxy_buffer_size 64k;\nproxy_buffers 8 32k;\nproxy_busy_buffers_size 128k;\n"
    server_buffers = "".join("        " + line for line in buffers.splitlines(keepends=True))
    http_buffers = "".join("    " + line for line in buffers.splitlines(keepends=True))
    # Allow both server-level and HTTP-level buffer directives.
    field_baseline = once(once(baseline, server_buffers, ""), "http {\n", "http {\n" + http_buffers)
    if text not in (baseline, field_baseline):
        raise ValueError("Installed nginx configuration differs from the accepted template. Reconcile before switching.")
    text = once(text, "        default 0;", """        default 0;
        "~^/files/[0-9a-f]{32}\\.[0-2]\\.[0-9]{1,12}\\.[0-9a-f]{64}(?:\\?.*)?$" 1;""")
    return once(text, "        location = /mcp", """        location ^~ /files/ {
            error_log /dev/null crit;
            if ($request_method !~ ^(GET|HEAD)$) { return 405; }
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header Authorization $http_authorization;
            proxy_set_header Range $http_range;
            proxy_set_header If-Range $http_if_range;
            add_header Cache-Control "private, no-store" always;
            # The raw-path allowlist requires a canonical signed path. Ignore browser-added parameters.
            proxy_pass http://127.0.0.1:8765$uri;
        }
        location = /mcp""")
