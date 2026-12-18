"""Render an optional nginx route for the cloud controller."""

from deploy.public.render import once


def nginx(config, chunk_bytes):
    if chunk_bytes <= 0:
        raise ValueError("Expected positive byte limit")
    route = r'        "~^/upload/[0-9a-f]{32}\.[0-9a-f]{64}/(?:status|manifest|upload\.js|sha256\.js|upload\.css|chunk/[0-9]{1,3}/[0-9]{1,12})?(?:\?.*)?$" 1;'
    config = once(config, "        default 0;", "        default 0;\n" + route)
    return once(
        config,
        "        location = /mcp",
        """        location ^~ /upload/ {
            error_log /dev/null crit;
            client_max_body_size CHUNK;
            client_body_timeout 180s;
            proxy_read_timeout 190s;
            proxy_request_buffering off;
            proxy_set_header Connection "";
            proxy_set_header Host $host;
            proxy_set_header Content-Type $content_type;
            proxy_set_header Content-Length $content_length;
            proxy_set_header X-Chunk-SHA256 $http_x_chunk_sha256;
            proxy_set_header Origin $http_origin;
            proxy_pass http://127.0.0.1:8765;
        }
        location = /mcp""".replace("CHUNK", str(max(65536, chunk_bytes))),
    )
