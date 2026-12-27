"""Generate the stream router and the internal HTTP virtual hosts as one Nginx config."""
from settings import domains

HEADER = """worker_processes 2;
pid /tmp/nginx.pid;
error_log stderr crit;
events { worker_connections 2048; }
"""
HTTP = """http {
    map_hash_bucket_size 512;
    server_names_hash_bucket_size 512;
    access_log off;
    server_tokens off;
    client_body_temp_path /tmp/body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fastcgi;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
    client_max_body_size 100m;
    proxy_http_version 1.1;
    proxy_read_timeout 1h;
    proxy_send_timeout 1h;
    proxy_buffering off;
    proxy_request_buffering off;
    proxy_set_header Connection "";
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header Forwarded "";
    proxy_set_header X-Forwarded-Host "";
    proxy_set_header X-Original-URL "";
    proxy_set_header X-Rewrite-URL "";

    # Match the raw request target before Nginx normalizes escaped paths and dot segments.
    map "$request_method:$request_uri" $public_operation {
        default 0;
        ~^GET:/v1/models(?:[?].*)?$ 1;
        ~^POST:/v1/(?:messages(?:/count_tokens)?|chat/completions|responses)(?:[?].*)?$ 1;
    }
    server {
        listen 80 default_server;
        listen [::]:80 default_server;
        server_name _;
        location ~ ^/\\.well-known/acme-challenge/[A-Za-z0-9_-]+$ {
            root /var/www/acme;
            try_files $uri =404;
        }
        location / {
            if ($known_domain = 0) { return 404; }
            return 308 https://$host$request_uri;
        }
    }
"""
API = """            proxy_pass http://127.0.0.1:8317;"""


def routes(cfg):
    names = {name: "cpa" for name in (cfg["PANEL_DOMAIN"], cfg["API_DOMAIN"]) if name}
    if cfg["METRICS_ENABLED"] == "true":
        names[cfg["METRICS_DOMAIN"]] = "metrics"
    if cfg["REMNA_NODE_ENABLED"] == "true":
        names[cfg["REMNA_NODE_DOMAIN"]] = "xray"
    return names


def stream(names):
    result = """stream {
    map_hash_bucket_size 512;
    map $ssl_preread_server_name $backend {
        default unix:/run/proxy/reject.sock;
"""
    for name, role in names.items():
        directory = "xray" if role == "xray" else "proxy"
        result += f"        {name} unix:/run/{directory}/{role}.sock;\n"
    return result + """    }
    server {
        listen 443;
        listen [::]:443;
        ssl_preread on;
        proxy_protocol on;
        proxy_connect_timeout 5s;
        proxy_timeout 1h;
        proxy_pass $backend;
    }
}
"""


def acl(allowed):
    return "".join(f"            allow {net};\n" for net in allowed.split(",")) + "            deny all;\n"


def locations(cfg, domain, role):
    if role == "xray":
        return """        location = / { default_type text/html; return 200 '<!doctype html><title>Welcome</title>'; }
        location / { return 404; }
"""
    if role == "metrics":
        return """        location = /metrics {
            if ($request_method != GET) { return 404; }
            if ($request_uri != /metrics) { return 404; }
""" + acl(cfg["METRICS_ALLOW"]) + """            proxy_pass_request_headers off;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_pass http://127.0.0.1:9100/metrics;
        }
        location / { return 404; }
"""
    if domain != cfg["PANEL_DOMAIN"]:
        return """        location / {
            if ($public_operation = 0) { return 404; }
""" + API + """
        }
"""
    shared = domain == cfg["API_DOMAIN"]
    result = "        location / {\n"
    if shared:
        result += """            error_page 418 = @public_api;
            if ($public_operation) { return 418; }
"""
    result += acl(cfg["PANEL_ALLOW"]) + """            proxy_pass http://127.0.0.1:18317;
        }
"""
    if shared:
        result += "        location @public_api {\n" + API + "\n        }\n"
    return result


def nginx(cfg, bootstrap=False):
    if cfg["DEPLOY_MODE"] != "host" or not domains(cfg):
        return ""
    names = routes(cfg)
    result = HEADER + ("" if bootstrap else stream(names)) + HTTP
    result += "    map $host $known_domain {\n        default 0;\n"
    result += "".join(f"        {name} 1;\n" for name in names) + "    }\n"
    if not bootstrap:
        for name, role in names.items():
            sock = "stub/stub" if role == "xray" else "proxy/" + role
            escaped = name.replace(".", r"\.")
            result += f"""
    server {{
        listen unix:/run/{sock}.sock ssl proxy_protocol;
        set_real_ip_from unix:;
        real_ip_header proxy_protocol;
        server_name {name};
        http2 on;
        ssl_certificate /etc/cvps/{name}.crt;
        ssl_certificate_key /etc/cvps/{name}.key;
        if ($ssl_server_name != {name}) {{ return 421; }}
        if ($host != {name}) {{ return 421; }}
        if ($http_host !~* ^{escaped}(:443)?$) {{ return 421; }}
        if ($request !~ "^[A-Z]+ /") {{ return 400; }}
"""
            result += locations(cfg, name, role) + "    }\n"
    return result + "}\n"
