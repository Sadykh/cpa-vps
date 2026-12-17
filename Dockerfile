FROM python:3.14.7-slim AS runtime
ARG ROLE
COPY --chmod=0444 checks.py /opt/checks.py
COPY --chmod=0555 build/${ROLE}/app /opt/app
USER 10001:10001
ENTRYPOINT ["/bin/sh", "-c", "umask 077; exec /opt/app \"$@\"", "app"]

FROM runtime AS management
COPY --chmod=0444 build/management/management.html /srv/management.html
COPY --chmod=0444 management.Caddyfile /opt/management.Caddyfile
RUN HOME=/tmp /opt/app validate --config /opt/management.Caddyfile --adapter caddyfile
CMD ["run", "--config", "/opt/management.Caddyfile", "--adapter", "caddyfile"]

# Default target for all the other services.
FROM runtime AS service
