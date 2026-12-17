FROM python:3.14.7-slim
ARG ROLE
COPY --chmod=0444 checks.py /opt/checks.py
COPY --chmod=0555 build/${ROLE}/app /opt/app
USER 10001:10001
ENTRYPOINT ["/bin/sh", "-c", "umask 077; exec /opt/app \"$@\"", "app"]
