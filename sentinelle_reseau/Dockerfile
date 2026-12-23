FROM ghcr.io/home-assistant/base:3.24

ARG BUILD_VERSION
ARG BUILD_ARCH
LABEL io.hass.version="${BUILD_VERSION}" io.hass.type="app" io.hass.arch="${BUILD_ARCH}"

RUN apk add --no-cache python3 tcpdump iproute2
COPY sentinelle.py index.html /app/

ENTRYPOINT ["python3", "-u", "/app/sentinelle.py"]
CMD []
