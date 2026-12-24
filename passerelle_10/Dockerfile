ARG BUILD_FROM=ghcr.io/home-assistant/base:3.24
FROM $BUILD_FROM

RUN apk add --no-cache iptables iproute2 dnsmasq busybox-extras chrony \
    && (apk add --no-cache iptables-legacy || true)

COPY run.sh /
RUN chmod a+x /run.sh

CMD [ "/run.sh" ]
