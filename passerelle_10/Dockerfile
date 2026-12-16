ARG BUILD_FROM
FROM $BUILD_FROM

RUN apk add --no-cache iptables iproute2 dnsmasq \
    && (apk add --no-cache iptables-legacy || true)

COPY run.sh /
RUN chmod a+x /run.sh

CMD [ "/run.sh" ]
