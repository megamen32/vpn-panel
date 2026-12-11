FROM alpine:3.22
ARG SOURCE_REVISION
ARG SOURCE_TREE
ARG SOURCE_VERSION
LABEL org.opencontainers.image.source="https://github.com/megamen32/vpn-panel" \
      org.opencontainers.image.revision="$SOURCE_REVISION" \
      org.opencontainers.image.version="$SOURCE_VERSION" \
      io.bezrabotnyi.source-tree="$SOURCE_TREE"
RUN apk add --no-cache bash curl jq iproute2 nftables netcat-openbsd ca-certificates gcompat python3
COPY rootfs/ /
COPY bin/ /usr/bin/
COPY build-receipt.json /usr/share/vpn-panel/build-receipt.json
RUN python3 -B -c "import sys; sys.path.insert(0, '/usr/lib/bez'); import route_health_core, openai_route"
RUN sed -i 's/+ 10000/+ 40000/g' /usr/bin/configure-runtime-inbounds.sh /usr/bin/healthcheck.sh /usr/bin/validate-singbox-config.sh
RUN chmod 0755 /usr/bin/*.sh /usr/bin/smartdns /usr/bin/smart-edge /usr/bin/route-probe /usr/bin/sing-box
ENV CLASH_API_ADDRESS=127.0.0.1:19095 ROUTE_HEALTH_CLASH_API=http://127.0.0.1:19095 GOMEMLIMIT=512MiB
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 CMD ["/usr/bin/healthcheck.sh"]
CMD ["/usr/bin/run.sh"]
