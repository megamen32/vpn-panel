FROM rust:1.82.0-alpine3.20 AS autoheal-build
ARG SOURCE_REVISION
ENV CARGO_BUILD_JOBS=2
RUN apk add --no-cache musl-dev
WORKDIR /build/autoheal
COPY shared-autoheal/ ./
RUN test "$(cat .source-revision)" = "$SOURCE_REVISION" && \
    BEZ_SOURCE_COMMIT="$SOURCE_REVISION" cargo build --locked -p bez-plan --profile planner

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
COPY --from=autoheal-build /build/autoheal/target/planner/bez-plan /usr/bin/bez-plan
COPY shared-autoheal/plan-adapter.sh /usr/lib/bez/plan-adapter.sh
COPY build-receipt.json /usr/share/vpn-panel/build-receipt.json
RUN python3 -c "import hashlib,json,pathlib; p=pathlib.Path('/usr/share/vpn-panel/build-receipt.json'); d=json.loads(p.read_text()); d['binarySha256']['bez-plan']=hashlib.sha256(pathlib.Path('/usr/bin/bez-plan').read_bytes()).hexdigest(); d['plannerHelperSha256']=hashlib.sha256(pathlib.Path('/usr/lib/bez/plan-adapter.sh').read_bytes()).hexdigest(); p.write_text(json.dumps(d,sort_keys=True,indent=2)+'\\n')"
RUN python3 -B -c "import sys; sys.path.insert(0, '/usr/lib/bez'); import route_health_core, openai_route"
RUN sed -i 's/+ 10000/+ 40000/g' /usr/bin/configure-runtime-inbounds.sh /usr/bin/healthcheck.sh /usr/bin/validate-singbox-config.sh
RUN chmod 0755 /usr/bin/*.sh /usr/bin/smartdns /usr/bin/smart-edge /usr/bin/route-probe /usr/bin/codex-route-health /usr/bin/bez-plan /usr/bin/sing-box
ENV CLASH_API_ADDRESS=127.0.0.1:19095 ROUTE_HEALTH_CLASH_API=http://127.0.0.1:19095 GOMEMLIMIT=512MiB
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 CMD ["/usr/bin/healthcheck.sh"]
CMD ["/usr/bin/run.sh"]
