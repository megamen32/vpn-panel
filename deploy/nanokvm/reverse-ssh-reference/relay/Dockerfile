# Official Debian library linux/amd64 manifest, resolved/hashed 2026-12-31.
FROM --platform=linux/amd64 debian:bookworm-slim@sha256:89752e4ca018819124905ecbc6990f385c0e2aab3b7cf7ccb104d7ad3fc5ab5b
# Immutable official snapshot plus exact signed InRelease hashes, so neither
# a moving package index nor an unauthenticated mirror can select dependencies.
# HTTP transport here permits bootstrap without assuming built-in CA bundles;
# apt still checks Debian signatures AND we check the exact Release digests.
# Debian package may generate build-local host keys; remove in the SAME layer,
# never copy them to output or use them at runtime. Runtime mounts required.
RUN set -eu; \
    printf '%s\n' 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] http://snapshot.debian.org/archive/debian/20261230T000000Z/ bookworm main' 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] http://snapshot.debian.org/archive/debian-security/20261230T000000Z/ bookworm-security main' > /tmp/relay-sources.list; \
    rm -rf /var/lib/apt/lists/*; \
    apt-get -o Dir::Etc::sourcelist=/tmp/relay-sources.list -o Dir::Etc::sourceparts=- update; \
    set -- /var/lib/apt/lists/*_dists_bookworm_InRelease; test "$#" = 1; printf '%s  %s\n' 77737fa4b34f2693e982cc9ee35736816c35a7778fc2d326cc1bbf5b301fe1aa "$1" | sha256sum -c -; \
    set -- /var/lib/apt/lists/*_dists_bookworm-security_InRelease; test "$#" = 1; printf '%s  %s\n' c56602aad8083b9e39f59ca67a9dd6ca7cf11f06509a9526c35c3b3faeb30aa2 "$1" | sha256sum -c -; \
    printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d; chmod 0755 /usr/sbin/policy-rc.d; \
    DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends -o Dir::Etc::sourcelist=/tmp/relay-sources.list -o Dir::Etc::sourceparts=- install openssh-server python3; \
    rm -f /etc/ssh/ssh_host_* /usr/sbin/policy-rc.d /tmp/relay-sources.list; \
    rm -rf /var/lib/apt/lists/*; apt-get clean; mkdir -p /run/sshd /opt/relay; \
    chmod 0755 /run/sshd /opt/relay; test -x /usr/sbin/sshd; test -x /bin/false; getent passwd sshd >/dev/null
COPY render.py entrypoint.py /opt/relay/
RUN chmod 0644 /opt/relay/render.py /opt/relay/entrypoint.py
ENV PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["/usr/bin/python3","-B","/opt/relay/entrypoint.py"]
