# A strongSwan peer for the opt-in driver integration test.
#
# The orb and CI kernels this test runs on may not build ESP into the kernel
# (CONFIG_INET_ESP=n), so the peer uses strongSwan's userland IPsec backend
# (kernel-libipsec). It still runs a real charon: IKE, ESP, rekeying, and
# swanctl all behave as on a gateway, only the packet encryption happens in
# user space. That backend requires the kernel-netlink plugin for routing, so
# both plugins are loaded; kernel-libipsec must come first to own the IPsec
# backend.
FROM debian:trixie

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        strongswan \
        strongswan-swanctl \
        libcharon-extra-plugins \
        libstrongswan-standard-plugins \
        iproute2 \
        iputils-ping \
        procps \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY strongswan.conf /etc/strongswan.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
