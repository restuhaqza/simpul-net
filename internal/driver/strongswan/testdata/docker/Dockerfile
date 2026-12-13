# A strongSwan peer for the opt-in driver integration test.
#
# The default image uses strongSwan's kernel-netlink backend, so the host
# kernel must support ESP (the esp4 module or ESP built in). On a host without
# kernel ESP, build with STRONGSWAN_CONF=strongswan-libipsec.conf and pass
# SIMPUL_DOCKER_IPSEC=libipsec to the test. That variant uses userland IPsec
# and needs /dev/net/tun; it is for testing only, never production.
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

ARG STRONGSWAN_CONF=strongswan.conf
COPY ${STRONGSWAN_CONF} /etc/strongswan.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
