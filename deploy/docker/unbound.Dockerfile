# Resolver fixado da zona de scan. Base fixada por digest.
FROM ubuntu:noble@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
    && apt-get install -y --no-install-recommends unbound dns-root-data \
    && rm -rf /var/lib/apt/lists/*
COPY deploy/unbound/unbound.conf /etc/unbound/unbound.conf
RUN unbound-checkconf /etc/unbound/unbound.conf
USER unbound
ENTRYPOINT ["unbound", "-d", "-c", "/etc/unbound/unbound.conf"]
