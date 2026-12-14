# Resolver fixado da zona de scan. Base fixada por digest.
# REGISTRY permite usar um espelho com o mesmo digest (ex.: public.ecr.aws/docker/library/).
ARG REGISTRY=docker.io/library/
FROM ${REGISTRY}ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update \
    && apt-get install -y --no-install-recommends unbound dns-root-data \
    && rm -rf /var/lib/apt/lists/*
COPY deploy/unbound/unbound.conf /etc/unbound/unbound.conf
RUN unbound-checkconf /etc/unbound/unbound.conf
USER unbound
ENTRYPOINT ["unbound", "-d", "-c", "/etc/unbound/unbound.conf"]
