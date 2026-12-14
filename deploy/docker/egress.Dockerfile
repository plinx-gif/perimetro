# Controlador de egress: Python e o binário nft. Base fixada por digest.
# REGISTRY permite usar um espelho com o mesmo digest (ex.: public.ecr.aws/docker/library/).
ARG REGISTRY=docker.io/library/
FROM ${REGISTRY}ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends nftables python3 python3-venv \
    && rm -rf /var/lib/apt/lists/*
COPY requirements/runtime.lock /tmp/runtime.lock
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi; \
    python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --require-hashes --no-deps -r /tmp/runtime.lock \
    && rm /tmp/runtime.lock
COPY src/perimetro /opt/venv/lib/python3.12/site-packages/perimetro
RUN /opt/venv/bin/python -m compileall -q /opt/venv/lib/python3.12/site-packages/perimetro
# Menor privilégio: o processo Python corre sem capabilities; só o binário nft recebe
# CAP_NET_ADMIN por capability de ficheiro. Sem binários setuid/setgid na imagem, porque
# este serviço não pode usar no-new-privileges (bloquearia a capability do nft).
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin \
    && setcap cap_net_admin+ep /usr/sbin/nft \
    && apt-get purge -y libcap2-bin && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && useradd --uid 10002 --no-create-home --shell /usr/sbin/nologin perimetro-egress
USER 10002:10002
ENTRYPOINT ["/opt/venv/bin/python", "-I", "-m"]
