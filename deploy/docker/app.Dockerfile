# Imagem da aplicação Python (workers e, na fase 1d, API e orquestrador).
# O papel é escolhido pelo comando no Compose. Base fixada por digest.
# REGISTRY permite usar um espelho com o mesmo digest (ex.: public.ecr.aws/docker/library/).
ARG REGISTRY=docker.io/library/
FROM ${REGISTRY}python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

COPY requirements/runtime.lock /tmp/runtime.lock
# proxy_ca (opcional): CA de um proxy TLS corporativo, só durante a instalação.
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi; \
    python -m pip install --require-hashes --no-deps -r /tmp/runtime.lock && rm /tmp/runtime.lock
# Código copiado diretamente para site-packages (sem backend de build nem rede), só
# leitura para o utilizador do serviço.
COPY src/perimetro /usr/local/lib/python3.13/site-packages/perimetro
RUN python -m compileall -q /usr/local/lib/python3.13/site-packages/perimetro \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin perimetro

USER 10001:10001
ENTRYPOINT ["python", "-I", "-m"]
