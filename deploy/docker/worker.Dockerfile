# Imagem dos workers da zona de scan: Python, nmap, httpx e nuclei com templates fixos.
# Todas as origens fixadas: imagens por digest e templates por commit verificado.

# Binários oficiais da ProjectDiscovery (imagens publicadas pelo projeto).
FROM projectdiscovery/httpx:v1.13.1@sha256:2dece1996bc88c191c0ec179c9fb4c8d04e3df5abb69584ee13a907ff0200360 AS httpx
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei

# Templates nuclei de uma tag fixa; a build falha se o commit não for o esperado ou se o
# conteúdo mudar: SHA-256 da lista ordenada de (sha256, caminho) de todos os ficheiros,
# calculado depois de tirar .git e .github (ADR 0048). Uma tag reescrita, um commit SHA-1
# forjado ou um espelho adulterado param a build.
FROM ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS templates
ARG NUCLEI_TEMPLATES_VERSION=v10.5.3
ARG NUCLEI_TEMPLATES_COMMIT=06e2a782a9a17331248f1d5b970e155b825213df
ARG NUCLEI_TEMPLATES_SHA256=7e52307aa082512134f1ae15f889b11b34e71962f5b97f14dc72c46522591202
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export GIT_SSL_CAINFO=/run/secrets/proxy_ca; fi; \
    git clone -q --depth 1 --branch "$NUCLEI_TEMPLATES_VERSION" \
        https://github.com/projectdiscovery/nuclei-templates /templates \
    && test "$(git -C /templates rev-parse HEAD)" = "$NUCLEI_TEMPLATES_COMMIT" \
    && rm -rf /templates/.git /templates/.github
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
WORKDIR /templates
RUN got="$(find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1)" \
    && if [ "$got" != "$NUCLEI_TEMPLATES_SHA256" ]; then \
         echo "templates nuclei com conteúdo inesperado: $got" >&2; exit 1; fi

FROM ubuntu:noble@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH=/opt/venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# musl: o httpx oficial é um binário musl dinâmico.
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv nmap musl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY requirements/runtime.lock /tmp/runtime.lock
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi; \
    python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --require-hashes --no-deps -r /tmp/runtime.lock \
    && /opt/venv/bin/pip uninstall -y -q pip \
    && rm -f /usr/share/python-wheels/pip-*.whl \
    && rm /tmp/runtime.lock

COPY --from=httpx /usr/local/bin/httpx /opt/perimetro/bin/httpx
COPY --from=nuclei /usr/local/bin/nuclei /opt/perimetro/bin/nuclei
COPY --from=templates /templates /opt/perimetro/nuclei-templates/v10.5.3
COPY src/perimetro /opt/venv/lib/python3.12/site-packages/perimetro
# jsscan (ADR 0035): lançador fixo; o runner só executa nomes de /opt/perimetro/bin.
RUN ln -s /usr/bin/nmap /opt/perimetro/bin/nmap \
    && printf '#!/bin/sh\nexec /opt/venv/bin/python -I -m perimetro.scanners.jsscan "$@"\n' \
       > /opt/perimetro/bin/jsscan \
    && chmod 0755 /opt/perimetro/bin/jsscan \
    && /opt/venv/bin/python -m compileall -q /opt/venv/lib/python3.12/site-packages/perimetro \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} + \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin perimetro \
    && /opt/perimetro/bin/httpx -version >/dev/null 2>&1 \
    && /opt/perimetro/bin/nuclei -version >/dev/null 2>&1 \
    && nmap --version >/dev/null \
    && /opt/perimetro/bin/jsscan --help >/dev/null

USER 10001:10001
ENTRYPOINT ["/opt/venv/bin/python", "-I", "-m"]
