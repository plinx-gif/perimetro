# Browser do laboratório (Chromium do Playwright), só para o teste de XSS armazenado e
# dos fluxos de sessão (deploy/tests/browser_e2e.py). Nunca em produção.
FROM mcr.microsoft.com/playwright/python:v1.66.0-noble@sha256:3bf4f79ee1a783259b966e0b6f5ec2275c50090afdcb08b12bb4cc03d53396d0
ENV PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements/browser.lock /tmp/browser.lock
# A imagem base traz os browsers (versão igual à do pacote) mas não o pacote Python.
RUN --mount=type=secret,id=proxy_ca,required=false \
    if [ -s /run/secrets/proxy_ca ]; then export PIP_CERT=/run/secrets/proxy_ca; fi; \
    python3 -m pip install --break-system-packages --require-hashes --no-deps -r /tmp/browser.lock \
    && rm /tmp/browser.lock
USER pwuser
ENTRYPOINT ["python3", "-I"]
