# Alvo do laboratório (só no modo lab, nunca em produção).
FROM ubuntu:noble@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10003 --no-create-home --shell /usr/sbin/nologin lab
COPY deploy/lab/target.py /opt/lab/target.py
COPY deploy/lab/www /opt/lab/www
# O git não versiona diretórios .git aninhados: o ficheiro vive em www-git/.
COPY deploy/lab/www-git/config /opt/lab/www/.git/config
USER 10003:10003
ENTRYPOINT ["python3", "-I", "/opt/lab/target.py"]
