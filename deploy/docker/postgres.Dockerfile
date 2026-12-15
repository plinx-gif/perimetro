# PostgreSQL oficial (fixado por digest) sem o gosu.
# O gosu só serve para baixar de root para "postgres" no arranque; aqui o contentor já
# arranca como utilizador 70, por isso nunca é usado. Retirá-lo elimina um binário Go
# com CVE (CVE-2025-68121, detetada pelo Trivy) e uma via de troca de utilizador.
FROM postgres:18.6-alpine@sha256:9ba53c7d41ea093baf5c1ba635ba5434c4f979880527d49bb7d9237d3193085b
RUN rm -f /usr/local/bin/gosu \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
USER 70:70
