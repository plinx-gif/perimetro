# PostgreSQL oficial (fixado por digest) sem o gosu.
# O gosu só serve para baixar de root para "postgres" no arranque; aqui o contentor já
# arranca como utilizador 70, por isso nunca é usado. Retirá-lo elimina um binário Go
# com CVE (CVE-2025-68121, detetada pelo Trivy) e uma via de troca de utilizador.
FROM postgres:16.16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93
RUN rm -f /usr/local/bin/gosu \
    && find / -xdev -perm /6000 -type f -exec chmod a-s {} +
USER 70:70
