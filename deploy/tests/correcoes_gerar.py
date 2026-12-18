"""Escreve cada receita de correção (ADR 0046) num ficheiro que o servidor real valida.

    python deploy/tests/correcoes_gerar.py DIR

Caddy: um Caddyfile por receita. nginx e Apache: a receita dentro de um server/VirtualHost
TLS mínimo. Comandos: um script por receita (bash -n). DNS: validado aqui, com o parser
de zonas do dnspython (as marcas <...> passam a um nome qualquer).
"""

from __future__ import annotations

import datetime
import re
import sys
from pathlib import Path

import dns.zone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from perimetro.reports.remediation import all_remedies

HOST = "www.exemplo.pt"
DOMINIO = "exemplo.pt"

NGINX = """events {{}}
pid /tmp/nginx.pid;
http {{
    server {{
        listen 8443 ssl;
        server_name {host};
        ssl_certificate /c/cert.pem;
        ssl_certificate_key /c/key.pem;
{body}
    }}
}}
"""

APACHE = """ServerRoot "/usr/local/apache2"
Listen 8443
LoadModule mpm_event_module modules/mod_mpm_event.so
LoadModule authz_core_module modules/mod_authz_core.so
LoadModule authz_host_module modules/mod_authz_host.so
LoadModule headers_module modules/mod_headers.so
LoadModule alias_module modules/mod_alias.so
LoadModule socache_shmcb_module modules/mod_socache_shmcb.so
LoadModule ssl_module modules/mod_ssl.so
LoadModule unixd_module modules/mod_unixd.so
ServerName localhost
<VirtualHost *:8443>
    ServerName {host}
    SSLEngine on
    SSLCertificateFile /c/cert.pem
    SSLCertificateKeyFile /c/key.pem
{body}
</VirtualHost>
"""


def _cert(out: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    (out / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (out / "key.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (out / "key.pem").chmod(0o644)  # só para o teste: os contentores correm com outro uid


def _indent(text: str) -> str:
    return "\n".join("        " + line for line in text.splitlines())


def main(out: Path) -> int:
    for sub in ("caddy", "nginx", "apache", "comandos"):
        (out / sub).mkdir(parents=True, exist_ok=True)
    _cert(out)
    counts = dict.fromkeys(("caddy", "nginx", "apache", "dns", "comandos"), 0)
    for i, remedy in enumerate(all_remedies(HOST, DOMINIO)):
        for j, recipe in enumerate(remedy.receitas):
            name = f"{i:02d}-{j}"
            if recipe.comando:
                (out / "comandos" / f"{name}.sh").write_text(recipe.texto + "\n")
                counts["comandos"] += 1
            elif recipe.plataforma == "caddy":
                body = recipe.texto
                if not re.search(r"^\S.*\{\s*$", body, re.MULTILINE):
                    body += f"\n{HOST} {{\n\trespond 204\n}}"
                (out / "caddy" / f"{name}.Caddyfile").write_text(
                    "{\n\tauto_https off\n\tadmin off\n}\n" + body + "\n"
                )
                counts["caddy"] += 1
            elif recipe.plataforma == "nginx":
                body = _indent(
                    recipe.texto.replace("/etc/nginx/cdn-permitidos.conf", "/c/cdn.conf")
                )
                (out / "nginx" / f"{name}.conf").write_text(NGINX.format(host=HOST, body=body))
                counts["nginx"] += 1
            elif recipe.plataforma == "apache":
                (out / "apache" / f"{name}.conf").write_text(
                    APACHE.replace("{host}", HOST).replace("{body}", _indent(recipe.texto))
                )
                counts["apache"] += 1
            elif recipe.plataforma == "dns":
                zone = re.sub(r"<[^>]+>", "x", recipe.texto)
                dns.zone.from_text(zone, origin=DOMINIO + ".", check_origin=False)
                counts["dns"] += 1
    (out / "cdn.conf").write_text("allow 192.0.2.0/24;\n")
    print(" ".join(f"{k}={v}" for k, v in counts.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
