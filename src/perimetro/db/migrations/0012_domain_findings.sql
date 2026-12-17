-- 0012: achados de domínio (DNS e email) e subdomain takeover (ADR 0034).
--
-- Até aqui um achado pertencia sempre a um serviço (IP e porta). SPF, DMARC, DNSSEC ou
-- um CNAME pendente são do domínio ou de um nome, não de uma porta. Um achado passa a
-- ser de um serviço OU de um domínio, nunca dos dois; o nome concreto (por exemplo o
-- subdomínio com o CNAME pendente) fica em "hostname".

ALTER TABLE perimetro.findings ALTER COLUMN service_id DROP NOT NULL;
ALTER TABLE perimetro.findings
    ADD COLUMN domain_id uuid,
    ADD COLUMN hostname text CHECK (length(hostname) BETWEEN 1 AND 253),
    ADD CONSTRAINT findings_domain_fk FOREIGN KEY (org_id, domain_id)
        REFERENCES perimetro.domains (org_id, id) ON DELETE CASCADE,
    ADD CONSTRAINT findings_one_subject CHECK ((service_id IS NULL) <> (domain_id IS NULL)),
    ADD CONSTRAINT findings_hostname_only_for_domain CHECK (hostname IS NULL OR domain_id IS NOT NULL);
CREATE INDEX findings_domain ON perimetro.findings (org_id, domain_id) WHERE domain_id IS NOT NULL;

ALTER TABLE perimetro.findings DROP CONSTRAINT findings_source_tool_check;
ALTER TABLE perimetro.findings ADD CONSTRAINT findings_source_tool_check
    CHECK (source_tool IN ('nmap', 'httpx', 'nuclei', 'dns'));
