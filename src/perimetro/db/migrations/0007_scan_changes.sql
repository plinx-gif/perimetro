-- 0007: diferenças entre scans (fase 2, passo 2.1).
--
-- * scan_coverage: que alvos cada ferramenta analisou mesmo (correu e saiu com 0) em
--   cada scan. Só se conclui que um achado foi corrigido para alvos cobertos: um alvo
--   que não respondeu ou um passo que falhou nunca "corrige" nada.
-- * finding_observations: em que scans cada achado foi visto.
-- * finding_events: o que mudou em cada scan (novo, corrigido, reaberto). Só de
--   acréscimo para a aplicação, como a auditoria. Serve a API e, depois, os alertas.

ALTER TABLE perimetro.findings ADD CONSTRAINT findings_org_id_id_key UNIQUE (org_id, id);

CREATE TABLE perimetro.scan_coverage (
    org_id    uuid NOT NULL,
    job_id    uuid NOT NULL,
    tool      text NOT NULL CHECK (tool IN ('nmap', 'httpx', 'nuclei')),
    hostname  text NOT NULL CHECK (length(hostname) BETWEEN 3 AND 253),
    ip        inet NOT NULL,
    PRIMARY KEY (org_id, job_id, tool, hostname, ip),
    FOREIGN KEY (org_id, job_id) REFERENCES perimetro.scan_jobs (org_id, id) ON DELETE CASCADE
);

CREATE TABLE perimetro.finding_observations (
    org_id      uuid NOT NULL,
    job_id      uuid NOT NULL,
    finding_id  uuid NOT NULL,
    PRIMARY KEY (org_id, job_id, finding_id),
    FOREIGN KEY (org_id, job_id) REFERENCES perimetro.scan_jobs (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, finding_id) REFERENCES perimetro.findings (org_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_observations_finding ON perimetro.finding_observations (org_id, finding_id);

CREATE TABLE perimetro.finding_events (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id      uuid NOT NULL,
    job_id      uuid NOT NULL,
    finding_id  uuid NOT NULL,
    kind        text NOT NULL CHECK (kind IN ('novo', 'corrigido', 'reaberto')),
    at          timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, job_id, finding_id),
    FOREIGN KEY (org_id, job_id) REFERENCES perimetro.scan_jobs (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, finding_id) REFERENCES perimetro.findings (org_id, id) ON DELETE CASCADE
);
CREATE INDEX finding_events_job ON perimetro.finding_events (org_id, job_id);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['scan_coverage', 'finding_observations', 'finding_events'] LOOP
        EXECUTE format('ALTER TABLE perimetro.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE perimetro.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON perimetro.%I '
                       'USING (org_id = perimetro.current_org()) '
                       'WITH CHECK (org_id = perimetro.current_org())', t);
        EXECUTE format('GRANT SELECT, INSERT ON perimetro.%I TO perimetro_app', t);
    END LOOP;
END
$$;

-- Ferramenta que produziu o achado: só ela pode concluir que foi corrigido.
ALTER TABLE perimetro.findings
    ADD COLUMN source_tool text NOT NULL DEFAULT 'nuclei'
        CHECK (source_tool IN ('nmap', 'httpx', 'nuclei'));
