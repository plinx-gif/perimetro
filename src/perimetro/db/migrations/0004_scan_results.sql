-- 0004: suporte ao processador de resultados (fase 1d).
--
-- * scan_jobs.manifest_token: o plano assinado tal como foi enviado. O processador
--   volta a verificar a assinatura e valida cada resultado contra ele.
-- * scan_steps: um registo por (scan, ferramenta). UNIQUE impede que o mesmo passo
--   seja processado duas vezes (resultado repetido ou forjado).
-- * perimetro.scan_job_org(job): a fila de resultados só traz o job_id; a organização
--   vem SEMPRE da BD, nunca do worker. A função devolve só o org_id de um scan ainda
--   ativo (queued/running) e nada mais.

ALTER TABLE perimetro.scan_jobs
    ADD COLUMN manifest_token text CHECK (length(manifest_token) <= 65536),
    ADD CONSTRAINT scan_jobs_org_id_id_key UNIQUE (org_id, id);

CREATE TABLE perimetro.scan_steps (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id       uuid NOT NULL,
    job_id       uuid NOT NULL,
    tool         text NOT NULL CHECK (tool IN ('nmap', 'httpx', 'nuclei')),
    status       text NOT NULL CHECK (status IN ('ok', 'falhou', 'rejeitado')),
    reason       text NOT NULL DEFAULT '' CHECK (length(reason) <= 200),
    received_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, job_id, tool),
    FOREIGN KEY (org_id, job_id) REFERENCES perimetro.scan_jobs (org_id, id) ON DELETE CASCADE
);

ALTER TABLE perimetro.scan_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE perimetro.scan_steps FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON perimetro.scan_steps
    USING (org_id = perimetro.current_org()) WITH CHECK (org_id = perimetro.current_org());
GRANT SELECT, INSERT ON perimetro.scan_steps TO perimetro_app;

-- Leitura estreita para a função abaixo (o dono está sujeito à RLS forçada).
CREATE POLICY owner_job_lookup ON perimetro.scan_jobs FOR SELECT TO perimetro_owner
    USING (status IN ('queued', 'running'));

CREATE FUNCTION perimetro.scan_job_org(p_job uuid) RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT org_id FROM perimetro.scan_jobs
    WHERE id = p_job AND status IN ('queued', 'running')
$$;
REVOKE ALL ON FUNCTION perimetro.scan_job_org(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.scan_job_org(uuid) TO perimetro_app;
