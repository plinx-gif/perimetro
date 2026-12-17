-- 0011: KEV e EPSS em produção, cruzamento por produto e alertas sem scan (ADR 0033).
--
-- Os feeds são dados globais (iguais para todos os tenants) e ficam num esquema próprio,
-- fora do esquema dos tenants. Só o papel perimetro_intel os escreve; a aplicação lê.
-- Uma API ou um processador comprometidos não conseguem envenenar as prioridades de
-- todos os clientes, porque não têm escrita sobre os feeds.

CREATE SCHEMA perimetro_intel;
REVOKE ALL ON SCHEMA perimetro_intel FROM PUBLIC;

CREATE TABLE perimetro_intel.feeds (
    feed        text PRIMARY KEY CHECK (feed IN ('kev', 'epss')),
    version     text NOT NULL CHECK (length(version) BETWEEN 1 AND 32),
    entries     integer NOT NULL CHECK (entries > 0),
    sha256      text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    source      text NOT NULL CHECK (length(source) <= 512),
    fetched_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE perimetro_intel.kev (
    cve         text PRIMARY KEY CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    vendor      text NOT NULL DEFAULT '' CHECK (length(vendor) <= 128),
    product     text NOT NULL DEFAULT '' CHECK (length(product) <= 128),
    date_added  date NOT NULL,
    ransomware  boolean NOT NULL DEFAULT false
);

CREATE TABLE perimetro_intel.epss (
    cve         text PRIMARY KEY CHECK (cve ~ '^CVE-[0-9]{4}-[0-9]{4,7}$'),
    score       numeric(6, 5) NOT NULL CHECK (score BETWEEN 0 AND 1),
    score_date  date NOT NULL
);

GRANT USAGE ON SCHEMA perimetro_intel TO perimetro_app, perimetro_intel;
GRANT SELECT ON ALL TABLES IN SCHEMA perimetro_intel TO perimetro_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA perimetro_intel TO perimetro_intel;

-- Achados que passaram a P1 por causa de uma atualização do KEV, sem scan novo. O
-- alerta dessa atualização lista-os.
CREATE TABLE perimetro.intel_events (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id       uuid NOT NULL,
    finding_id   uuid NOT NULL,
    kev_version  text NOT NULL CHECK (length(kev_version) BETWEEN 1 AND 32),
    kind         text NOT NULL CHECK (kind IN ('kev_novo', 'produto_kev')),
    at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, finding_id, kev_version),
    FOREIGN KEY (org_id, finding_id) REFERENCES perimetro.findings (org_id, id) ON DELETE CASCADE
);
CREATE INDEX intel_events_version ON perimetro.intel_events (org_id, kev_version);
ALTER TABLE perimetro.intel_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE perimetro.intel_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON perimetro.intel_events
    USING (org_id = perimetro.current_org()) WITH CHECK (org_id = perimetro.current_org());
GRANT SELECT ON perimetro.intel_events TO perimetro_app;
GRANT SELECT, INSERT ON perimetro.intel_events TO perimetro_intel;

-- Uma entrega de alerta é de um scan OU de uma versão do KEV, nunca das duas.
ALTER TABLE perimetro.alert_deliveries ALTER COLUMN job_id DROP NOT NULL;
ALTER TABLE perimetro.alert_deliveries
    ADD COLUMN intel_version text CHECK (length(intel_version) BETWEEN 1 AND 32),
    ADD CONSTRAINT alert_deliveries_one_source CHECK ((job_id IS NULL) <> (intel_version IS NULL)),
    ADD CONSTRAINT alert_deliveries_org_id_channel_id_intel_version_key
        UNIQUE (org_id, channel_id, intel_version);

-- Reavaliação diária: o papel do intel trabalha sob RLS, organização a organização,
-- com os mesmos limites de qualquer outro serviço. Só escreve o que precisa.
GRANT USAGE ON SCHEMA perimetro TO perimetro_intel;
GRANT EXECUTE ON FUNCTION perimetro.current_org() TO perimetro_intel;
GRANT SELECT ON perimetro.assets, perimetro.services, perimetro.alert_channels
    TO perimetro_intel;
GRANT SELECT, INSERT ON perimetro.findings TO perimetro_intel;
GRANT UPDATE (tier, score, rationale, kev_version, epss, epss_date, confidence)
    ON perimetro.findings TO perimetro_intel;
GRANT INSERT ON perimetro.alert_deliveries, perimetro.audit_log TO perimetro_intel;

-- Lista das organizações com serviços conhecidos (só os ids), para o intel percorrer.
CREATE POLICY owner_intel_orgs ON perimetro.services FOR SELECT TO perimetro_owner
    USING (true);
CREATE FUNCTION perimetro.intel_orgs() RETURNS TABLE (org_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT DISTINCT org_id FROM perimetro.services
$$;
REVOKE ALL ON FUNCTION perimetro.intel_orgs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.intel_orgs() TO perimetro_intel;
