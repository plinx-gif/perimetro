-- 0018: contexto do ativo e decisões com prazo (fase 6, passo 6.2, ADR 0045).
--
-- * asset_context: criticidade e dono de um nome (não de um IP: o contexto sobrevive a
--   mudanças de endereço). Criticidade "baixa", "normal" (por omissão) ou "alta".
-- * A prioridade de um achado passa a ter duas camadas: tier_base (a do motor: KEV,
--   EPSS, CVSS, regras) e tier (a efetiva, com o contexto). Um gatilho aplica o contexto
--   sempre que alguém escreve "tier": nenhum dos escritores (processador, intel, DNS)
--   precisa de saber do contexto. Mudar o contexto recalcula com SET tier = tier_base.
--   Regra: "alta" sobe um escalão; "baixa" desce um, exceto achados no KEV (exploração
--   ativa não desce por estar num ativo de teste).
-- * finding_decisions: risco aceite (com prazo obrigatório, no máximo 1 ano) e falso
--   positivo, sempre com justificação e com quem decidiu. A decisão muda o estado do
--   achado; ao expirar, o achado volta a "aberto" e a expiração fica na auditoria.

CREATE TABLE perimetro.asset_context (
    org_id       uuid NOT NULL REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    hostname     text NOT NULL CHECK (length(hostname) BETWEEN 1 AND 253),
    criticality  text NOT NULL DEFAULT 'normal' CHECK (criticality IN ('baixa', 'normal', 'alta')),
    owner        text NOT NULL DEFAULT '' CHECK (length(owner) <= 200),
    updated_by   uuid REFERENCES perimetro.users (id),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, hostname)
);

CREATE TABLE perimetro.finding_decisions (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id         uuid NOT NULL,
    finding_id     uuid NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('risco_aceite', 'falso_positivo')),
    justification  text NOT NULL CHECK (length(justification) BETWEEN 10 AND 2000),
    decided_by     uuid NOT NULL REFERENCES perimetro.users (id),
    decided_at     timestamptz NOT NULL DEFAULT now(),
    expires_at     timestamptz,
    ended_at       timestamptz,
    ended_reason   text CHECK (ended_reason IN ('expirou', 'revogada')),
    -- Risco aceite tem sempre prazo, até 1 ano; falso positivo não expira.
    CHECK ((kind = 'risco_aceite') = (expires_at IS NOT NULL)),
    CHECK (expires_at IS NULL OR expires_at <= decided_at + interval '366 days'),
    CHECK ((ended_at IS NULL) = (ended_reason IS NULL)),
    FOREIGN KEY (org_id, finding_id) REFERENCES perimetro.findings (org_id, id) ON DELETE CASCADE
);
-- Uma decisão em vigor por achado.
CREATE UNIQUE INDEX finding_decisions_active ON perimetro.finding_decisions (org_id, finding_id)
    WHERE ended_at IS NULL;
CREATE INDEX finding_decisions_expiry ON perimetro.finding_decisions (expires_at)
    WHERE ended_at IS NULL AND expires_at IS NOT NULL;

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['asset_context', 'finding_decisions'] LOOP
        EXECUTE format('ALTER TABLE perimetro.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE perimetro.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY tenant_isolation ON perimetro.%I '
                       'USING (org_id = perimetro.current_org()) '
                       'WITH CHECK (org_id = perimetro.current_org())', t);
    END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE, DELETE ON perimetro.asset_context TO perimetro_app;
-- Decisões: só se acrescentam e terminam (ended_at, ended_reason); nunca se reescrevem.
GRANT SELECT, INSERT ON perimetro.finding_decisions TO perimetro_app;
GRANT UPDATE (ended_at, ended_reason) ON perimetro.finding_decisions TO perimetro_app;

-- Prioridade efetiva. IMMUTABLE: só depende dos argumentos.
CREATE FUNCTION perimetro.contextual_tier(p_base text, p_kev boolean, p_criticality text)
    RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path = pg_catalog, pg_temp
AS $$
    SELECT CASE
        WHEN p_criticality = 'alta' THEN
            CASE p_base WHEN 'P4' THEN 'P3' WHEN 'P3' THEN 'P2' ELSE 'P1' END
        WHEN p_criticality = 'baixa' AND NOT coalesce(p_kev, false) THEN
            CASE p_base WHEN 'P1' THEN 'P2' WHEN 'P2' THEN 'P3' ELSE 'P4' END
        ELSE p_base
    END
$$;

ALTER TABLE perimetro.findings
    ADD COLUMN tier_base text CHECK (tier_base IN ('P1', 'P2', 'P3', 'P4'));
UPDATE perimetro.findings SET tier_base = tier;
ALTER TABLE perimetro.findings ALTER COLUMN tier_base SET NOT NULL;

-- Nome a que o contexto se aplica: o do ativo (achado de serviço), ou o nome do achado
-- de domínio, ou o próprio domínio (SPF, DMARC). Corre com os direitos do dono, mas
-- filtra sempre pela organização do achado e lê só o contexto dela.
CREATE FUNCTION perimetro.apply_asset_context() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_host text;
    v_crit text;
    v_owner text;
    v_note text;
BEGIN
    NEW.tier_base := NEW.tier;
    IF NEW.service_id IS NOT NULL THEN
        SELECT a.hostname INTO v_host FROM perimetro.services s
        JOIN perimetro.assets a ON a.org_id = s.org_id AND a.id = s.asset_id
        WHERE s.org_id = NEW.org_id AND s.id = NEW.service_id;
    ELSE
        SELECT coalesce(NEW.hostname, d.name) INTO v_host FROM perimetro.domains d
        WHERE d.org_id = NEW.org_id AND d.id = NEW.domain_id;
    END IF;
    SELECT c.criticality, c.owner INTO v_crit, v_owner FROM perimetro.asset_context c
    WHERE c.org_id = NEW.org_id AND c.hostname = v_host;
    NEW.tier := perimetro.contextual_tier(NEW.tier_base, NEW.kev_version IS NOT NULL,
                                          coalesce(v_crit, 'normal'));
    -- A justificação explica a mudança; a frase anterior do contexto (se houver) sai.
    SELECT coalesce(jsonb_agg(e), '[]'::jsonb) INTO NEW.rationale
    FROM jsonb_array_elements(coalesce(NEW.rationale, '[]'::jsonb)) e
    WHERE NOT (jsonb_typeof(e) = 'string' AND e #>> '{}' LIKE 'Ativo de criticidade %');
    IF NEW.tier <> NEW.tier_base THEN
        v_note := format('Ativo de criticidade %s%s: prioridade %s de %s para %s.',
                         v_crit,
                         CASE WHEN coalesce(v_owner, '') <> '' THEN ' (dono: ' || v_owner || ')' ELSE '' END,
                         CASE WHEN NEW.tier < NEW.tier_base THEN 'subida' ELSE 'descida' END,
                         NEW.tier_base, NEW.tier);
        NEW.rationale := NEW.rationale || to_jsonb(v_note);
    END IF;
    RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION perimetro.apply_asset_context() FROM PUBLIC;

CREATE TRIGGER findings_asset_context BEFORE INSERT OR UPDATE OF tier ON perimetro.findings
    FOR EACH ROW EXECUTE FUNCTION perimetro.apply_asset_context();

-- Organizações com decisões expiradas (só os ids): o orquestrador trata cada uma na
-- transação RLS dela. A política só vale enquanto a função corre.
CREATE POLICY owner_expired_decisions ON perimetro.finding_decisions FOR SELECT TO perimetro_owner
    USING (current_setting('perimetro.owner_lookup', true) = 'expired_decisions');
CREATE FUNCTION perimetro.orgs_with_expired_decisions() RETURNS TABLE (org_id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM set_config('perimetro.owner_lookup', 'expired_decisions', true);
    RETURN QUERY SELECT DISTINCT d.org_id FROM perimetro.finding_decisions d
        WHERE d.ended_at IS NULL AND d.expires_at IS NOT NULL AND d.expires_at <= now();
    PERFORM set_config('perimetro.owner_lookup', '', true);
END
$$;
REVOKE ALL ON FUNCTION perimetro.orgs_with_expired_decisions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.orgs_with_expired_decisions() TO perimetro_app;
