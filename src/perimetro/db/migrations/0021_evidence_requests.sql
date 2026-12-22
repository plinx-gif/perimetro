-- 0021: ver a prova de um achado no painel sem dar a KEK à API (ADR 0053).
--
-- A API não consegue decifrar provas. Para mostrar uma, gera um par X25519 só para esse
-- pedido, grava aqui a chave pública e espera. O processador (o único com a KEK) decifra,
-- sela o resultado para essa chave e grava-o. A chave privada nunca sai da memória da API:
-- um dump desta tabela não abre nenhuma prova.
--
-- A linha fica 24 horas, sem o conteúdo, para o limite por hora. created_at não é
-- inserível pela aplicação: o limite não se contorna com uma data antiga.

CREATE TABLE perimetro.evidence_requests (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id        uuid NOT NULL REFERENCES perimetro.organizations (id) ON DELETE CASCADE,
    finding_id    uuid NOT NULL,
    requested_by  uuid NOT NULL REFERENCES perimetro.users (id),
    recipient     bytea NOT NULL CHECK (octet_length(recipient) = 32),
    status        text NOT NULL DEFAULT 'pendente'
                  CHECK (status IN ('pendente', 'pronta', 'sem_prova', 'limite', 'recusada', 'erro')),
    sealed        bytea CHECK (octet_length(sealed) <= 1048576),
    created_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (sealed IS NULL OR status = 'pronta'),
    FOREIGN KEY (org_id, finding_id) REFERENCES perimetro.findings (org_id, id) ON DELETE CASCADE
);
CREATE INDEX evidence_requests_org ON perimetro.evidence_requests (org_id, created_at);
CREATE INDEX evidence_requests_created ON perimetro.evidence_requests (created_at);

ALTER TABLE perimetro.evidence_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE perimetro.evidence_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON perimetro.evidence_requests
    USING (org_id = perimetro.current_org()) WITH CHECK (org_id = perimetro.current_org());

GRANT SELECT ON perimetro.evidence_requests TO perimetro_app;
GRANT INSERT (id, org_id, finding_id, requested_by, recipient)
    ON perimetro.evidence_requests TO perimetro_app;
GRANT UPDATE (status, sealed) ON perimetro.evidence_requests TO perimetro_app;

-- Pedidos por responder, só com os ids: o processador trata cada um na transação RLS da
-- organização. De caminho, apaga o conteúdo selado que a API não chegou a recolher (1
-- minuto) e as linhas com mais de 24 horas. As políticas só valem dentro da função.
CREATE POLICY owner_evidence_lookup ON perimetro.evidence_requests FOR SELECT
    TO perimetro_owner
    USING (current_setting('perimetro.owner_lookup', true) = 'evidence_requests');
CREATE POLICY owner_evidence_erase ON perimetro.evidence_requests FOR UPDATE
    TO perimetro_owner
    USING (current_setting('perimetro.owner_lookup', true) = 'evidence_requests'
           AND created_at < now() - interval '1 minute')
    WITH CHECK (sealed IS NULL);
CREATE POLICY owner_evidence_delete ON perimetro.evidence_requests FOR DELETE
    TO perimetro_owner
    USING (current_setting('perimetro.owner_lookup', true) = 'evidence_requests'
           AND created_at < now() - interval '24 hours');

CREATE FUNCTION perimetro.pending_evidence_requests()
    RETURNS TABLE (org_id uuid, request_id uuid)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM set_config('perimetro.owner_lookup', 'evidence_requests', true);
    DELETE FROM perimetro.evidence_requests r WHERE r.created_at < now() - interval '24 hours';
    UPDATE perimetro.evidence_requests r SET sealed = NULL
        WHERE r.sealed IS NOT NULL AND r.created_at < now() - interval '1 minute';
    RETURN QUERY SELECT r.org_id, r.id FROM perimetro.evidence_requests r
        WHERE r.status = 'pendente' AND r.created_at > now() - interval '30 seconds'
        ORDER BY r.created_at LIMIT 20;
    PERFORM set_config('perimetro.owner_lookup', '', true);
END
$$;
REVOKE ALL ON FUNCTION perimetro.pending_evidence_requests() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.pending_evidence_requests() TO perimetro_app;
