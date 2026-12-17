-- 0016: contas da empresa em fugas de dados públicas (fase 5, passo 5.3, ADR 0040).
--
-- O serviço intel pergunta ao Have I Been Pwned pelos domínios verificados e guarda um
-- achado de domínio por organização e domínio, sem endereços de email.

ALTER TABLE perimetro.findings DROP CONSTRAINT findings_source_tool_check;
ALTER TABLE perimetro.findings ADD CONSTRAINT findings_source_tool_check
    CHECK (source_tool IN ('nmap', 'httpx', 'nuclei', 'dns', 'jsscan', 'hibp'));

-- O intel atualiza o achado a cada consulta (prioridade, motivo e última vez visto).
GRANT UPDATE (last_seen) ON perimetro.findings TO perimetro_intel;

-- Domínios verificados (organização, id e nome), para o intel percorrer. O nome vai ao
-- HIBP, que só responde se o domínio estiver verificado também lá. A política só vale
-- enquanto a função corre (liga e desliga perimetro.owner_lookup): fora dela o dono
-- continua sem ver domínios.
CREATE POLICY owner_hibp_domains ON perimetro.domains FOR SELECT TO perimetro_owner
    USING (status = 'verified'
           AND current_setting('perimetro.owner_lookup', true) = 'hibp_domains');
CREATE FUNCTION perimetro.hibp_domains()
    RETURNS TABLE (org_id uuid, domain_id uuid, name text)
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    PERFORM set_config('perimetro.owner_lookup', 'hibp_domains', true);
    RETURN QUERY SELECT d.org_id, d.id, d.name FROM perimetro.domains d
        WHERE d.status = 'verified' ORDER BY d.org_id, d.name;
    PERFORM set_config('perimetro.owner_lookup', '', true);
END
$$;
REVOKE ALL ON FUNCTION perimetro.hibp_domains() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION perimetro.hibp_domains() TO perimetro_intel;
