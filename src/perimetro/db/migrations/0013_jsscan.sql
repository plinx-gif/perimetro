-- Passo 4.3 (ADR 0035): a ferramenta jsscan procura segredos e source maps no código
-- servido pelo próprio site. Só muda as listas de ferramentas aceites.

ALTER TABLE perimetro.scan_steps DROP CONSTRAINT scan_steps_tool_check;
ALTER TABLE perimetro.scan_steps ADD CONSTRAINT scan_steps_tool_check
    CHECK (tool IN ('nmap', 'httpx', 'nuclei', 'jsscan'));

ALTER TABLE perimetro.scan_coverage DROP CONSTRAINT scan_coverage_tool_check;
ALTER TABLE perimetro.scan_coverage ADD CONSTRAINT scan_coverage_tool_check
    CHECK (tool IN ('nmap', 'httpx', 'nuclei', 'jsscan'));

ALTER TABLE perimetro.findings DROP CONSTRAINT findings_source_tool_check;
ALTER TABLE perimetro.findings ADD CONSTRAINT findings_source_tool_check
    CHECK (source_tool IN ('nmap', 'httpx', 'nuclei', 'dns', 'jsscan'));
