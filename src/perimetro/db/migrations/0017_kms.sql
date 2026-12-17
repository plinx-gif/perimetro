-- 0017: KEK num KMS (fase 5, passo 5.4, ADR 0041).
--
-- Uma DEK embrulhada pelo Transit do OpenBao/Vault é texto ("vault:vN:...") e não tem
-- o tamanho fixo da KEK local (61 bytes). O 1.º byte diz o formato: 0x01 local, 0x02 KMS.

ALTER TABLE perimetro.tenant_keys DROP CONSTRAINT tenant_keys_wrapped_dek_check;
ALTER TABLE perimetro.tenant_keys ADD CONSTRAINT tenant_keys_wrapped_dek_check CHECK (
    (get_byte(wrapped_dek, 0) = 1 AND octet_length(wrapped_dek) = 61)
    OR (get_byte(wrapped_dek, 0) = 2 AND octet_length(wrapped_dek) BETWEEN 20 AND 513)
);
