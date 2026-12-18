# Política do token do processador (igual à de docs/operacao.md): só cifrar, decifrar e
# re-embrulhar com a chave "perimetro". Nada de ler, exportar, rodar ou apagar chaves.
path "transit/encrypt/perimetro" { capabilities = ["update"] }
path "transit/decrypt/perimetro" { capabilities = ["update"] }
path "transit/rewrap/perimetro"  { capabilities = ["update"] }
