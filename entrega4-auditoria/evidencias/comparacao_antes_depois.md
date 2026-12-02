# Comparação antes e depois das correções

| Indicador | Antes | Depois |
|---|---|---|
| Bandit (análise estática, sem os riscos aceitos) | Alto 0 / Médio 1 / Baixo 2 | Alto 0 / Médio 0 / Baixo 0 |
| Vulnerabilidades nas versões mínimas permitidas | 15 | 0 |
| Vulnerabilidades nas versões instaladas | 0 | 0 |
| Credenciais literais no código (sem os riscos aceitos) | 1 | 0 |
| Riscos aceitos e justificados | 6 | 6 |
| Testes de reteste dos achados | 16 testes: 19 falha(s)/erro(s), 0 ignorado(s) | 16 testes: 0 falha(s)/erro(s), 0 ignorado(s) |
| Testes existentes (regressão) | testes_auth: ok, testes_varredura: ok | testes_auth: ok, testes_varredura: ok |

## Achados do Bandit resolvidos
- B101 (LOW) entrega1-cripto/entrega1_cripto.py: Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
- B405 (LOW) entrega3-nmap/varredura.py: Using xml.etree.ElementTree to parse untrusted XML data is known to be vulnerable to XML attacks. Replace xml.etree.ElementTree with the equivalent defusedxml package, or make sure defusedxml.defuse_stdlib() is called.
- B314 (MEDIUM) entrega3-nmap/varredura.py: Using xml.etree.ElementTree.parse to parse untrusted XML data is known to be vulnerable to XML attacks. Replace xml.etree.ElementTree.parse with its defusedxml equivalent function or make sure defusedxml.defuse_stdlib() is called

## Achados do Bandit mantidos
- (nenhum)

## Achados do Bandit novos
- (nenhum)
