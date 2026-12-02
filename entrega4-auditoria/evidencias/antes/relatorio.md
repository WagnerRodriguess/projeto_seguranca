# Relatório de auditoria: antes

- Data (UTC): 2026-12-01T03:19:20+00:00
- Python: 3.13.3
- Bandit: bandit 1.9.4 | pip-audit: pip-audit 2.10.1
- Commit: 97723e2 (0 arquivo(s) modificado(s))

## Análise estática (Bandit)
- Alto: 0 | Médio: 1 | Baixo: 2
  - B101 (LOW) entrega1-cripto/entrega1_cripto.py:146: Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.
  - B405 (LOW) entrega3-nmap/varredura.py:27: Using xml.etree.ElementTree to parse untrusted XML data is known to be vulnerable to XML attacks. Replace xml.etree.ElementTree with the equivalent defusedxml package, or make sure defusedxml.defuse_stdlib() is called.
  - B314 (MEDIUM) entrega3-nmap/varredura.py:198: Using xml.etree.ElementTree.parse to parse untrusted XML data is known to be vulnerable to XML attacks. Replace xml.etree.ElementTree.parse with its defusedxml equivalent function or make sure defusedxml.defuse_stdlib() is called
- Riscos aceitos e justificados: 3
  - B404 entrega3-nmap/varredura.py:25: Uso legítimo do módulo subprocess: a ferramenta precisa executar o Nmap.
  - B603 entrega3-nmap/varredura.py:160: Chamadas sem shell e com argumentos em lista; o alvo é validado contra o escopo e o rótulo é restrito por expressão regular.
  - B603 entrega3-nmap/varredura.py:193: Chamadas sem shell e com argumentos em lista; o alvo é validado contra o escopo e o rótulo é restrito por expressão regular.

## Dependências (pip-audit)
- Versões instaladas: 0 vulnerabilidade(s) conhecida(s)
- Versões mínimas permitidas (cryptography==42.0.0, argon2-cffi==23.1.0): 15 vulnerabilidade(s) conhecida(s)

## Segredos
- Credenciais, chaves ou arquivos sensíveis no código rastreado: 1
  - entrega1-cripto/entrega1_cripto.py:131 (credencial literal)
- Riscos aceitos e justificados: 3
  - entrega2-hash/entrega2_auth.py:233 (credencial literal): Senhas fictícias usadas apenas na demonstração, sem valor para nenhum sistema.
  - entrega2-hash/entrega2_auth.py:276 (credencial literal): Senhas fictícias usadas apenas na demonstração, sem valor para nenhum sistema.
  - entrega2-hash/entrega2_auth.py:277 (credencial literal): Senhas fictícias usadas apenas na demonstração, sem valor para nenhum sistema.
- Arquivos sensíveis no histórico do Git: 0
- Commits do histórico com cabeçalho de chave: 0

## Testes
- Reteste dos achados: 16 testes, 19 falha(s) (subcasos incluídos), 0 erro(s), 0 ignorado(s)
- Regressão (entrega2-hash/testes_auth): 18 testes, aprovados
- Regressão (entrega3-nmap/testes_varredura): 43 testes, aprovados
