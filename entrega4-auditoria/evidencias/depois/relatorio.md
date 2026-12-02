# Relatório de auditoria: depois

- Data (UTC): 2026-12-01T00:27:02+00:00
- Python: 3.13.3
- Bandit: bandit 1.9.4 | pip-audit: pip-audit 2.10.1
- Commit: 97723e2 (8 arquivo(s) modificado(s))

## Análise estática (Bandit)
- Alto: 0 | Médio: 0 | Baixo: 0
- Riscos aceitos e justificados: 3
  - B404 entrega3-nmap/varredura.py:26: Uso legítimo do módulo subprocess: a ferramenta precisa executar o Nmap.
  - B603 entrega3-nmap/varredura.py:162: Chamadas sem shell e com argumentos em lista; o alvo é validado contra o escopo e o rótulo é restrito por expressão regular.
  - B603 entrega3-nmap/varredura.py:195: Chamadas sem shell e com argumentos em lista; o alvo é validado contra o escopo e o rótulo é restrito por expressão regular.

## Dependências (pip-audit)
- Versões instaladas: 0 vulnerabilidade(s) conhecida(s)
- Versões mínimas permitidas (cryptography==50.0.0, argon2-cffi==23.1.0, defusedxml==0.7.1): 0 vulnerabilidade(s) conhecida(s)

## Segredos
- Credenciais, chaves ou arquivos sensíveis no código rastreado: 0
- Riscos aceitos e justificados: 3
  - entrega2-hash/entrega2_auth.py:247 (credencial literal): Senhas fictícias usadas apenas na demonstração, sem valor para nenhum sistema.
  - entrega2-hash/entrega2_auth.py:290 (credencial literal): Senhas fictícias usadas apenas na demonstração, sem valor para nenhum sistema.
  - entrega2-hash/entrega2_auth.py:291 (credencial literal): Senhas fictícias usadas apenas na demonstração, sem valor para nenhum sistema.
- Arquivos sensíveis no histórico do Git: 0
- Commits do histórico com cabeçalho de chave: 0

## Testes
- Reteste dos achados: 16 testes, 0 falha(s) (subcasos incluídos), 0 erro(s), 0 ignorado(s)
- Regressão (entrega2-hash/testes_auth): 18 testes, aprovados
- Regressão (entrega3-nmap/testes_varredura): 43 testes, aprovados
