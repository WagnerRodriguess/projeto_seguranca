# Entrega 4 — Auditoria e correção de vulnerabilidades

**Disciplina:** Segurança da Informação — UNIT
**Estudante(s):** Wagner Rodrigues, Otávio Henrique, Enzo Leonardo

## 1. Problema e objetivo
O projeto (Entregas 1, 2 e 3) será publicado em um repositório e precisa passar por uma revisão de segurança. O trabalho audita o código, as dependências, a gestão de segredos, a autenticação, a criptografia e a exposição de arquivos, mapeia os achados ao OWASP Top 10, ao OWASP ASVS, à ISO/IEC 27002 e ao NIST CSF, corrige os achados e comprova a correção com reteste.

## 2. Escopo, ferramentas e método
| Item | Descrição |
|---|---|
| Aplicação auditada | O repositório do projeto: `entrega1-cripto` (criptografia), `entrega2-hash` (autenticação), `entrega3-nmap` (varredura) e `requirements.txt` |
| Análise estática | Bandit (`bandit -r`), com testes e evidências excluídos |
| Dependências | pip-audit, nas versões instaladas e nas **versões mínimas** permitidas pelos limites `>=` do `requirements.txt` |
| Segredos | Busca de credenciais literais, chaves privadas e arquivos sensíveis nos arquivos versionados e no histórico do Git |
| Revisão manual | Leitura do código com foco em autenticação, criptografia, permissões de arquivo, registro de eventos e validação de entradas |
| Reteste | `testes_reteste.py`, que traduz cada achado em um requisito: falha no código antigo e passa no corrigido; mais os testes existentes (regressão) |
| Riscos aceitos | Registrados com justificativa em `achados_aceitos.json` |

O risco é qualitativo (Alto, Médio ou Baixo), com base na probabilidade e no impacto no contexto do projeto.

## 3. Achados e correções
Nove achados foram corrigidos: senha das chaves embutida no código (A1), permissões das chaves privadas (A2), contador de falhas de login não atômico (A3), permissões do banco (A4), ausência de registro de eventos de autenticação (A5), travessia de diretório em `--rotulo` (A6), leitura de XML sem proteção contra entidades (A7), piso de dependência com vulnerabilidades conhecidas (A8) e uso de `assert` para verificação (A9). A tabela completa, com risco, referências (OWASP, ASVS, ISO 27002, NIST CSF), correção e reteste, está em [`matriz_achados.md`](matriz_achados.md). O diff das correções está em `correcoes.patch`.

## 4. Implementação
```
entrega4-auditoria/
├── auditar.py                 executa as verificações e grava as evidências
├── testes_reteste.py          testes de reteste dos achados
├── achados_aceitos.json       riscos aceitos e justificados
├── requirements-auditoria.txt ferramentas da auditoria (bandit e pip-audit)
├── matriz_achados.md          matriz achado / risco / referência / correção / reteste
├── correcoes.patch            diff do código antes e depois
└── evidencias/<rotulo>/       saídas das ferramentas, resumo, hashes e relatório
```
A execução grava `bandit.json` e `bandit.txt`, `pip_audit_instaladas.txt` e `pip_audit_minimas.txt`, `segredos.txt`, `testes_reteste.txt` e `testes_existentes.txt`, além de `metadata.json` (data, versões das ferramentas e commit do Git), `resumo.json`, `hashes.sha256` (SHA-256 de cada arquivo) e `relatorio.md`.

## 5. Execução
A partir da raiz do repositório:
```bash
pip install -r requirements.txt
pip install -r entrega4-auditoria/requirements-auditoria.txt
cd entrega4-auditoria
python auditar.py executar --rotulo antes --revisao pre-auditoria   # revisão do Git anterior às correções
python auditar.py executar --rotulo depois                          # código corrigido (árvore de trabalho)
python auditar.py comparar                    # gera evidencias/comparacao_antes_depois.md
python -m unittest -v testes_reteste          # somente os testes de reteste
```
A opção `--revisao` obtém a revisão indicada (commit, tag ou `HEAD`) em um checkout temporário do Git e executa nele as mesmas verificações, o que permite auditar o código anterior às correções sem desfazê-las. A opção `--sem-rede` dispensa o pip-audit, que consulta a base de vulnerabilidades pela internet.

## 6. Testes e evidências
- `testes_reteste.py`: 16 testes (um deles com 6 casos). No código anterior às correções, os testes dos achados falham; no corrigido, todos passam. Dois testes de controle (rótulos válidos e XML legítimo do Nmap) passam nos dois casos, para provar que as correções não bloqueiam o uso normal.
- Regressão: os 18 testes da Entrega 2 e os 43 da Entrega 3 continuam passando.
- Nos testes de permissão de arquivo, o Windows não usa os bits de permissão do sistema POSIX; nele o teste confere a permissão solicitada na criação do arquivo, e em Linux e macOS confere também os bits no disco.
- `evidencias/antes` e `evidencias/depois`: saída bruta das ferramentas e `relatorio.md`; `evidencias/comparacao_antes_depois.md`: indicadores lado a lado.

## 7. Riscos, limitações e melhorias
- O Bandit e o pip-audit detectam classes conhecidas de problemas. Falhas de lógica de negócio e de projeto dependem da revisão manual, que também tem limites.
- O resultado do pip-audit depende da base de vulnerabilidades na data da execução (registrada em `metadata.json`); versões novas de pacotes podem surgir depois.
- Não foi feito teste dinâmico (DAST) nem fuzzing, porque as aplicações são de linha de comando.
- Melhorias: fixar as dependências com hashes (`pip-compile --generate-hashes`), executar `auditar.py` em integração contínua a cada commit e enviar os logs de autenticação a um sistema de monitoramento.

## 8. Referências consultadas
- OWASP. *Top 10:2021*. https://owasp.org/Top10/
- OWASP. *Application Security Verification Standard 4.0.3*. https://owasp.org/www-project-application-security-verification-standard/
- ISO/IEC 27002:2022. *Information security controls*.
- NIST. *The NIST Cybersecurity Framework (CSF) 2.0*. 2024. https://doi.org/10.6028/NIST.CSWP.29
- Bandit. *Documentation*. https://bandit.readthedocs.io
- PyPA. *pip-audit*. https://github.com/pypa/pip-audit
- MITRE. *Common Weakness Enumeration (CWE)*. https://cwe.mitre.org
- SCARFONE, K. et al. *Technical Guide to Information Security Testing and Assessment (NIST SP 800-115)*. NIST, 2008.
