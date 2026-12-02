# Matriz de achados: risco, referência, correção e reteste

Referências: OWASP Top 10:2021, OWASP ASVS 4.0.3, ISO/IEC 27002:2022 e NIST CSF 2.0. O risco é qualitativo (Alto, Médio ou Baixo), com base na probabilidade e no impacto no contexto do projeto. Todos os achados foram corrigidos e retestados com `testes_reteste.py` e com as ferramentas de `auditar.py`.

## 1. Achados corrigidos

| ID | Achado e local | Risco | Referências | Correção | Reteste (antes → depois) |
|---|---|---|---|---|---|
| A1 | Senha que protege as chaves privadas escrita no código (`entrega1_cripto.py`, linha 131) | Médio | OWASP A02:2021 (CWE-259, CWE-798); ASVS 2.10.4 e 6.4.1; ISO 27002 5.17 e 8.24; CSF PR.AA-01 e PR.DS-01 | A senha vem da variável de ambiente `ENTREGA1_SENHA_CHAVES` ou é digitada sem eco; mínimo de 12 caracteres | 4 testes `test_a1_*` e busca de segredos: falham → passam; credenciais literais 1 → 0 |
| A2 | Chaves privadas gravadas com permissão padrão e restringidas só depois (janela de exposição), pasta `keys/` sem restrição (`salvar_chaves`) | Baixo | OWASP A01:2021 (CWE-276, CWE-362); ASVS 4.1.3; ISO 27002 8.3 e 8.24; CSF PR.AA-05 | Arquivo criado com `os.open(..., 0o600)`; pasta com `0o700` | `test_a2_chaves_privadas_sao_criadas_com_permissao_0600`: falha → passa |
| A3 | Contador de falhas de login lido e regravado fora de uma operação atômica: acessos simultâneos perdem falhas e enfraquecem o bloqueio (`registrar_falha`) | Médio | OWASP A07:2021 (CWE-307, CWE-362); ASVS 2.2.1 e 11.1.6; ISO 27002 8.5 e 8.28; CSF PR.AA-03 e PR.PS-06 | Um único `UPDATE` incrementa o contador e aplica o bloqueio no próprio banco | 2 testes `test_a3_*`: falham → passam |
| A4 | Banco com os hashes das senhas criado com a permissão padrão do sistema, legível por outros usuários (`conectar`) | Médio | OWASP A01:2021 (CWE-276); ASVS 4.1.3; ISO 27002 8.3; CSF PR.DS-01 e PR.AA-05 | Arquivo criado com `0o600` e pasta `dados/` com `0o700` | `test_a4_banco_e_pasta_sao_criados_com_permissao_restrita`: falha → passa |
| A5 | Nenhum registro dos eventos de autenticação (cadastro, falhas, bloqueio) | Médio | OWASP A09:2021 (CWE-778, CWE-117); ASVS 7.1.1, 7.2.1 e 7.3.1; ISO 27002 8.15; CSF PR.PS-04 | Módulo `logging` com eventos estruturados, usuário formatado com `%r` (neutraliza quebras de linha), nenhuma senha registrada, arquivo `600` | 2 testes `test_a5_*`: falham → passam |
| A6 | Rótulo `--rotulo` usado na composição do caminho das evidências sem validação (travessia de diretório) (`escanear`) | Baixo | OWASP A01:2021 (CWE-22); ASVS 5.1.3 e 12.3.1; ISO 27002 8.28; CSF PR.PS-06 | Lista de permissão: `^[A-Za-z0-9_-]{1,40}$` | `test_a6_rotulos_com_travessia_de_diretorio_sao_recusados` (6 casos): falha → passa; rótulos válidos seguem aceitos |
| A7 | XML lido com `xml.etree` (Bandit B314 e B405): aceita declarações de entidade (expansão de entidades, XXE) (`ler_xml`) | Médio | OWASP A05:2021 (CWE-611, CWE-776); ASVS 5.5.2; ISO 27002 8.28; CSF PR.PS-06 | Troca por `defusedxml.ElementTree`, que rejeita entidades; XML legítimo do Nmap continua válido | `test_a7_xml_com_declaracao_de_entidade_e_rejeitado`: falha → passa; Bandit: B314 e B405 resolvidos |
| A8 | Piso `cryptography>=42.0.0` permite instalar versões com vulnerabilidades conhecidas (pip-audit: 15 nas versões mínimas permitidas; nenhuma nas instaladas) | Médio | OWASP A06:2021 (CWE-1395); ASVS 14.2.1; ISO 27002 8.8; CSF ID.RA-01 e PR.PS-02 | Piso elevado para `cryptography>=50.0.0` (primeira versão sem avisos) e `defusedxml>=0.7.1` declarado; `pip-audit` incluído na auditoria | pip-audit nas versões mínimas: 15 → 0; 2 testes `test_a8_*`: falham → passam |
| A9 | `assert` usado para conferir o resultado da decapsulação no fluxo principal (Bandit B101): removido com `python -O`, o que desliga a verificação (`entrega1_cripto.py`, linha 146) | Baixo | ISO 27002 8.28; CSF PR.PS-06 (sem item específico do ASVS) | Verificação explícita com `RuntimeError` | Bandit: B101 resolvido |

## 2. Riscos aceitos e justificados

| ID | Item | Justificativa |
|---|---|---|
| R1 | Bandit B404 e B603 (`subprocess`) em `varredura.py` | A ferramenta precisa executar o Nmap. As chamadas usam lista de argumentos, sem shell; o alvo é validado contra o escopo e o rótulo, por expressão regular. |
| R2 | Senhas fictícias na demonstração da Entrega 2 | Dados de teste sem valor para qualquer sistema, usados apenas na demonstração. |
| R3 | Bloqueio por conta permite travar contas alheias de propósito | Compromisso conhecido do bloqueio temporário; melhoria futura: limite por IP e atraso progressivo. |
| R4 | O cadastro informa que o usuário já existe | Necessário para a usabilidade do cadastro; o login mantém mensagem única e tempo equalizado. |
| R5 | Os arquivos brutos do Nmap guardam o caminho local de execução no cabeçalho | São evidência original protegida por SHA-256; revela apenas o nome de uma pasta do ambiente do autor. |
| R6 | Falsos positivos do detector de segredos em `pacote_exemplo.json` | Texto cifrado e assinatura de exemplo, que são públicos por natureza. |

## 3. Controles verificados que já estavam adequados

| Controle | Como foi verificado |
|---|---|
| Nenhuma chave, banco ou `.env` versionado, nem no histórico do Git | `segredos.txt`: arquivos sensíveis versionados e commits com cabeçalho de chave = 0 |
| `.gitignore` bloqueia `keys/`, `*.pem`, `*.db`, `dados/` e `.env` | Revisão do arquivo e busca no histórico |
| Argon2id com salt e comparação em tempo constante (Entrega 2) | Revisão de código e 18 testes existentes |
| SQL parametrizado | Bandit sem achados de injeção SQL (B608) |
| Comandos do Nmap sem shell e alvo restrito ao escopo (Entrega 3) | Revisão de código e 43 testes existentes |
| Cifragem híbrida e assinatura com biblioteca consolidada, sem algoritmo próprio (Entrega 1) | Revisão de código |
| Dependências instaladas sem vulnerabilidades conhecidas | `pip_audit_instaladas.txt` |
