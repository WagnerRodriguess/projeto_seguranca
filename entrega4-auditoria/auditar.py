"""
Entrega 4 - Auditoria e correção de vulnerabilidades
Disciplina: Segurança da Informação (UNIT)

Cenário: o projeto (Entregas 1, 2 e 3) será publicado e precisa passar por uma revisão de segurança.

O script reúne, de forma reprodutível, as verificações automáticas da auditoria:
  - análise estática do código com o Bandit
  - auditoria das dependências com o pip-audit (versões instaladas e versões mínimas permitidas)
  - busca de segredos e credenciais no código e no histórico do Git
  - testes de reteste dos achados (testes_reteste.py) e testes existentes das entregas (regressão)

Uso:
  python auditar.py executar --rotulo antes --revisao pre-auditoria
  python auditar.py executar --rotulo depois
  python auditar.py comparar
"""
import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RAIZ = BASE_DIR.parent
EVID_DIR = BASE_DIR / "evidencias"

ALVOS_BANDIT = ["entrega1-cripto", "entrega2-hash", "entrega3-nmap"]
EXCLUSOES_BANDIT = "*/testes_*.py,*\\testes_*.py,*/evidencias/*,*\\evidencias\\*,*/dados/*,*\\dados\\*,*/keys/*,*\\keys\\*"
ROTULO_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")

EXTENSOES_TEXTO = {".py", ".sh", ".json", ".md", ".txt", ".cfg", ".ini", ".yml", ".yaml", ".toml"}
CREDENCIAL_RE = re.compile(
    r"""(?i)[A-Za-z0-9_]*(?:senha|password|passwd|secret|token|api[_-]?key)[A-Za-z0-9_]*\s*=\s*b?["']([^"'\n]{4,})["']""")
NOME_DE_VARIAVEL_RE = re.compile(r"[A-Z][A-Z0-9_]{3,}")
CHAVE_PRIVADA_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
ARQUIVO_SENSIVEL_RE = re.compile(r"(?i)(\.pem|\.key|\.p12|\.pfx|\.env(\..*)?|\.db|\.sqlite3?|id_rsa|id_ed25519)$")
VULNERAVEIS_RE = re.compile(r"Found (\d+) known vulnerabilit")


def executar(comando, cwd=None, timeout=600):
    try:
        return subprocess.run(comando, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return subprocess.CompletedProcess(comando, 127, "", f"{type(e).__name__}: {e}")


def versao_ferramenta(modulo: str) -> str:
    saida = executar([sys.executable, "-m", modulo, "--version"], timeout=60)
    m = re.search(r"\d+\.\d+(?:\.\d+)?", saida.stdout + saida.stderr)
    return f"{modulo.replace('_', '-')} {m.group(0)}" if m else "indisponível"


def carregar_aceitos() -> list:
    arquivo = BASE_DIR / "achados_aceitos.json"
    return json.loads(arquivo.read_text(encoding="utf-8")) if arquivo.exists() else []


def motivo_aceito(ferramenta: str, identificador: str, arquivo: str):
    for a in carregar_aceitos():
        if a["ferramenta"] == ferramenta and a["id"] == identificador and a["arquivo"] == arquivo:
            return a["motivo"]
    return None


# ------------------------------------------------------------------ análise estática
def analise_bandit(pasta: Path) -> dict:
    base = [sys.executable, "-m", "bandit", "-r", *ALVOS_BANDIT, "-x", EXCLUSOES_BANDIT, "-q"]
    json_path, txt_path = pasta / "bandit.json", pasta / "bandit.txt"
    executar(base + ["-f", "json", "-o", str(json_path)], cwd=RAIZ)
    executar(base + ["-f", "txt", "-o", str(txt_path)], cwd=RAIZ)
    if not json_path.exists():
        return {"executado": False, "motivo": "Bandit não instalado ou falhou"}
    dados = json.loads(json_path.read_text(encoding="utf-8"))
    itens = [{"id": r["test_id"], "severidade": r["issue_severity"], "arquivo": r["filename"].replace("\\", "/"),
              "linha": r["line_number"], "texto": r["issue_text"]} for r in dados.get("results", [])]
    aceitos = []
    for i in list(itens):
        motivo = motivo_aceito("bandit", i["id"], i["arquivo"])
        if motivo:
            itens.remove(i)
            aceitos.append({**i, "motivo": motivo})
    contagem = {n: sum(1 for i in itens if i["severidade"] == n) for n in ("HIGH", "MEDIUM", "LOW")}
    return {"executado": True, "alto": contagem["HIGH"], "medio": contagem["MEDIUM"],
            "baixo": contagem["LOW"], "itens": itens, "aceitos": aceitos}


# --------------------------------------------------------------------- dependências
def pisos_das_dependencias(arquivo: Path) -> list:
    pisos = []
    for linha in arquivo.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_.-]+)\s*>=\s*([0-9][\w.]*)", linha)
        if m:
            pisos.append(f"{m.group(1)}=={m.group(2)}")
    return pisos


def contar_vulnerabilidades(saida: subprocess.CompletedProcess):
    texto = saida.stdout + saida.stderr
    if "No known vulnerabilities found" in texto:
        return 0
    m = VULNERAVEIS_RE.search(texto)
    return int(m.group(1)) if m else None


def auditoria_dependencias(pasta: Path, sem_rede: bool) -> dict:
    if sem_rede:
        return {"executado": False, "motivo": "ignorado por --sem-rede"}
    requisitos = RAIZ / "requirements.txt"
    base = [sys.executable, "-m", "pip_audit", "--progress-spinner", "off"]

    atual = executar(base + ["-r", str(requisitos)], timeout=900)
    (pasta / "pip_audit_instaladas.txt").write_text(atual.stdout + atual.stderr, encoding="utf-8")

    pisos = pisos_das_dependencias(requisitos)
    with tempfile.TemporaryDirectory() as tmp:
        arquivo = Path(tmp) / "pisos.txt"
        arquivo.write_text("\n".join(pisos) + "\n", encoding="utf-8")
        minimo = executar(base + ["--no-deps", "--disable-pip", "-r", str(arquivo)], timeout=900)
    (pasta / "pip_audit_minimas.txt").write_text(
        "Versões mínimas permitidas pelo requirements.txt: " + ", ".join(pisos) + "\n\n"
        + minimo.stdout + minimo.stderr, encoding="utf-8")

    ids = sorted(set(re.findall(r"(?:PYSEC|GHSA|CVE)-[\w-]+", minimo.stdout)))
    return {"executado": True, "pisos": pisos,
            "vulnerabilidades_instaladas": contar_vulnerabilidades(atual),
            "vulnerabilidades_minimas": contar_vulnerabilidades(minimo),
            "avisos_distintos_minimas": len(ids)}


# ------------------------------------------------------------------------- segredos
def arquivos_rastreados() -> list:
    saida = executar(["git", "ls-files"], cwd=RAIZ, timeout=60)
    if saida.returncode == 0 and saida.stdout.strip():
        return [RAIZ / linha for linha in saida.stdout.splitlines()]
    ignorar = {".git", ".venv", "venv", "keys", "dados", "__pycache__"}
    return [p for p in RAIZ.rglob("*") if p.is_file() and not (set(p.parts) & ignorar)]


def eh_credencial(linha: str) -> bool:
    m = CREDENCIAL_RE.search(linha)
    return bool(m) and not NOME_DE_VARIAVEL_RE.fullmatch(m.group(1))


def varredura_segredos(pasta: Path) -> dict:
    achados = []
    for arquivo in arquivos_rastreados():
        relativo = arquivo.relative_to(RAIZ).as_posix()
        if ARQUIVO_SENSIVEL_RE.search(arquivo.name):
            achados.append({"tipo": "arquivo sensível versionado", "arquivo": relativo, "linha": 0})
        if arquivo.suffix.lower() not in EXTENSOES_TEXTO or not arquivo.exists():
            continue
        try:
            linhas = arquivo.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for numero, linha in enumerate(linhas, 1):
            if CHAVE_PRIVADA_RE.search(linha):
                achados.append({"tipo": "chave privada", "arquivo": relativo, "linha": numero})
            if (eh_credencial(linha) and not arquivo.name.startswith("testes_")
                    and "/evidencias/" not in relativo and not relativo.startswith("entrega4-auditoria/")):
                achados.append({"tipo": "credencial literal", "arquivo": relativo, "linha": numero})

    historico = executar(["git", "log", "--all", "--name-only", "--pretty=format:"], cwd=RAIZ, timeout=120)
    sensiveis = sorted({n for n in historico.stdout.splitlines() if n and ARQUIVO_SENSIVEL_RE.search(n)})
    chaves_hist = executar(["git", "log", "--all", "--oneline", "-S-----BEGIN"], cwd=RAIZ, timeout=120)
    commits_chave = [linha for linha in chaves_hist.stdout.splitlines() if linha]

    aceitos = []
    for a in list(achados):
        motivo = motivo_aceito("segredos", a["tipo"], a["arquivo"])
        if motivo:
            achados.remove(a)
            aceitos.append({**a, "motivo": motivo})

    linhas_saida = [f"{a['arquivo']}:{a['linha']}  {a['tipo']}" for a in achados]
    linhas_saida += [f"{a['arquivo']}:{a['linha']}  {a['tipo']} (risco aceito: {a['motivo']})" for a in aceitos]
    linhas_saida += [f"histórico do Git: arquivo sensível {n}" for n in sensiveis]
    linhas_saida += [f"histórico do Git: commit com cabeçalho de chave {c}" for c in commits_chave]
    (pasta / "segredos.txt").write_text(
        "\n".join(linhas_saida) + "\n" if linhas_saida else "Nenhum segredo encontrado.\n", encoding="utf-8")
    return {"executado": True, "achados": len(achados), "itens": achados, "aceitos": aceitos,
            "historico_arquivos_sensiveis": sensiveis, "historico_commits_chave": len(commits_chave)}


# ----------------------------------------------------------------------------- testes
def interpretar_testes(saida: subprocess.CompletedProcess) -> dict:
    texto = saida.stdout + saida.stderr
    total = re.search(r"Ran (\d+) tests?", texto)
    falhas = re.search(r"failures=(\d+)", texto)
    erros = re.search(r"errors=(\d+)", texto)
    ignorados = re.search(r"skipped=(\d+)", texto)
    return {"total": int(total.group(1)) if total else None, "falhas": int(falhas.group(1)) if falhas else 0,
            "erros": int(erros.group(1)) if erros else 0, "ignorados": int(ignorados.group(1)) if ignorados else 0,
            "aprovado": saida.returncode == 0}


def limpar_caminhos(texto: str) -> str:
    raiz = str(RAIZ)
    return texto.replace(raiz, "<raiz>").replace(raiz.replace("\\", "/"), "<raiz>")


def executar_testes(pasta: Path) -> dict:
    reteste = executar([sys.executable, "-m", "unittest", "-v", "testes_reteste"], cwd=BASE_DIR)
    (pasta / "testes_reteste.txt").write_text(limpar_caminhos(reteste.stdout + reteste.stderr), encoding="utf-8")
    existentes, textos = [], []
    for diretorio, modulo in (("entrega2-hash", "testes_auth"), ("entrega3-nmap", "testes_varredura")):
        r = executar([sys.executable, "-m", "unittest", "-v", modulo], cwd=RAIZ / diretorio)
        textos.append(f"##### {diretorio}/{modulo}\n{r.stdout}{r.stderr}")
        resultado = interpretar_testes(r)
        resultado["modulo"] = f"{diretorio}/{modulo}"
        existentes.append(resultado)
    (pasta / "testes_existentes.txt").write_text(limpar_caminhos("\n".join(textos)), encoding="utf-8")
    return {"reteste": interpretar_testes(reteste), "existentes": existentes}


# ----------------------------------------------------------------------- relatório
def estado_do_git() -> dict:
    commit = executar(["git", "rev-parse", "--short", "HEAD"], cwd=RAIZ, timeout=30).stdout.strip()
    sujo = executar(["git", "status", "--porcelain", "--untracked-files=no"], cwd=RAIZ, timeout=30).stdout.strip()
    return {"commit": commit or "indisponível", "arquivos_modificados": len(sujo.splitlines()) if sujo else 0}


def texto_relatorio(rotulo: str, meta: dict, resumo: dict) -> str:
    b, d, s, t = resumo["bandit"], resumo["dependencias"], resumo["segredos"], resumo["testes"]
    linhas = [f"# Relatório de auditoria: {rotulo}", "",
              f"- Data (UTC): {meta['data_utc']}", f"- Python: {meta['python']}",
              f"- Bandit: {meta['bandit']} | pip-audit: {meta['pip_audit']}",
              f"- Commit: {meta['git']['commit']} ({meta['git']['arquivos_modificados']} arquivo(s) modificado(s))", "",
              "## Análise estática (Bandit)"]
    if b["executado"]:
        linhas.append(f"- Alto: {b['alto']} | Médio: {b['medio']} | Baixo: {b['baixo']}")
        linhas += [f"  - {i['id']} ({i['severidade']}) {i['arquivo']}:{i['linha']}: {i['texto']}" for i in b["itens"]]
        if b["aceitos"]:
            linhas.append(f"- Riscos aceitos e justificados: {len(b['aceitos'])}")
            linhas += [f"  - {i['id']} {i['arquivo']}:{i['linha']}: {i['motivo']}" for i in b["aceitos"]]
    else:
        linhas.append(f"- Não executado: {b['motivo']}")
    linhas += ["", "## Dependências (pip-audit)"]
    if d["executado"]:
        linhas += [f"- Versões instaladas: {d['vulnerabilidades_instaladas']} vulnerabilidade(s) conhecida(s)",
                   f"- Versões mínimas permitidas ({', '.join(d['pisos'])}): "
                   f"{d['vulnerabilidades_minimas']} vulnerabilidade(s) conhecida(s)"]
    else:
        linhas.append(f"- Não executado: {d['motivo']}")
    linhas += ["", "## Segredos", f"- Credenciais, chaves ou arquivos sensíveis no código rastreado: {s['achados']}"]
    linhas += [f"  - {i['arquivo']}:{i['linha']} ({i['tipo']})" for i in s["itens"]]
    if s["aceitos"]:
        linhas.append(f"- Riscos aceitos e justificados: {len(s['aceitos'])}")
        linhas += [f"  - {i['arquivo']}:{i['linha']} ({i['tipo']}): {i['motivo']}" for i in s["aceitos"]]
    linhas += [f"- Arquivos sensíveis no histórico do Git: {len(s['historico_arquivos_sensiveis'])}",
               f"- Commits do histórico com cabeçalho de chave: {s['historico_commits_chave']}", "",
               "## Testes",
               f"- Reteste dos achados: {t['reteste']['total']} testes, {t['reteste']['falhas']} falha(s) (subcasos incluídos), "
               f"{t['reteste']['erros']} erro(s), {t['reteste']['ignorados']} ignorado(s)"]
    linhas += [f"- Regressão ({r['modulo']}): {r['total']} testes, "
               f"{'aprovados' if r['aprovado'] else 'COM FALHA'}" for r in t["existentes"]]
    return "\n".join(linhas) + "\n"


def hash_arquivo(caminho: Path) -> str:
    return hashlib.sha256(caminho.read_bytes()).hexdigest()


def executar_em_revisao(args) -> int:
    temporario = Path(tempfile.mkdtemp(prefix="auditoria_"))
    destino = temporario / "revisao"
    criado = executar(["git", "worktree", "add", "--detach", str(destino), args.revisao], cwd=RAIZ, timeout=300)
    if criado.returncode != 0:
        print(f"Não foi possível obter a revisão {args.revisao}: {criado.stderr.strip()}")
        shutil.rmtree(temporario, ignore_errors=True)
        return 2
    try:
        ferramentas = destino / "entrega4-auditoria"
        ferramentas.mkdir(exist_ok=True)
        for nome in ("auditar.py", "testes_reteste.py", "achados_aceitos.json"):
            shutil.copy2(BASE_DIR / nome, ferramentas / nome)
        comando = [sys.executable, str(ferramentas / "auditar.py"), "executar", "--rotulo", args.rotulo,
                   "--evidencias", str(EVID_DIR)]
        if args.sem_rede:
            comando.append("--sem-rede")
        print(f"Auditando a revisão {args.revisao} em um checkout temporário...")
        return subprocess.run(comando, cwd=ferramentas).returncode
    finally:
        executar(["git", "worktree", "remove", "--force", str(destino)], cwd=RAIZ, timeout=120)
        shutil.rmtree(temporario, ignore_errors=True)


def cmd_executar(args) -> int:
    if not ROTULO_RE.fullmatch(args.rotulo):
        print("Rótulo inválido: use apenas letras, números, '_' e '-' (até 40 caracteres)")
        return 2
    if args.revisao:
        return executar_em_revisao(args)
    pasta = Path(args.evidencias) / args.rotulo if args.evidencias else EVID_DIR / args.rotulo
    pasta.mkdir(parents=True, exist_ok=True)

    print("1/4 Análise estática (Bandit)...")
    bandit = analise_bandit(pasta)
    print("2/4 Auditoria de dependências (pip-audit)...")
    dependencias = auditoria_dependencias(pasta, args.sem_rede)
    print("3/4 Busca de segredos...")
    segredos = varredura_segredos(pasta)
    print("4/4 Testes de reteste e de regressão...")
    testes = executar_testes(pasta)

    meta = {"rotulo": args.rotulo, "data_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "python": platform.python_version(), "sistema": platform.system(),
            "bandit": versao_ferramenta("bandit"), "pip_audit": versao_ferramenta("pip_audit"),
            "git": estado_do_git()}
    resumo = {"bandit": bandit, "dependencias": dependencias, "segredos": segredos, "testes": testes}
    (pasta / "metadata.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    (pasta / "resumo.json").write_text(json.dumps(resumo, indent=2, ensure_ascii=False), encoding="utf-8")
    (pasta / "relatorio.md").write_text(texto_relatorio(args.rotulo, meta, resumo), encoding="utf-8")

    arquivos = sorted(p for p in pasta.iterdir() if p.is_file() and p.name != "hashes.sha256")
    (pasta / "hashes.sha256").write_text(
        "\n".join(f"{hash_arquivo(a)}  {a.name}" for a in arquivos) + "\n", encoding="utf-8")
    print(f"\nEvidências em: {pasta}\nRelatório: {pasta / 'relatorio.md'}")
    return 0


# ----------------------------------------------------------------------- comparação
def carregar_resumo(rotulo: str) -> dict:
    caminho = EVID_DIR / rotulo / "resumo.json"
    if not caminho.exists():
        raise FileNotFoundError(f"Execute primeiro: python auditar.py executar --rotulo {rotulo}")
    return json.loads(caminho.read_text(encoding="utf-8"))


def texto_comparacao(antes: dict, depois: dict) -> str:
    def bandit(r):
        b = r["bandit"]
        return f"Alto {b['alto']} / Médio {b['medio']} / Baixo {b['baixo']}" if b["executado"] else "não executado"

    def dep(r, chave):
        d = r["dependencias"]
        return str(d[chave]) if d["executado"] else "não executado"

    def teste(r):
        t = r["testes"]["reteste"]
        return f"{t['total']} testes: {t['falhas'] + t['erros']} falha(s)/erro(s), {t['ignorados']} ignorado(s)"

    def regressao(r):
        return ", ".join(f"{x['modulo'].split('/')[-1]}: {'ok' if x['aprovado'] else 'FALHA'}"
                         for x in r["testes"]["existentes"])

    linhas = ["# Comparação antes e depois das correções", "",
              "| Indicador | Antes | Depois |", "|---|---|---|",
              f"| Bandit (análise estática, sem os riscos aceitos) | {bandit(antes)} | {bandit(depois)} |",
              f"| Vulnerabilidades nas versões mínimas permitidas | {dep(antes, 'vulnerabilidades_minimas')} | "
              f"{dep(depois, 'vulnerabilidades_minimas')} |",
              f"| Vulnerabilidades nas versões instaladas | {dep(antes, 'vulnerabilidades_instaladas')} | "
              f"{dep(depois, 'vulnerabilidades_instaladas')} |",
              f"| Credenciais literais no código (sem os riscos aceitos) | {antes['segredos']['achados']} | "
              f"{depois['segredos']['achados']} |",
              f"| Riscos aceitos e justificados | {len(antes['bandit'].get('aceitos', [])) + len(antes['segredos'].get('aceitos', []))} | "
              f"{len(depois['bandit'].get('aceitos', [])) + len(depois['segredos'].get('aceitos', []))} |",
              f"| Testes de reteste dos achados | {teste(antes)} | {teste(depois)} |",
              f"| Testes existentes (regressão) | {regressao(antes)} | {regressao(depois)} |", ""]
    if antes["bandit"]["executado"] and depois["bandit"]["executado"]:
        chave = lambda i: (i["id"], i["arquivo"])
        ids_antes = {chave(i): i for i in antes["bandit"]["itens"]}
        ids_depois = {chave(i): i for i in depois["bandit"]["itens"]}
        resolvidos = [ids_antes[k] for k in ids_antes if k not in ids_depois]
        mantidos = [ids_depois[k] for k in ids_depois if k in ids_antes]
        novos = [ids_depois[k] for k in ids_depois if k not in ids_antes]
        for titulo, lista in (("Achados do Bandit resolvidos", resolvidos), ("Achados do Bandit mantidos", mantidos),
                              ("Achados do Bandit novos", novos)):
            linhas += [f"## {titulo}"]
            linhas += [f"- {i['id']} ({i['severidade']}) {i['arquivo']}: {i['texto']}" for i in lista] or ["- (nenhum)"]
            linhas.append("")
    return "\n".join(linhas)


def cmd_comparar(args) -> int:
    texto = texto_comparacao(carregar_resumo(args.antes), carregar_resumo(args.depois))
    saida = Path(args.saida)
    saida.parent.mkdir(parents=True, exist_ok=True)
    saida.write_text(texto, encoding="utf-8")
    print(texto)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Auditoria de segurança do projeto")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_exe = sub.add_parser("executar", help="roda as verificações e grava as evidências")
    p_exe.add_argument("--rotulo", default="antes", help="nome da pasta de evidências (ex.: antes, depois)")
    p_exe.add_argument("--sem-rede", action="store_true", help="não executa o pip-audit (exige internet)")
    p_exe.add_argument("--revisao", help="revisão do Git (commit, tag ou HEAD) a auditar em um checkout temporário")
    p_exe.add_argument("--evidencias", help="pasta base das evidências (padrão: evidencias/)")

    p_cmp = sub.add_parser("comparar", help="compara duas execuções")
    p_cmp.add_argument("--antes", default="antes")
    p_cmp.add_argument("--depois", default="depois")
    p_cmp.add_argument("--saida", default=str(EVID_DIR / "comparacao_antes_depois.md"))

    args = parser.parse_args(argv)
    try:
        return cmd_executar(args) if args.comando == "executar" else cmd_comparar(args)
    except FileNotFoundError as e:
        print(f"Erro: {e}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
