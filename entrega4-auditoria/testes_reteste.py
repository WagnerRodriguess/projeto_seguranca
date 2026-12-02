"""
Entrega 4 - Testes de reteste dos achados da auditoria.
Execução (dentro da pasta entrega4-auditoria): python -m unittest -v testes_reteste

Cada teste expressa um requisito de segurança. No código anterior às correções os testes dos
achados falham; depois das correções todos passam. Nos testes de permissão de arquivo, o
sistema POSIX (Linux/macOS) tem os bits de permissão conferidos no disco; no Windows, que não
usa esses bits, confere-se a permissão solicitada na criação do arquivo.
"""
import contextlib
import importlib.util
import inspect
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

RAIZ = Path(__file__).resolve().parents[1]
POSIX = os.name == "posix"

SENHA = "senha forte para reteste"


def carregar(nome: str, caminho: Path):
    spec = importlib.util.spec_from_file_location(nome, caminho)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def espiar_os_open(chamadas: list):
    original = os.open

    def espiao(caminho, flags, mode=0o777, **kwargs):
        chamadas.append((str(caminho), mode))
        return original(caminho, flags, mode, **kwargs)

    return espiao


def permissao(caminho: Path) -> int:
    return caminho.stat().st_mode & 0o777


# ---------------------------------------------------------------- Achado 1 e 2 (Entrega 1)
class RetesteSegredosEChaves(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.caminho = RAIZ / "entrega1-cripto" / "entrega1_cripto.py"
        cls.mod = carregar("entrega1_cripto", cls.caminho)
        cls.var = getattr(cls.mod, "SENHA_ENV", "ENTREGA1_SENHA_CHAVES")

    def test_a1_codigo_sem_senha_literal(self):
        texto = self.caminho.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\bsenha\s*=\s*b?[\"']", texto),
                          "há senha literal no código-fonte")

    def test_a1_senha_vem_do_ambiente(self):
        self.assertTrue(hasattr(self.mod, "obter_senha_chaves"), "função obter_senha_chaves ausente")
        with mock.patch.dict(os.environ, {self.var: "uma senha de teste longa"}):
            self.assertEqual(self.mod.obter_senha_chaves(), b"uma senha de teste longa")

    def test_a1_rejeita_senha_curta(self):
        self.assertTrue(hasattr(self.mod, "obter_senha_chaves"), "função obter_senha_chaves ausente")
        with mock.patch.dict(os.environ, {self.var: "curta"}):
            with self.assertRaises(SystemExit):
                self.mod.obter_senha_chaves()

    def test_a1_pergunta_a_senha_quando_nao_ha_variavel(self):
        self.assertTrue(hasattr(self.mod, "obter_senha_chaves"), "função obter_senha_chaves ausente")
        with mock.patch.dict(os.environ):
            os.environ.pop(self.var, None)
            with mock.patch("getpass.getpass", return_value="outra senha de teste longa"):
                self.assertEqual(self.mod.obter_senha_chaves(), b"outra senha de teste longa")

    def test_a2_chaves_privadas_sao_criadas_com_permissao_0600(self):
        chamadas = []
        rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ed_priv = ed25519.Ed25519PrivateKey.generate()
        with tempfile.TemporaryDirectory() as tmp:
            destino = Path(tmp) / "keys"
            umask = os.umask(0)
            try:
                with mock.patch.object(self.mod, "KEYS_DIR", destino), \
                        mock.patch("os.chmod"), \
                        mock.patch("os.open", espiar_os_open(chamadas)):
                    self.mod.salvar_chaves(rsa_priv, ed_priv, b"senha de teste longa")
            finally:
                os.umask(umask)

            privadas = [c for c in chamadas if c[0].endswith("_priv.pem")]
            self.assertEqual(len(privadas), 2, "as chaves privadas não foram criadas com os.open")
            self.assertTrue(all(modo == 0o600 for _, modo in privadas))
            if POSIX:
                for arquivo in destino.glob("*_priv.pem"):
                    self.assertEqual(permissao(arquivo), 0o600, arquivo.name)
                self.assertEqual(permissao(destino), 0o700)


# ------------------------------------------------------------ Achado 3, 4 e 5 (Entrega 2)
class RetesteAutenticacao(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auth = carregar("entrega2_auth", RAIZ / "entrega2-hash" / "entrega2_auth.py")

    def setUp(self):
        self.con = self.auth.conectar(":memory:")
        self.auth.registrar(self.con, "ana", SENHA)
        self.id_ana = self.con.execute("SELECT id FROM usuarios WHERE usuario = 'ana'").fetchone()[0]

    def tearDown(self):
        self.con.close()

    def definir_falhas(self, valor: int):
        self.con.execute("UPDATE usuarios SET tentativas_falhas = ? WHERE id = ?", (valor, self.id_ana))
        self.con.commit()

    def registrar_falha_com_leitura_obsoleta(self):
        parametros = inspect.signature(self.auth.registrar_falha).parameters
        if len(parametros) >= 3:
            self.auth.registrar_falha(self.con, self.id_ana, 0)
        else:
            self.auth.registrar_falha(self.con, self.id_ana)

    def test_a3_contador_de_falhas_nao_depende_de_leitura_obsoleta(self):
        self.definir_falhas(3)
        self.registrar_falha_com_leitura_obsoleta()
        atual = self.con.execute("SELECT tentativas_falhas FROM usuarios WHERE id = ?", (self.id_ana,)).fetchone()[0]
        self.assertEqual(atual, 4, "falha perdida: o contador foi sobrescrito com um valor desatualizado")

    def test_a3_bloqueia_quando_o_contador_real_atinge_o_limite(self):
        self.definir_falhas(self.auth.MAX_TENTATIVAS - 1)
        self.registrar_falha_com_leitura_obsoleta()
        bloqueado = self.con.execute("SELECT bloqueado_ate FROM usuarios WHERE id = ?", (self.id_ana,)).fetchone()[0]
        self.assertIsNotNone(bloqueado, "a conta não foi bloqueada")

    def test_a4_banco_e_pasta_sao_criados_com_permissao_restrita(self):
        chamadas = []
        with tempfile.TemporaryDirectory() as tmp:
            caminho = Path(tmp) / "dados" / "usuarios.db"
            umask = os.umask(0)
            try:
                with mock.patch("os.chmod"), mock.patch("os.open", espiar_os_open(chamadas)):
                    con = self.auth.conectar(caminho)
                    con.close()
            finally:
                os.umask(umask)

            banco = [c for c in chamadas if c[0] == str(caminho)]
            self.assertTrue(banco and all(modo == 0o600 for _, modo in banco),
                            "o arquivo do banco não foi criado com permissão 0600")
            if POSIX:
                self.assertEqual(permissao(caminho) & 0o077, 0, "banco acessível a outros usuários")
                self.assertEqual(permissao(caminho.parent) & 0o077, 0, "pasta acessível a outros usuários")

    def test_a5_eventos_de_autenticacao_sao_registrados_sem_expor_senhas(self):
        errada = "senha errada para reteste"
        with self.assertLogs("entrega2.auth", level="INFO") as capturado:
            self.auth.registrar(self.con, "bruno", SENHA)
            self.auth.login(self.con, "bruno", SENHA)
            self.auth.login(self.con, "fantasma", errada)
            for _ in range(self.auth.MAX_TENTATIVAS):
                self.auth.login(self.con, "bruno", errada)
        texto = "\n".join(capturado.output)
        for evento in ("cadastro_ok", "login_ok", "usuario_inexistente", "senha_incorreta", "conta_bloqueada"):
            self.assertIn(evento, texto)
        self.assertNotIn(SENHA, texto)
        self.assertNotIn(errada, texto)

    def test_a5_log_nao_permite_injecao_de_linhas(self):
        with self.assertLogs("entrega2.auth", level="INFO") as capturado:
            self.auth.login(self.con, "x\nlogin_ok usuario='admin'", SENHA)
        for registro in capturado.records:
            self.assertNotIn("\n", registro.getMessage())
            self.assertNotIn("\r", registro.getMessage())


# ----------------------------------------------------------------- Achado 6 e 7 (Entrega 3)
XML_COM_ENTIDADE = """<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY a "AAAAAAAAAA"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]>
<nmaprun><host><status state="up"/><address addr="&b;" addrtype="ipv4"/></host></nmaprun>"""

XML_DO_NMAP = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/bin/../share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sS 192.168.56.101"><host><status state="up" reason="arp-response"/>
<address addr="192.168.56.101" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh"/></port>
</ports></host></nmaprun>"""


class RetesteVarredura(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = carregar("varredura", RAIZ / "entrega3-nmap" / "varredura.py")

    def escopo(self) -> Path:
        pasta = Path(tempfile.mkdtemp())
        arquivo = pasta / "escopo.json"
        arquivo.write_text(json.dumps({
            "autorizacao": {"responsaveis": ["Teste"], "data": "2026-11-18"},
            "redes_autorizadas": ["192.168.56.0/24"]}), encoding="utf-8")
        return arquivo

    def executar_com_rotulo(self, rotulo: str) -> int:
        with mock.patch.object(self.v, "localizar_nmap", side_effect=RuntimeError("nmap alcançado")), \
                contextlib.redirect_stdout(io.StringIO()):
            return self.v.main(["escanear", "--alvo", "192.168.56.101", "--rotulo", rotulo,
                                "--escopo", str(self.escopo())])

    def test_a6_rotulos_com_travessia_de_diretorio_sao_recusados(self):
        for rotulo in ("../fora", "..\\..\\fora", "a/b", "a b", "", "x" * 41):
            with self.subTest(rotulo=rotulo):
                try:
                    codigo = self.executar_com_rotulo(rotulo)
                except RuntimeError:
                    self.fail("o rótulo passou da validação e chegou à execução do Nmap")
                self.assertEqual(codigo, 2)

    def test_a6_rotulos_validos_continuam_aceitos(self):
        for rotulo in ("antes", "depois_2", "video-1"):
            with self.subTest(rotulo=rotulo):
                with self.assertRaises(RuntimeError):
                    self.executar_com_rotulo(rotulo)

    def test_a7_xml_com_declaracao_de_entidade_e_rejeitado(self):
        caminho = Path(tempfile.mkdtemp()) / "malicioso.xml"
        caminho.write_text(XML_COM_ENTIDADE, encoding="utf-8")
        with self.assertRaises(ValueError):
            self.v.ler_xml(caminho)

    def test_a7_xml_legitimo_do_nmap_continua_valido(self):
        caminho = Path(tempfile.mkdtemp()) / "nmap.xml"
        caminho.write_text(XML_DO_NMAP, encoding="utf-8")
        hosts = self.v.ler_xml(caminho)
        self.assertEqual(hosts["192.168.56.101"]["portas"][0]["porta"], 22)


# --------------------------------------------------------------------- Achado 8 (dependências)
def piso(requisitos: str, pacote: str):
    m = re.search(rf"^{re.escape(pacote)}\s*>=\s*([\d.]+)", requisitos, re.IGNORECASE | re.MULTILINE)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


class RetesteDependencias(unittest.TestCase):
    def setUp(self):
        self.requisitos = (RAIZ / "requirements.txt").read_text(encoding="utf-8")

    def test_a8_cryptography_exige_versao_sem_vulnerabilidades_conhecidas(self):
        self.assertGreaterEqual(piso(self.requisitos, "cryptography") or (0,), (50, 0, 0))

    def test_a8_todas_as_dependencias_usadas_estao_declaradas(self):
        for pacote in ("cryptography", "argon2-cffi", "defusedxml"):
            with self.subTest(pacote=pacote):
                self.assertIsNotNone(piso(self.requisitos, pacote), f"{pacote} sem versão mínima declarada")


if __name__ == "__main__":
    unittest.main(verbosity=2)
