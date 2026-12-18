"""Testes do Cofre de Senhas Local — arquivos temporários, senhas fictícias.

As iterações do PBKDF2 são reduzidas nos testes (funções aceitam o parâmetro
e o padrão da CLI é mockado) para a suíte rodar rápido; o padrão real é
600.000, conferido em test_padrao_de_iteracoes.
"""

import base64
import contextlib
import importlib.util
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CAMINHO = Path(__file__).resolve().parents[1] / "src" / "main.py"
spec = importlib.util.spec_from_file_location("cofre_main", CAMINHO)
main_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(main_mod)

SENHA_MESTRA = "frase-mestra-ficticia-de-teste"
ITER_TESTE = 1_000
DADOS = {
    "itens": {
        "email-de-estudos": {
            "usuario": "aluno.exemplo",
            "senha": "senha-ficticia-do-item",
            "url": "https://exemplo.invalid",
            "notas": "",
            "criado_em": "2026-12-17T00:00:00+00:00",
            "atualizado_em": "2026-12-17T00:00:00+00:00",
        }
    }
}


class TestCriptografia(unittest.TestCase):
    def test_padrao_de_iteracoes_e_alto(self):
        self.assertGreaterEqual(main_mod.ITERACOES_PADRAO, 600_000)

    def test_ida_e_volta(self):
        envelope = main_mod.cifrar_cofre(DADOS, SENHA_MESTRA, ITER_TESTE)
        self.assertEqual(
            main_mod.decifrar_cofre(envelope, SENHA_MESTRA), DADOS
        )

    def test_texto_claro_nao_aparece_no_envelope(self):
        envelope = main_mod.cifrar_cofre(DADOS, SENHA_MESTRA, ITER_TESTE)
        serializado = json.dumps(envelope)
        self.assertNotIn("senha-ficticia-do-item", serializado)
        self.assertNotIn("email-de-estudos", serializado)
        self.assertNotIn(SENHA_MESTRA, serializado)

    def test_salt_e_nonce_novos_a_cada_gravacao(self):
        um = main_mod.cifrar_cofre(DADOS, SENHA_MESTRA, ITER_TESTE)
        dois = main_mod.cifrar_cofre(DADOS, SENHA_MESTRA, ITER_TESTE)
        self.assertNotEqual(um["salt"], dois["salt"])
        self.assertNotEqual(um["nonce"], dois["nonce"])
        self.assertNotEqual(um["ciphertext"], dois["ciphertext"])

    def test_senha_mestra_errada(self):
        envelope = main_mod.cifrar_cofre(DADOS, SENHA_MESTRA, ITER_TESTE)
        with self.assertRaises(main_mod.ErroCofre) as ctx:
            main_mod.decifrar_cofre(envelope, "senha-errada-ficticia")
        self.assertIn("incorreta ou arquivo adulterado", str(ctx.exception))

    def test_adulteracao_detectada_pelo_mac(self):
        # Mexer em qualquer campo protegido deve quebrar o MAC.
        for campo in ["ciphertext", "mac", "salt", "nonce"]:
            envelope = main_mod.cifrar_cofre(DADOS, SENHA_MESTRA, ITER_TESTE)
            bruto = bytearray(base64.b64decode(envelope[campo]))
            bruto[0] ^= 0x01
            envelope[campo] = base64.b64encode(bytes(bruto)).decode("ascii")
            with self.assertRaises(main_mod.ErroCofre, msg=campo):
                main_mod.decifrar_cofre(envelope, SENHA_MESTRA)
        envelope = main_mod.cifrar_cofre(DADOS, SENHA_MESTRA, ITER_TESTE)
        envelope["iteracoes"] = ITER_TESTE + 1
        with self.assertRaises(main_mod.ErroCofre):
            main_mod.decifrar_cofre(envelope, SENHA_MESTRA)

    def test_envelope_invalido(self):
        for ruim in [None, {}, {"formato": "outro"}, {"formato": main_mod.FORMATO,
                                                       "versao": 99}]:
            with self.assertRaises(main_mod.ErroCofre):
                main_mod.decifrar_cofre(ruim, SENHA_MESTRA)


class TestArquivo(unittest.TestCase):
    def test_gravar_e_ler_com_permissao_restrita(self):
        with tempfile.TemporaryDirectory() as tmp:
            caminho = Path(tmp) / "cofre.json"
            main_mod.gravar_cofre(caminho, DADOS, SENHA_MESTRA, ITER_TESTE)
            self.assertEqual(
                main_mod.ler_cofre(caminho, SENHA_MESTRA), DADOS
            )
            if os.name == "posix":
                modo = stat.S_IMODE(caminho.stat().st_mode)
                self.assertEqual(modo, 0o600)

    def test_ler_inexistente_e_corrompido(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(main_mod.ErroCofre) as ctx:
                main_mod.ler_cofre(Path(tmp) / "nada.json", SENHA_MESTRA)
            self.assertIn("iniciar", str(ctx.exception))
            ruim = Path(tmp) / "ruim.json"
            ruim.write_text("isto nao e json", encoding="utf-8")
            with self.assertRaises(main_mod.ErroCofre):
                main_mod.ler_cofre(ruim, SENHA_MESTRA)


class TestCli(unittest.TestCase):
    """Fluxo completo da CLI com getpass falso (fila de respostas)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.caminho = str(Path(self.tmp.name) / "cofre.json")
        patcher = mock.patch.object(
            main_mod, "ITERACOES_PADRAO", ITER_TESTE
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def rodar(self, argv, respostas):
        fila = iter(respostas)
        saida, erros = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
            codigo = main_mod.main(
                argv, obter_senha=lambda _prompt: next(fila)
            )
        return codigo, saida.getvalue(), erros.getvalue()

    def iniciar_e_adicionar(self):
        codigo, _, _ = self.rodar(
            ["iniciar", "--arquivo", self.caminho],
            [SENHA_MESTRA, SENHA_MESTRA],
        )
        self.assertEqual(codigo, 0)
        codigo, saida, _ = self.rodar(
            ["adicionar", "email-de-estudos", "--arquivo", self.caminho,
             "--usuario", "aluno.exemplo"],
            [SENHA_MESTRA, "senha-ficticia-do-item"],
        )
        self.assertEqual(codigo, 0)
        self.assertIn("gravado", saida)
        # A saída de adicionar nunca mostra a senha do item.
        self.assertNotIn("senha-ficticia-do-item", saida)

    def test_fluxo_completo(self):
        self.iniciar_e_adicionar()
        codigo, saida, _ = self.rodar(
            ["listar", "--arquivo", self.caminho], [SENHA_MESTRA]
        )
        self.assertEqual(codigo, 0)
        self.assertIn("email-de-estudos", saida)
        self.assertNotIn("senha-ficticia-do-item", saida)  # listar não vaza

        codigo, saida, _ = self.rodar(
            ["mostrar", "email-de-estudos", "--arquivo", self.caminho],
            [SENHA_MESTRA],
        )
        self.assertEqual(codigo, 0)
        self.assertIn("Usuário: aluno.exemplo", saida)
        self.assertIn("Senha: senha-ficticia-do-item", saida)

        codigo, saida, _ = self.rodar(
            ["remover", "email-de-estudos", "--arquivo", self.caminho,
             "--confirmar"],
            [SENHA_MESTRA],
        )
        self.assertEqual(codigo, 0)
        self.assertIn("removido", saida)
        codigo, saida, _ = self.rodar(
            ["listar", "--arquivo", self.caminho], [SENHA_MESTRA]
        )
        self.assertIn("vazio", saida)

    def test_senha_errada_na_cli(self):
        self.iniciar_e_adicionar()
        codigo, saida, erros = self.rodar(
            ["listar", "--arquivo", self.caminho], ["senha-errada-ficticia"]
        )
        self.assertEqual(codigo, 2)
        self.assertIn("incorreta ou arquivo adulterado", erros)
        self.assertEqual(saida, "")

    def test_iniciar_nao_sobrescreve(self):
        self.iniciar_e_adicionar()
        codigo, _, erros = self.rodar(
            ["iniciar", "--arquivo", self.caminho], []
        )
        self.assertEqual(codigo, 2)
        self.assertIn("já existe", erros)

    def test_senha_mestra_curta_e_confirmacao_diferente(self):
        codigo, _, erros = self.rodar(
            ["iniciar", "--arquivo", self.caminho], ["curta"]
        )
        self.assertEqual(codigo, 2)
        self.assertIn("pelo menos 8", erros)
        codigo, _, erros = self.rodar(
            ["iniciar", "--arquivo", self.caminho],
            [SENHA_MESTRA, "outra-frase-ficticia"],
        )
        self.assertEqual(codigo, 2)
        self.assertIn("não conferem", erros)
        self.assertFalse(Path(self.caminho).exists())

    def test_adicionar_duplicado_e_mostrar_ausente(self):
        self.iniciar_e_adicionar()
        codigo, _, erros = self.rodar(
            ["adicionar", "email-de-estudos", "--arquivo", self.caminho],
            [SENHA_MESTRA],
        )
        self.assertEqual(codigo, 2)
        self.assertIn("--substituir", erros)
        codigo, _, erros = self.rodar(
            ["mostrar", "nao-existe", "--arquivo", self.caminho],
            [SENHA_MESTRA],
        )
        self.assertEqual(codigo, 2)
        self.assertIn("não encontrado", erros)

    def test_remover_sem_confirmar_nao_remove(self):
        self.iniciar_e_adicionar()
        codigo, _, erros = self.rodar(
            ["remover", "email-de-estudos", "--arquivo", self.caminho],
            [SENHA_MESTRA],
        )
        self.assertEqual(codigo, 2)
        self.assertIn("--confirmar", erros)
        codigo, saida, _ = self.rodar(
            ["listar", "--arquivo", self.caminho], [SENHA_MESTRA]
        )
        self.assertIn("email-de-estudos", saida)

    def test_trocar_senha_mestra(self):
        self.iniciar_e_adicionar()
        nova = "nova-frase-mestra-ficticia"
        codigo, saida, _ = self.rodar(
            ["trocar-senha-mestra", "--arquivo", self.caminho],
            [SENHA_MESTRA, nova, nova],
        )
        self.assertEqual(codigo, 0)
        self.assertIn("trocada", saida)
        # A antiga não abre mais; a nova abre e o item continua lá.
        codigo, _, _ = self.rodar(
            ["listar", "--arquivo", self.caminho], [SENHA_MESTRA]
        )
        self.assertEqual(codigo, 2)
        codigo, saida, _ = self.rodar(
            ["mostrar", "email-de-estudos", "--arquivo", self.caminho], [nova]
        )
        self.assertEqual(codigo, 0)
        self.assertIn("senha-ficticia-do-item", saida)

    def test_help_em_portugues_com_aviso(self):
        texto = main_mod.criar_parser().format_help()
        self.assertIn("USO ÉTICO", texto)
        self.assertIn("não há recuperação", " ".join(texto.split()))
        for comando in ["iniciar", "adicionar", "listar", "mostrar",
                        "remover", "trocar-senha-mestra"]:
            self.assertIn(comando, texto)


if __name__ == "__main__":
    unittest.main()
