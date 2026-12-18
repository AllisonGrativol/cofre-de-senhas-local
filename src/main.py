#!/usr/bin/env python3
"""Cofre de Senhas Local — estudo educacional de criptografia offline.

Guarda itens (nome, usuário, senha, URL e notas) em um único arquivo local
cifrado, aberto somente com a senha mestra digitada no terminal (``getpass``:
nunca como argumento de linha de comando, nunca registrada em log).

Construção (somente biblioteca padrão do Python 3.10+):

- **PBKDF2-HMAC-SHA256** com salt aleatório de 16 bytes e 600.000 iterações
  deriva a chave mestra a partir da senha mestra.
- **HKDF** (extração + expansão com HMAC-SHA256) separa duas chaves
  independentes: uma de cifragem e outra de autenticação.
- **Cifragem em fluxo**: keystream de blocos ``HMAC-SHA256(chave, nonce ||
  contador)`` combinados por XOR com o texto claro; nonce aleatório de
  16 bytes a cada gravação (salt e nonce novos em toda gravação).
- **Encrypt-then-MAC**: ``HMAC-SHA256`` sobre versão, iterações, salt, nonce
  e ciphertext, verificado com comparação em tempo constante
  (``hmac.compare_digest``) **antes** de decifrar. Senha errada e arquivo
  adulterado produzem o mesmo erro, sem vazar qual dos dois aconteceu.

AVISO HONESTO: é uma construção **educacional, não auditada**. Para senhas
reais importantes, use um gerenciador de senhas auditado e consolidado.
Esqueceu a senha mestra? Não há recuperação — o conteúdo se perde. A proteção
depende da força da senha mestra e da segurança do seu computador: malware ou
alguém com acesso à sua sessão pode capturar a senha ao digitá-la.

USO ÉTICO: guarde somente as **suas** senhas. Nunca use para coletar ou
guardar credenciais de terceiros.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

AVISO_ETICO = (
    "USO ÉTICO E LIMITES: cofre educacional e offline para as SUAS senhas. "
    "Construção com primitivas da biblioteca padrão, NÃO auditada — para "
    "senhas reais importantes, use um gerenciador auditado. Sem a senha "
    "mestra não há recuperação. A proteção depende da força da senha mestra "
    "e da segurança do seu computador."
)

FORMATO = "cofre-de-senhas-local"
VERSAO = 1
# Recomendação atual (OWASP) para PBKDF2-HMAC-SHA256: 600 mil iterações.
ITERACOES_PADRAO = 600_000
ITERACOES_MAXIMAS = 2_000_000  # teto contra arquivo adulterado (DoS local)
TAMANHO_SALT = 16
TAMANHO_NONCE = 16
TAMANHO_MINIMO_SENHA_MESTRA = 8
ARQUIVO_PADRAO = "cofre.json"


class ErroCofre(Exception):
    """Erro esperado do cofre, com mensagem clara em português."""


# ---------------------------------------------------------------------------
# Criptografia (primitivas da biblioteca padrão)
# ---------------------------------------------------------------------------

def _hkdf(chave_mestra: bytes, info: bytes, tamanho: int = 32) -> bytes:
    """HKDF-SHA256 (RFC 5869): extração com salt fixo de domínio + expansão."""
    prk = hmac.new(b"cofre-de-senhas-local-v1", chave_mestra, hashlib.sha256)
    prk = prk.digest()
    saida = b""
    bloco = b""
    contador = 1
    while len(saida) < tamanho:
        bloco = hmac.new(
            prk, bloco + info + bytes([contador]), hashlib.sha256
        ).digest()
        saida += bloco
        contador += 1
    return saida[:tamanho]


def _derivar_chaves(senha_mestra: str, salt: bytes, iteracoes: int):
    """PBKDF2-HMAC-SHA256 -> chave mestra -> chaves separadas via HKDF."""
    chave_mestra = hashlib.pbkdf2_hmac(
        "sha256", senha_mestra.encode("utf-8"), salt, iteracoes, dklen=32
    )
    chave_cifragem = _hkdf(chave_mestra, b"cifragem")
    chave_autenticacao = _hkdf(chave_mestra, b"autenticacao")
    return chave_cifragem, chave_autenticacao


def _aplicar_keystream(chave: bytes, nonce: bytes, dados: bytes) -> bytes:
    """XOR com keystream HMAC-SHA256 em modo contador (cifra e decifra)."""
    resultado = bytearray(len(dados))
    deslocamento = 0
    contador = 0
    while deslocamento < len(dados):
        bloco = hmac.new(
            chave, nonce + contador.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        trecho = dados[deslocamento:deslocamento + len(bloco)]
        for i, byte in enumerate(trecho):
            resultado[deslocamento + i] = byte ^ bloco[i]
        deslocamento += len(trecho)
        contador += 1
    return bytes(resultado)


def _calcular_mac(chave_autenticacao: bytes, iteracoes: int, salt: bytes,
                  nonce: bytes, ciphertext: bytes) -> bytes:
    """Encrypt-then-MAC sobre cabeçalho + ciphertext."""
    mensagem = (
        b"cofre-de-senhas-local\x00"
        + bytes([VERSAO])
        + iteracoes.to_bytes(8, "big")
        + salt
        + nonce
        + ciphertext
    )
    return hmac.new(chave_autenticacao, mensagem, hashlib.sha256).digest()


def cifrar_cofre(dados: dict, senha_mestra: str,
                 iteracoes: int | None = None) -> dict:
    """Cifra o conteúdo do cofre e devolve o envelope (dict serializável).

    Salt e nonce são aleatórios e novos a cada chamada, ou seja, a cada
    gravação do arquivo. ``iteracoes=None`` usa ITERACOES_PADRAO.
    """
    if iteracoes is None:
        iteracoes = ITERACOES_PADRAO
    if iteracoes < 1 or iteracoes > ITERACOES_MAXIMAS:
        raise ErroCofre(f"número de iterações inválido: {iteracoes}.")
    salt = secrets.token_bytes(TAMANHO_SALT)
    nonce = secrets.token_bytes(TAMANHO_NONCE)
    chave_cifragem, chave_autenticacao = _derivar_chaves(
        senha_mestra, salt, iteracoes
    )
    texto_claro = json.dumps(
        dados, ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    ciphertext = _aplicar_keystream(chave_cifragem, nonce, texto_claro)
    mac = _calcular_mac(chave_autenticacao, iteracoes, salt, nonce, ciphertext)
    codificar = lambda b: base64.b64encode(b).decode("ascii")  # noqa: E731
    return {
        "formato": FORMATO,
        "versao": VERSAO,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iteracoes": iteracoes,
        "salt": codificar(salt),
        "nonce": codificar(nonce),
        "ciphertext": codificar(ciphertext),
        "mac": codificar(mac),
    }


def _decodificar(envelope: dict, campo: str) -> bytes:
    valor = envelope.get(campo)
    if not isinstance(valor, str):
        raise ErroCofre(
            "arquivo do cofre inválido ou corrompido: "
            f"campo '{campo}' ausente."
        )
    try:
        return base64.b64decode(valor, validate=True)
    except (binascii.Error, ValueError):
        raise ErroCofre(
            "arquivo do cofre inválido ou corrompido: "
            f"campo '{campo}' não é base64 válido."
        ) from None


def decifrar_cofre(envelope: object, senha_mestra: str) -> dict:
    """Verifica o MAC e decifra o envelope. Erro único p/ senha/adulteração."""
    if not isinstance(envelope, dict) or envelope.get("formato") != FORMATO:
        raise ErroCofre(
            "este arquivo não é um cofre válido "
            f"(formato esperado: {FORMATO})."
        )
    if envelope.get("versao") != VERSAO:
        raise ErroCofre(
            f"versão do cofre não suportada: {envelope.get('versao')!r} "
            f"(esta ferramenta lê a versão {VERSAO})."
        )
    iteracoes = envelope.get("iteracoes")
    if (not isinstance(iteracoes, int) or isinstance(iteracoes, bool)
            or iteracoes < 1 or iteracoes > ITERACOES_MAXIMAS):
        raise ErroCofre(
            "arquivo do cofre inválido ou corrompido: "
            "número de iterações fora do intervalo aceito."
        )
    salt = _decodificar(envelope, "salt")
    nonce = _decodificar(envelope, "nonce")
    ciphertext = _decodificar(envelope, "ciphertext")
    mac = _decodificar(envelope, "mac")
    if len(salt) != TAMANHO_SALT or len(nonce) != TAMANHO_NONCE:
        raise ErroCofre(
            "arquivo do cofre inválido ou corrompido: salt/nonce com "
            "tamanho inesperado."
        )
    chave_cifragem, chave_autenticacao = _derivar_chaves(
        senha_mestra, salt, iteracoes
    )
    mac_esperado = _calcular_mac(
        chave_autenticacao, iteracoes, salt, nonce, ciphertext
    )
    # Comparação em tempo constante, ANTES de decifrar qualquer byte.
    if not hmac.compare_digest(mac, mac_esperado):
        raise ErroCofre(
            "senha mestra incorreta ou arquivo adulterado/corrompido "
            "(a autenticação MAC não conferiu). Nada foi decifrado."
        )
    texto_claro = _aplicar_keystream(chave_cifragem, nonce, ciphertext)
    try:
        dados = json.loads(texto_claro.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ErroCofre(
            "conteúdo do cofre corrompido após a decifragem."
        ) from None
    if not isinstance(dados, dict) or not isinstance(dados.get("itens"), dict):
        raise ErroCofre("conteúdo do cofre em formato inesperado.")
    return dados


# ---------------------------------------------------------------------------
# Arquivo do cofre
# ---------------------------------------------------------------------------

def gravar_cofre(caminho: str | Path, dados: dict, senha_mestra: str,
                 iteracoes: int | None = None) -> None:
    """Cifra e grava atomicamente, com permissão restrita (0600) se possível."""
    caminho = Path(caminho)
    envelope = cifrar_cofre(dados, senha_mestra, iteracoes)
    conteudo = json.dumps(envelope, ensure_ascii=False, indent=2) + "\n"
    caminho.parent.mkdir(parents=True, exist_ok=True)
    # Grava em temporário no mesmo diretório e renomeia: nunca deixa o cofre
    # pela metade se algo falhar no meio.
    fd, temporario = tempfile.mkstemp(
        dir=str(caminho.parent), prefix=".cofre-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as arquivo:
            arquivo.write(conteudo)
            arquivo.flush()
            os.fsync(arquivo.fileno())
        try:
            os.chmod(temporario, 0o600)  # só o dono lê/escreve (Unix)
        except OSError:
            pass  # ex.: Windows — segue sem travar a gravação
        os.replace(temporario, caminho)
    except BaseException:
        try:
            os.unlink(temporario)
        except OSError:
            pass
        raise


def ler_cofre(caminho: str | Path, senha_mestra: str) -> dict:
    """Lê e decifra o cofre; erros claros se ausente/inválido/senha errada."""
    caminho = Path(caminho)
    if not caminho.exists():
        raise ErroCofre(
            f"cofre não encontrado: {caminho}. "
            "Crie um com o comando 'iniciar'."
        )
    try:
        envelope = json.loads(caminho.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        raise ErroCofre(
            f"arquivo do cofre inválido ou corrompido: {caminho} "
            "não contém JSON válido."
        ) from None
    return decifrar_cofre(envelope, senha_mestra)


def _agora() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _validar_nova_senha_mestra(senha: str) -> None:
    if len(senha) < TAMANHO_MINIMO_SENHA_MESTRA:
        raise ErroCofre(
            "a senha mestra deve ter pelo menos "
            f"{TAMANHO_MINIMO_SENHA_MESTRA} caracteres — prefira uma frase "
            "longa e única, que você não usa em nenhum outro lugar."
        )


# ---------------------------------------------------------------------------
# Interface de linha de comando
# ---------------------------------------------------------------------------

def _traduzir_ajuda(parser: argparse.ArgumentParser) -> None:
    """Traduz os títulos automáticos do argparse para português."""
    parser._positionals.title = "argumentos posicionais"
    parser._optionals.title = "opções"
    for acao in parser._actions:
        if "-h" in acao.option_strings:
            acao.help = "mostra esta ajuda e sai"


def criar_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cofre-de-senhas-local",
        description=(
            "Cofre de senhas offline e educacional: guarda as suas senhas "
            "em um arquivo local cifrado, aberto com senha mestra digitada "
            "no terminal (nunca como argumento). Somente biblioteca padrão."
        ),
        epilog=AVISO_ETICO,
    )
    comum = argparse.ArgumentParser(add_help=False)
    comum.add_argument(
        "--arquivo",
        metavar="ARQUIVO",
        default=ARQUIVO_PADRAO,
        help=f"arquivo do cofre (padrão: {ARQUIVO_PADRAO} na pasta atual)",
    )
    sub = parser.add_subparsers(dest="comando", metavar="COMANDO")
    sub.required = True

    p = sub.add_parser(
        "iniciar", parents=[comum],
        help="cria um cofre novo e vazio (pede a senha mestra duas vezes)",
    )
    p = sub.add_parser(
        "adicionar", parents=[comum],
        help="adiciona um item (a senha do item é digitada sem eco)",
    )
    p.add_argument("nome", help="nome do item (ex.: email-de-estudos)")
    p.add_argument("--usuario", default="", help="usuário/login do item")
    p.add_argument("--url", default="", help="endereço associado ao item")
    p.add_argument("--notas", default="", help="notas livres (sem segredos extras)")
    p.add_argument(
        "--substituir", action="store_true",
        help="substitui o item se já existir um com o mesmo nome",
    )
    sub.add_parser(
        "listar", parents=[comum],
        help="lista somente os nomes dos itens (nenhuma senha é mostrada)",
    )
    p = sub.add_parser(
        "mostrar", parents=[comum],
        help="mostra um item completo, após a senha mestra",
    )
    p.add_argument("nome", help="nome do item")
    p = sub.add_parser(
        "remover", parents=[comum],
        help="remove um item (exige --confirmar)",
    )
    p.add_argument("nome", help="nome do item")
    p.add_argument(
        "--confirmar", action="store_true",
        help="confirma a remoção (sem esta flag, nada é removido)",
    )
    sub.add_parser(
        "trocar-senha-mestra", parents=[comum],
        help="troca a senha mestra (pede a atual e a nova duas vezes)",
    )
    _traduzir_ajuda(parser)
    for subparser in sub.choices.values():
        _traduzir_ajuda(subparser)
    return parser


def _pedir_nova_senha_mestra(obter_senha, rotulo: str) -> str:
    senha = obter_senha(rotulo)
    _validar_nova_senha_mestra(senha)
    confirmacao = obter_senha("Repita a senha mestra para confirmar: ")
    if senha != confirmacao:
        raise ErroCofre("as senhas mestras digitadas não conferem. Nada foi gravado.")
    return senha


def main(argv: list[str] | None = None, obter_senha=getpass.getpass) -> int:
    """Ponto de entrada. ``obter_senha`` é injetável para testes sem terminal."""
    args = criar_parser().parse_args(argv)
    caminho = Path(args.arquivo)
    try:
        if args.comando == "iniciar":
            if caminho.exists():
                raise ErroCofre(
                    f"já existe um arquivo em {caminho}. Para não apagar um "
                    "cofre existente, nada foi feito. Se quiser começar do "
                    "zero, apague ou renomeie o arquivo manualmente."
                )
            senha = _pedir_nova_senha_mestra(
                obter_senha, "Crie a senha mestra do cofre: "
            )
            gravar_cofre(caminho, {"itens": {}}, senha)
            print(f"Cofre criado em {caminho} (vazio, cifrado).")
            print("Guarde a senha mestra: sem ela não há recuperação.")
            return 0

        # Todos os demais comandos abrem o cofre com a senha mestra.
        senha = obter_senha("Senha mestra: ")
        dados = ler_cofre(caminho, senha)
        itens: dict = dados["itens"]

        if args.comando == "listar":
            if not itens:
                print("O cofre está vazio.")
            else:
                print(f"Itens no cofre ({len(itens)}):")
                for nome in sorted(itens, key=str.lower):
                    print(f"  {nome}")
            return 0

        if args.comando == "mostrar":
            item = itens.get(args.nome)
            if item is None:
                raise ErroCofre(
                    f"item não encontrado: {args.nome!r}. "
                    "Use 'listar' para ver os nomes."
                )
            print(f"Nome: {args.nome}")
            if item.get("usuario"):
                print(f"Usuário: {item['usuario']}")
            print(f"Senha: {item.get('senha', '')}")
            if item.get("url"):
                print(f"URL: {item['url']}")
            if item.get("notas"):
                print(f"Notas: {item['notas']}")
            return 0

        if args.comando == "adicionar":
            nome = args.nome.strip()
            if not nome:
                raise ErroCofre("o nome do item não pode ser vazio.")
            if nome in itens and not args.substituir:
                raise ErroCofre(
                    f"já existe um item chamado {nome!r}. "
                    "Use --substituir para trocar o conteúdo dele."
                )
            senha_item = obter_senha(f"Senha do item '{nome}': ")
            if not senha_item:
                raise ErroCofre("a senha do item não pode ser vazia.")
            agora = _agora()
            criado_em = itens.get(nome, {}).get("criado_em", agora)
            itens[nome] = {
                "usuario": args.usuario,
                "senha": senha_item,
                "url": args.url,
                "notas": args.notas,
                "criado_em": criado_em,
                "atualizado_em": agora,
            }
            gravar_cofre(caminho, dados, senha)
            print(f"Item '{nome}' gravado no cofre cifrado.")
            return 0

        if args.comando == "remover":
            if args.nome not in itens:
                raise ErroCofre(
                    f"item não encontrado: {args.nome!r}. "
                    "Use 'listar' para ver os nomes."
                )
            if not args.confirmar:
                raise ErroCofre(
                    f"remoção não confirmada: rode de novo com --confirmar "
                    f"para remover '{args.nome}' de verdade."
                )
            del itens[args.nome]
            gravar_cofre(caminho, dados, senha)
            print(f"Item '{args.nome}' removido do cofre.")
            return 0

        if args.comando == "trocar-senha-mestra":
            nova = _pedir_nova_senha_mestra(
                obter_senha, "Nova senha mestra: "
            )
            if nova == senha:
                raise ErroCofre(
                    "a nova senha mestra é igual à atual; nada foi alterado."
                )
            gravar_cofre(caminho, dados, nova)
            print("Senha mestra trocada e cofre regravado (salt e nonce novos).")
            return 0

        raise ErroCofre(f"comando desconhecido: {args.comando!r}.")
    except ErroCofre as erro:
        print(f"Erro: {erro}", file=sys.stderr)
        return 2
    except OSError as erro:
        print(f"Erro de arquivo: {erro}", file=sys.stderr)
        return 2
    except (EOFError, KeyboardInterrupt):
        print("\nOperação cancelada; nada foi gravado.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
