# Arquitetura — Cofre de Senhas Local

## Visão geral

Estudo de cofre de senhas offline com criptografia, para aprender como
proteger segredos no próprio computador. MVP funcional em um único arquivo
`src/main.py`, somente biblioteca padrão do Python 3.10+ (testado em
2026-12-17, 17 testes). Sem rede: um arquivo local cifrado, aberto com senha
mestra digitada via `getpass` (nunca como argumento, nunca registrada).

> Construção **educacional, não auditada**. Para senhas reais importantes,
> use um gerenciador auditado. Sem a senha mestra não há recuperação.

## Construção criptográfica

1. **Derivação**: `hashlib.pbkdf2_hmac("sha256", senha, salt, 600_000,
   dklen=32)` — PBKDF2-HMAC-SHA256 com salt aleatório de 16 bytes
   (`secrets.token_bytes`) e 600 mil iterações (recomendação atual da OWASP
   para esse KDF). O número de iterações fica gravado no arquivo, com teto
   de aceitação de 2.000.000 contra arquivo adulterado tentando travar a
   abertura (DoS local).
2. **Separação de chaves**: HKDF-SHA256 (RFC 5869, extração com salt fixo de
   domínio + expansão) deriva da chave mestra duas chaves independentes, com
   `info` = `cifragem` e `autenticacao`.
3. **Cifragem em fluxo**: keystream de blocos
   `HMAC-SHA256(chave_cifragem, nonce || contador_32bits)` combinados por
   XOR com o JSON dos itens. Nonce aleatório de 16 bytes; **salt e nonce são
   novos a cada gravação**, então o mesmo conteúdo nunca gera o mesmo
   ciphertext duas vezes.
4. **Encrypt-then-MAC**: `HMAC-SHA256(chave_autenticacao, domínio || versão
   || iterações || salt || nonce || ciphertext)`. Na leitura, o MAC é
   verificado com `hmac.compare_digest` (tempo constante) **antes** de
   decifrar qualquer byte. Senha errada e adulteração produzem o mesmo erro.

## Formato do arquivo

JSON (padrão `cofre.json`, ignorado pelo `.gitignore`): campos `formato`,
`versao`, `kdf`, `iteracoes`, `salt`, `nonce`, `ciphertext` e `mac`
(salt/nonce/ciphertext/mac em base64).

O texto claro cifrado é `{"itens": {nome: {usuario, senha, url, notas,
criado_em, atualizado_em}}}` — nomes dos itens também ficam cifrados; só
aparecem depois de abrir o cofre (`listar` mostra nomes, nunca senhas).

## Componentes

- **Criptografia**: `cifrar_cofre()` / `decifrar_cofre()` puros e testáveis
  (iterações parametrizáveis; testes usam valor baixo, o padrão real é
  conferido por teste). `_hkdf()`, `_derivar_chaves()`,
  `_aplicar_keystream()`, `_calcular_mac()`.
- **Arquivo**: `gravar_cofre()` grava em temporário no mesmo diretório,
  `fsync`, permissão `0600` quando possível e `os.replace` (atômico — nunca
  deixa o cofre pela metade). `ler_cofre()` valida formato/versão/base64 e
  devolve erros claros em português (`ErroCofre`).
- **CLI**: subcomandos `iniciar`, `adicionar`, `listar`, `mostrar`,
  `remover` (exige `--confirmar`) e `trocar-senha-mestra`; `--arquivo` em
  todos. `iniciar` nunca sobrescreve; `adicionar` exige `--substituir` para
  nome repetido; senha mestra nova exige 8+ caracteres e confirmação.
  `main(argv, obter_senha=...)` aceita `getpass` injetado para testes.

## Fluxo

```text
senha mestra (getpass) -> PBKDF2 -> HKDF -> chave cifragem + chave MAC
abrir: ler envelope -> verificar MAC (tempo constante) -> decifrar -> itens
gravar: itens -> JSON -> cifrar (salt/nonce novos) -> MAC -> arquivo 0600
```

## Limites

Não auditado; sem recuperação de senha mestra; sem sincronização, bloqueio
automático, gerador de senhas ou preenchimento no navegador; `mostrar`
imprime no terminal. A proteção depende da força da senha mestra e da
segurança do computador. Ver "Limites honestos" no README.

## Princípios

- Falhar de forma segura: na dúvida (MAC não confere), não decifrar nada.
- Nenhum segredo em argumento, log ou mensagem de erro.
- Menor fluxo completo, testável sem rede e sem terminal real.
