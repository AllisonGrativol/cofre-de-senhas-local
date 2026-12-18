# Cofre de Senhas Local

![Cofre de Senhas Local](assets/banner.svg)

<p align="center"><img src="assets/logo.svg" alt="Logotipo Cofre de Senhas Local" width="120"></p>

Estudo de cofre de senhas offline com criptografia, para aprender como proteger segredos no próprio computador: um único arquivo local cifrado, aberto somente com a sua senha mestra, sem rede e sem dependências.

> **Status:** MVP funcional testado em 2026-12-17 — CLI em Python (só biblioteca padrão), 17 testes automatizados passando (incluindo senha mestra errada e adulteração detectada pelo MAC), com comandos `iniciar`, `adicionar`, `listar`, `mostrar`, `remover` e `trocar-senha-mestra`.

## ⚠️ Uso ético, autorizado e limites (leia antes)

Ferramenta **educacional e defensiva**: guarde somente as **suas** senhas, no **seu** computador. Nunca use para coletar ou guardar credenciais de terceiros.

E o aviso mais importante, sem letra miúda:

- É uma construção **educacional, não auditada**, feita com primitivas da biblioteca padrão para estudo. **Para senhas reais importantes, use um gerenciador de senhas auditado e consolidado.**
- **Esqueceu a senha mestra? Não há recuperação.** Não existe "esqueci minha senha", chave reserva nem suporte: o conteúdo se perde.
- A proteção **depende da força da senha mestra e da segurança do computador**: senha fraca pode ser adivinhada por força bruta offline se alguém copiar o arquivo, e malware ou outra pessoa com acesso à sua sessão pode capturar a senha quando você digitá-la.
- Faça **backup do arquivo cifrado** em local seguro — se o arquivo sumir ou corromper, os itens somem com ele.

## Como a criptografia funciona (resumo honesto)

Somente biblioteca padrão do Python 3.10+:

- **PBKDF2-HMAC-SHA256** com salt aleatório de 16 bytes e **600.000 iterações** deriva a chave mestra da senha mestra (digitada via `getpass`: nunca como argumento, nunca registrada).
- **HKDF** (extração + expansão com HMAC-SHA256) separa duas chaves independentes: cifragem e autenticação.
- **Cifragem em fluxo**: keystream de blocos `HMAC-SHA256(chave, nonce || contador)` por XOR; **salt e nonce novos e aleatórios a cada gravação**.
- **Encrypt-then-MAC**: HMAC-SHA256 sobre versão, iterações, salt, nonce e ciphertext, verificado em **tempo constante antes de decifrar**. Senha errada e arquivo adulterado dão o mesmo erro, sem vazar qual aconteceu.
- Arquivo gravado de forma atômica (temporário + renomeação) e com permissão **0600** (só o dono lê) quando o sistema permite.

Detalhes e formato do arquivo em `docs/architecture.md`.

## Instalação

Requer apenas **Python 3.10+** — nenhuma dependência externa, nada para instalar com pip.

```bash
git clone https://github.com/AllisonGrativol/cofre-de-senhas-local.git
cd cofre-de-senhas-local
python3 src/main.py --help
```

## Uso

O arquivo padrão é `cofre.json` na pasta atual; use `--arquivo` em qualquer comando para outro caminho. Senhas são sempre digitadas no terminal, sem eco — nunca passe senha como argumento.

### 1. Criar o cofre e guardar um item (exemplo com dados fictícios)

```bash
python3 src/main.py iniciar
# Crie a senha mestra do cofre:        (digitação oculta)
# Repita a senha mestra para confirmar: (digitação oculta)
# Cofre criado em cofre.json (vazio, cifrado).
# Guarde a senha mestra: sem ela não há recuperação.

python3 src/main.py adicionar email-de-estudos --usuario aluno.exemplo --url https://exemplo.invalid
# Senha mestra:                         (digitação oculta)
# Senha do item 'email-de-estudos':     (digitação oculta)
# Item 'email-de-estudos' gravado no cofre cifrado.
```

### 2. Listar (só nomes) e mostrar um item

Saídas reais de um cofre temporário com dados fictícios, executadas em 2026-12-17:

```bash
python3 src/main.py listar
# Itens no cofre (1):
#   email-de-estudos

python3 src/main.py mostrar email-de-estudos
# Nome: email-de-estudos
# Usuário: aluno.exemplo
# Senha: senha-ficticia-do-email
# URL: https://exemplo.invalid
```

`listar` nunca mostra senhas; `mostrar` exibe um item por vez, só depois da senha mestra. Senha mestra errada (ou arquivo adulterado) recusa sem decifrar nada:

```text
Erro: senha mestra incorreta ou arquivo adulterado/corrompido (a autenticação MAC não conferiu). Nada foi decifrado.
```

### 3. Remover e trocar a senha mestra

```bash
python3 src/main.py remover email-de-estudos --confirmar
# sem --confirmar, nada é removido

python3 src/main.py trocar-senha-mestra
# pede a senha atual e a nova duas vezes; regrava com salt e nonce novos
```

Outras proteções do fluxo: `iniciar` nunca sobrescreve um cofre existente; `adicionar` recusa nome repetido sem `--substituir`; a senha mestra precisa de pelo menos 8 caracteres (prefira uma frase longa e única).

## Testes

17 testes com `unittest` (biblioteca padrão), **sem rede**, com arquivos temporários e senhas fictícias: ida e volta da cifragem, texto claro ausente do arquivo, salt/nonce novos a cada gravação, **senha mestra errada**, **adulteração de ciphertext/MAC/salt/nonce/iterações detectada**, permissão 0600 e o fluxo completo da CLI (incluindo troca de senha mestra). Nos testes as iterações do PBKDF2 são reduzidas para rodar rápido; o padrão real de 600.000 é conferido por um teste próprio:

```bash
python3 -m unittest discover -s tests -v
# Ran 17 tests ... OK
```

## Limites honestos

- **Não auditado**: primitivas padrão bem combinadas para estudo, mas sem auditoria externa. Para senhas reais importantes, gerenciador auditado.
- **Sem recuperação** da senha mestra e sem sincronização entre dispositivos — é um arquivo local; backup é com você.
- Não há bloqueio automático por tempo, gerador de senhas, preenchimento no navegador nem proteção contra malware/teclado capturado na sua sessão.
- `mostrar` imprime a senha no terminal (fica no histórico de rolagem da tela) — use em ambiente privado e feche/limpe o terminal depois.
- A força real é a da sua senha mestra: com o arquivo em mãos, um atacante testa palpites offline; o PBKDF2 com 600 mil iterações torna cada palpite caro, mas não salva senha fraca ou reutilizada.

## Estrutura

```text
.
├── assets/banner.svg
├── docs/architecture.md
├── src/main.py          # CLI + criptografia (biblioteca padrão)
├── tests/test_main.py   # 17 testes, sem rede
├── PROMPT-MUSE.md
├── .gitignore           # ignora também o arquivo do cofre
├── LICENSE
└── README.md
```

## Roadmap

- [x] Definir o menor caso de uso funcional
- [x] Implementar o núcleo com testes
- [x] Adicionar exemplo reproduzível de uso (cofre temporário fictício)
- [x] Revisar segurança, privacidade e limites (MAC, permissões, avisos)
- [ ] Gerador de senhas fortes embutido ao adicionar item
- [ ] Exportação/importação cifrada para backup assistido

## PROMPT PARA COLOCAR NO MUSE

Copie o texto abaixo e cole no Muse para ele instalar, implementar, testar e deixar esta ferramenta funcionando no seu computador:

```text
Muse, instale e deixe funcionando neste computador a ferramenta Cofre de Senhas Local.

Repositório: https://github.com/AllisonGrativol/cofre-de-senhas-local
O que ela é: Estudo de cofre de senhas offline com criptografia, para aprender como proteger segredos no próprio computador.
Topics do projeto: python, cybersecurity, encryption, password-manager, educacao

Faça tudo, nesta ordem, sem pular etapa:

1. ANALISE O REPOSITÓRIO INTEIRO antes de programar: README.md, docs/architecture.md, descrição, topics e estrutura de pastas. Entenda qual é a ferramenta, para quem ela serve e qual é o menor funcionamento real e útil dela. Se algo estiver ambíguo, escolha a opção mais simples e segura e me diga o que escolheu.

2. IMPLEMENTE O CÓDIGO COMPLETO E FUNCIONAL dentro de src/, certinho e organizado: ponto de entrada claro (ex.: src/main.py ou CLI equivalente), código limpo e comentado em português onde ajudar, mensagens de erro claras, sem senha/token/dado pessoal no código, e requirements.txt ou pyproject.toml quando houver dependências (prefira biblioteca padrão e ferramentas gratuitas). Nada de código de mentira, função vazia ou "TODO" no caminho principal.

3. CRIE TESTES em tests/ cobrindo o caminho principal e os erros mais comuns, e RODE os testes até todos passarem. Se um teste falhar, corrija o código, não o teste só para passar.

4. INSTALE A FERRAMENTA NESTE COMPUTADOR: baixe/clone o repositório, instale as dependências, configure o que for preciso e deixe um comando ou atalho pronto para eu usar. Peça minha confirmação antes de instalar algo fora da pasta do projeto ou que peça permissão de administrador, e não apague meus arquivos.

5. DOCUMENTE INSTALAÇÃO E USO passo a passo no README, em português brasileiro simples, com exemplos reais de comando (entrada e saída esperada), para qualquer pessoa saber utilizar a ferramenta certinho sem precisar adivinhar nada. Atualize o README somente com o que foi realmente implementado e testado — nunca apresente como pronto algo que não funciona.

6. ORGANIZE AS IMAGENS: mantenha o banner em assets/banner.svg referenciado no topo do README e, quando fizer sentido, adicione diagrama ou imagem de exemplo em assets/ explicando o fluxo da ferramenta. Deixe a estrutura profissional: README, PROMPT-MUSE.md, docs/architecture.md, LICENSE, .gitignore, src/, tests/ e assets/.

SEGURANÇA E ÉTICA: esta é uma ferramenta educacional/defensiva. Ela só pode ser usada em sistemas próprios, laboratório local ou alvos com autorização expressa e escopo documentado. Não implemente função para invadir, danificar, roubar dados ou burlar proteção de terceiros; inclua esse aviso no README e, quando fizer sentido, uma confirmação de autorização antes de executar.

7. VERIFIQUE EXECUTANDO DE VERDADE: rode a ferramenta com um exemplo real, mostre a saída, rode os testes de novo e só considere pronto quando funcionar. No final, me entregue um resumo curto: o que a ferramenta faz, onde ficou instalada, o comando para usar, o que foi testado e passou, e como desinstalar se eu quiser.

Meta: sair de repositório só organizado para ferramenta nota 10 — funcionando, testada, documentada e bonita.

AUTONOMIA TOTAL (prompt único): este é um super prompt de ponta a ponta — eu mando uma vez só e você faz tudo lá dentro, sem eu precisar mandar vários comandos depois. Não pare no meio, não faça perguntas desnecessárias e decida sozinho todos os detalhes razoáveis (estrutura, nomes de arquivos, biblioteca gratuita, formato de saída). Só pare e me pergunte se houver bloqueio real de permissão/segurança ou uma decisão que só eu posso tomar. Se uma etapa falhar, tente outra forma segura antes de desistir, e continue até a ferramenta estar funcionando e testada.
```

## Licença

MIT. Consulte `LICENSE`.
