# Usuários do ecossistema no Aggilli Conecta

O Controle (Usuários e acesso › Ecossistema) gere os técnicos do Conecta pelo protocolo comum
`aggilli-ecossistema-v1`, o mesmo do Pulse, do Obras e do MG. O protocolo próprio de licença
(`POST /api/aggilli/controle`, `aggilli-conecta-clientes-v1`) continua igual e independente.

## Ligar

- `CONTROLE_ECOSSISTEMA_CHAVE=<chave pública Ed25519 do ecossistema, base64url, 43 caracteres>` no contêiner.
  Sem ela (ou com valor inválido) todas as rotas respondem 404.
- No Caddy, o trecho `@ecossistema_rota` de `Caddyfile.trecho`: só o IP do Controle chega em `/v1/ecossistema/*`
  (a assinatura é a segunda trava), corpo até 16 KiB.
- No Controle: `CONTROLE_ECOSSISTEMA_CONECTA_URL=https://conecta.aggillintelligence.com.br`
  (o Controle chama `URL + /v1/ecossistema/...`).

## Assinatura

Mensagem Ed25519, linhas unidas por `\n`:
`aggilli-ecossistema-v1`, `conecta`, `<MÉTODO>`, `<caminho a partir de /ecossistema, com ?query>`, `<data unix>`,
`<nonce>`, `<ator>`, `<sha256 hex do corpo>`. Cabeçalhos `X-Aggilli-Data`, `X-Aggilli-Nonce`, `X-Aggilli-Ator`,
`X-Aggilli-Assinatura`. Janela de 120 s; cada nonce vale uma vez (tabela `eco_nonces`, limpa após 10 min).
Erros em `{"detail": "..."}`: 401 assinatura/janela/nonce, 404 inexistente, 409 regra, 422 dados.

## Rotas

| Método | Caminho | Observação |
|---|---|---|
| GET | `/v1/ecossistema/perfis` | `{"sistema": "conecta", "perfis": {"tecnico": "Técnico"}}` |
| GET | `/v1/ecossistema/organizacoes` | cada empresa; `slug` = id |
| POST | `.../organizacoes/{org}/suspender` | `{"motivo"}` (5–300); 409 se já suspensa |
| POST | `.../organizacoes/{org}/reativar` | 409 se não suspensa |
| GET | `.../organizacoes/{org}/usuarios` | técnicos não excluídos |
| POST | `.../organizacoes/{org}/usuarios` | `{email, nome, perfil: "tecnico"}` → 201 com `senha_temporaria` |
| PATCH | `.../usuarios/{uid}` | `{perfil}`; só `tecnico` existe |
| POST | `.../usuarios/{uid}/bloquear` e `/liberar` | bloquear derruba as sessões abertas |
| POST | `.../usuarios/{uid}/senha` | nova senha temporária (uma vez na resposta), derruba sessões |
| DELETE | `.../usuarios/{uid}` | `{"id", "excluido": true}` |

`org` e `uid` são texto (`emp_…`, `tec_…`).

## Regras do Conecta

- Técnicos não têm papéis e não há administrador por empresa: o único perfil é `tecnico`, e a regra do
  "último administrador" não se aplica.
- O login do técnico é o e-mail e é único no servidor: um técnico pertence a uma só empresa. Criar com e-mail de
  técnico de outra empresa dá 409. Criar de novo um técnico excluído desta empresa o devolve com senha nova.
- Criar e liberar respeitam o número de técnicos contratados; criar recusa empresa vencida ou cancelada.
- Excluir é lógico (`eco_excluidos`): o histórico de acessos continua mostrando o login do técnico.
- `troca_de_senha_pendente` é sempre `false`: o programa do técnico (RustDesk) não tem tela de troca de senha;
  a senha temporária vale até o Controle gerar outra, como no protocolo de licença.
- Suspensão por inadimplência (`eco_suspensoes`) é separada do cancelamento de licença: nenhum técnico da empresa
  entra, os tokens abertos são apagados (o programa para de autorizar conexões) e o login com a senha certa mostra
  "Acesso suspenso por pendência financeira; fale com a Aggilli." Senha errada continua "Usuário ou senha incorretos."
  Técnicos, licença e dados ficam intactos; reativar devolve o acesso anterior (o técnico entra de novo).
- Auditoria em `eco_auditoria` (ator `controle:<ator>`, ação, empresa, alvo, motivo). Senha nunca é gravada.
