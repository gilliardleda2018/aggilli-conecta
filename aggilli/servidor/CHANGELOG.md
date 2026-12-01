# Changelog do servidor da Aggilli no Conecta

## 01/12/2026

- Usuários do ecossistema: rotas `/v1/ecossistema/...` (`aggilli-ecossistema-v1`) para o Controle listar, criar,
  bloquear, liberar, redefinir senha e excluir técnicos de qualquer empresa. Desligadas sem `CONTROLE_ECOSSISTEMA_CHAVE`.
- Suspensão temporária por inadimplência (`/suspender`, `/reativar`): nenhum técnico da empresa entra e o login mostra
  "Acesso suspenso por pendência financeira; fale com a Aggilli."; técnicos e licença ficam intactos.
- Auditoria das ações do Controle em `eco_auditoria`. Caddy: novo trecho que só deixa o IP do Controle chegar
  em `/v1/ecossistema/*`. O protocolo de licença (`/api/aggilli/controle`) não muda.
