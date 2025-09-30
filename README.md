# API Proxy Express

Proxy para integração com sistema interno de cobrança.

## Configuração

1. Clone o repositório
2. Copie `.env.example` para `.env`
3. Configure as variáveis de ambiente no `.env`
4. Execute `npm install`
5. Execute `npm start`

## Endpoints

- GET `/api/cliente/:cpfCnpj` - Dados do cliente
- GET `/api/cliente/:cpfCnpj/operacoes` - Operações
- GET `/api/cliente/:cpfCnpj/simulacao` - Simulação
- GET `/api/cliente/:cpfCnpj/boleto/:nrAcordo/pdf` - Boleto PDF