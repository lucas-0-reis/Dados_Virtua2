const express = require('express');
const { createProxyMiddleware } = require('http-proxy-middleware');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const cors = require('cors');
const winston = require('winston');
const crypto = require('crypto');
require('dotenv').config();

const app = express();
app.set('trust proxy', 1);

// Configuração de logs
const logger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    winston.format.timestamp(),
    winston.format.errors({ stack: true }),
    winston.format.json()
  ),
  transports: [
    new winston.transports.File({ filename: 'logs/error.log', level: 'error' }),
    new winston.transports.File({ filename: 'logs/combined.log' }),
    new winston.transports.Console({
      format: winston.format.simple()
    })
  ]
});

// Configurações de segurança
const VALID_TOKENS = process.env.VALID_TOKENS?.split(',') || [];
const PDF_ONLY_TOKENS = process.env.PDF_ONLY_TOKENS?.split(',') || [];
const WHITELISTED_IPS = (process.env.WHITELISTED_IPS || '')
  .split(',')
  .map(ip => ip.trim())
  .filter(ip => ip !== '');
const INTERNAL_ENDPOINT = process.env.INTERNAL_ENDPOINT || 'http://192.168.20.8:82';
const INTERNAL_TOKEN = process.env.INTERNAL_TOKEN || '####';
const PORT = process.env.PORT || 3000;

// Middleware de segurança básica
app.use(helmet({
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true
  }
}));

// CORS configurado para origens específicas
app.use(cors({
  origin: function (origin, callback) {
    // Permitir requisições sem origin (ex: Postman, apps mobile)
    if (!origin) return callback(null, true);
    
    // Aqui você pode adicionar os domínios permitidos
    const allowedOrigins = process.env.ALLOWED_ORIGINS?.split(',') || ['https://simples.desk'];
    
    if (allowedOrigins.indexOf(origin) !== -1) {
      callback(null, true);
    } else {
      callback(new Error('Não permitido pelo CORS'));
    }
  },
  credentials: true
}));

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutos
  max: 1000, // máximo 100 requests por IP por janela de tempo
  message: {
    error: 'Muitas requisições deste IP, tente novamente em 15 minutos.'
  },
  standardHeaders: true,
  legacyHeaders: false,
});

// Rate limiting mais restritivo para endpoint de dados
const strictLimiter = rateLimit({
  windowMs: 1 * 60 * 1000, // 1 minuto
  max: 100, // máximo 10 requests por minuto
  message: {
    error: 'Rate limit excedido para consulta de dados. Máximo 10 requests por minuto.'
  }
});

app.use(limiter);
app.use(express.json());

// Middleware de validação de IP
const validateIP = (req, res, next) => {
  const clientIP = req.ip || req.connection.remoteAddress || req.socket.remoteAddress;
  const realIP = req.headers['x-forwarded-for'] || clientIP;
  
  console.log('');
  logger.info(`Requisição recebida de IP: ${realIP}`);
  
  // Se houver whitelist configurada, validar
  if (WHITELISTED_IPS.length > 0 && !WHITELISTED_IPS.includes(realIP)) {
    logger.warn(`IP não autorizado tentou acesso: ${realIP}`);
    return res.status(403).json({ 
      error: 'IP não autorizado',
      debug: {
        yourIP: realIP,
        whitelistedIPs: WHITELISTED_IPS
      }
    });
  }
  
  req.clientIP = realIP;
  next();
};

// Middleware de validação de token
const validateToken = (req, res, next) => {
  const token = req.headers.authorization?.replace('Bearer ', '') || req.query.token;

  if (!token) return res.status(401).json({ error: 'Token de acesso obrigatório' });

  if (VALID_TOKENS.includes(token)) {
    req.tokenType = 'full';
    return next();
  }

  if (PDF_ONLY_TOKENS.includes(token)) {
    req.tokenType = 'pdfOnly';
    return next();
  }

  return res.status(401).json({ error: 'Token inválido' });
};

// Middleware de validação de CPF/CNPJ
const validateCpfCnpj = (req, res, next) => {
  const cpfCnpj = req.query.cpfCnpj || req.params.cpfCnpj;
  
  if (!cpfCnpj) {
    return res.status(400).json({ error: 'CPF/CNPJ é obrigatório' });
  }
  
  // Validação básica de formato (apenas números, 11 ou 14 dígitos)
  const cleanCpfCnpj = cpfCnpj.replace(/\D/g, '');
  if (cleanCpfCnpj.length !== 11 && cleanCpfCnpj.length !== 14) {
    return res.status(400).json({ error: 'CPF/CNPJ deve ter 11 ou 14 dígitos' });
  }
  
  req.cleanCpfCnpj = cleanCpfCnpj;
  next();
};

// Cache simples em memória (para produção, considere Redis)
const cache = new Map();
const CACHE_TTL = 5 * 60 * 1000; // 5 minutos

const getCacheKey = (cpfCnpj, action = 'customer') => `${action}_${cpfCnpj}`;

// Middleware de cache com suporte a parâmetros complexos para simulação
const checkCache = (action = 'customer') => {
  return (req, res, next) => {
    let cacheKey;
    
    if (action === 'simulation') {
      // Para simulação, criar chave baseada em todos os parâmetros
      const simulationParams = [
        req.cleanCpfCnpj,
        req.query.banco || 'no_banco',
        req.query.operacoes || 'no_operacoes',
        req.query.condicoes || 'no_condicoes',
        req.query.dataPrimeiraParcela || 'no_data',
        req.query.percEntrada || 'no_entrada',
        req.query.percDesconto || 'no_desconto'
      ].join('_');
      cacheKey = getCacheKey(simulationParams, 'simulation');
    } else {
      cacheKey = getCacheKey(req.cleanCpfCnpj, action);
    }
    
    const cached = cache.get(cacheKey);
    
    if (cached && (Date.now() - cached.timestamp) < CACHE_TTL) {
      logger.info(`Cache hit para ${action} - CPF/CNPJ: ${req.cleanCpfCnpj}`);
      if (action === 'simulation') {
        logger.info(`Parâmetros do cache: ${JSON.stringify(cached.params || {})}`);
      }
      return res.json(cached.data);
    }
    
    next();
  };
};

const extractLabelResumo = (labelCompleto) => {
  if (labelCompleto?.startsWith('Parcelado em ')) {
    const resumo = labelCompleto.substring(13); // a partir do 14º caractere (índice 13)
    const match = resumo.match(/^(\d+)x\s+de\s+(R\$[\d.,]+)/i);
    const parcelas = match?.[1] || null;
    const valorParcela = match?.[2] || null;
    return { resumo };
  }

  return { resumo: labelCompleto };
};



// Função genérica para fazer requisições ao endpoint interno
const fetchData = async (cpfCnpj, action) => {
  const axios = require('axios');
  
  try {
    const url = `${INTERNAL_ENDPOINT}/src_cobranca_novo/integracao/servidorRestMercadoWeb.php`;
    const params = {
      acao: action,
      cpfCnpj: cpfCnpj,
      token: INTERNAL_TOKEN
    };
    
    const response = await axios.get(url, { 
      params,
      timeout: 10000 // 10 segundos de timeout
    });
    
    return response.data;
  } catch (error) {
    logger.error(`Erro ao consultar endpoint interno (${action}): ${error.message}`);
    throw error;
  }
};


// Função para processar estatísticas dos bancos
const processarEstatisticasBancos = (operationsData) => {
  // Verificar se há contratos na resposta
  if (!operationsData || !operationsData.contratos || !Array.isArray(operationsData.contratos)) {
    return {
      ...operationsData,
      estatisticasBancos: {
        quantidadeBancosUnicos: 0,
        bancosUnicos: [],
        totalContratos: 0
      }
    };
  }

  // Usar Map para contar ocorrências de cada banco
  const bancosMap = new Map();
  
  operationsData.contratos.forEach(contrato => {
    const codigoBanco = contrato.codigoBanco;
    const descricaoBanco = contrato.descricaoBanco;
    
    if (codigoBanco) {
      if (bancosMap.has(codigoBanco)) {
        // Incrementar contador
        bancosMap.get(codigoBanco).quantidade++;
      } else {
        // Adicionar novo banco
        bancosMap.set(codigoBanco, {
          codigoBanco: codigoBanco,
          descricaoBanco: descricaoBanco || 'Não informado',
          quantidade: 1
        });
      }
    }
  });

  // Converter Map para array
  const bancosUnicos = Array.from(bancosMap.values());

  // Adicionar estatísticas aos dados originais
  return {
    ...operationsData,
    estatisticasBancos: {
      quantidadeBancosUnicos: bancosUnicos.length,
      bancosUnicos: bancosUnicos,
      totalContratos: operationsData.contratos.length
    }
  };
};


// Função específica para dados do cliente (mantida para compatibilidade)
const fetchCustomerData = async (cpfCnpj) => {
  return fetchData(cpfCnpj, 'obterDadosCliente');
};

// Função específica para operações do cliente
const fetchCustomerOperations = async (cpfCnpj) => {
  return fetchData(cpfCnpj, 'obterOperacoesCliente');
};

// FUNÇÃO DE SIMULAÇÃO TAMBÉM CORRIGIDA
const fetchSimulationConditions = async (params) => {
  const axios = require('axios');
  
  try {
    const url = `${INTERNAL_ENDPOINT}/src_cobranca_novo/integracao/servidorRestMercadoWeb.php`;
    
    // Montar parâmetros NA ORDEM EXATA EXIGIDA pela API interna
    // ORDEM OBRIGATÓRIA: acao, cpfCnpj, banco, operacoes, condicoes, dataPrimeiraParcela, percEntrada, percDesconto, token
    const queryParams = {};
    
    // 1. Ação (sempre primeiro)
    queryParams.acao = 'simularCondicoes';
    
    // 2. CPF/CNPJ (sempre segundo)
    queryParams.cpfCnpj = params.cpfCnpj;
    
    // 3. Banco (se fornecido)
    if (params.banco && params.banco.trim() !== '') {
      queryParams.banco = params.banco;
    }
    
    // 4. Operações (se fornecido)
    if (params.operacoes && params.operacoes.trim() !== '') {
      queryParams.operacoes = params.operacoes;
    }
    
    // 5. Condições (se fornecido)
    if (params.condicoes && params.condicoes.trim() !== '') {
      queryParams.condicoes = params.condicoes;
    }
    
    // 6. Data primeira parcela (se fornecido)
    if (params.dataPrimeiraParcela && params.dataPrimeiraParcela.trim() !== '') {
      queryParams.dataPrimeiraParcela = params.dataPrimeiraParcela;
    }
    
    // 7. Percentual entrada (se fornecido)
    if (params.percEntrada && params.percEntrada.trim() !== '') {
      queryParams.percEntrada = params.percEntrada;
    }
    
    // 8. Percentual desconto (se fornecido)
    if (params.percDesconto && params.percDesconto.trim() !== '') {
      queryParams.percDesconto = params.percDesconto;
    }
    
    // 9. Token (SEMPRE POR ÚLTIMO)
    queryParams.token = INTERNAL_TOKEN;

    const response = await axios.get(url, { 
      params: queryParams,
      timeout: 30000, // Aumentar timeout para 30 segundos
      headers: {
        'User-Agent': 'API-Proxy/1.0'
      },
      // Configurações adicionais para debugging
      validateStatus: function (status) {
        return status >= 200 && status < 500; // Aceitar códigos de erro para debug
      }
    });
    
    // Verificar se o status é de sucesso
    if (response.status !== 200) {
      logger.error(`Erro HTTP ${response.status}: ${response.statusText}`);
      logger.error(`Resposta de erro:`, response.data);
      throw new Error(`Erro HTTP ${response.status}: ${response.statusText}`);
    }
    
    // Verificar se há dados na resposta
    if (response.data === null || response.data === undefined) {
      logger.error(`Resposta vazia do servidor interno`);
      throw new Error('Servidor interno retornou resposta vazia');
    }
    
    // Se a resposta for uma string, tentar fazer parse
    let parsedData = response.data;
    if (typeof response.data === 'string') {
      try {
        parsedData = JSON.parse(response.data);
        logger.info(`JSON parseado com sucesso:`, parsedData);
      } catch (parseError) {
        logger.error(`Erro ao fazer parse do JSON: ${parseError.message}`);
        logger.error(`Conteúdo da string: "${response.data}"`);
        
        // Se não for JSON válido, retornar como texto
        return {
          tipo: 'texto',
          conteudo: response.data,
          aviso: 'Resposta não é um JSON válido'
        };
      }
    }
    
    // Verificar se a resposta contém erro
    if (parsedData && typeof parsedData === 'object' && parsedData.erro) {
      logger.error(`Erro retornado pelo servidor interno: ${parsedData.erro}`);
      throw new Error(`Erro do servidor interno: ${parsedData.erro}`);
    }

    return parsedData;
    
  } catch (error) {
    console.log('');
    logger.error(`=== SIMULAÇÃO - ERRO COMPLETO ===`);
    console.log('');
    logger.error(`Tipo do erro: ${error.constructor.name}`);
    logger.error(`Mensagem: ${error.message}`);
    logger.error(`Código: ${error.code}`);
    logger.error(`Stack: ${error.stack}`);
    
    if (error.response) {
      console.log('');
      logger.error(`=== DETALHES DA RESPOSTA DE ERRO ===`);
      console.log('');
      logger.error(`Status: ${error.response.status}`);
      logger.error(`Headers:`, error.response.headers);
      logger.error(`Data:`, error.response.data);
    } else if (error.request) {
      console.log('');
      logger.error(`=== ERRO DE REQUISIÇÃO ===`);
      console.log('');
      logger.error(`Nenhuma resposta recebida`);
      logger.error(`Request config:`, error.config);
    }
    
    throw error;
  }
};



// Função específica para finalizar negociação
const fetchFinalizarNegociacao = async (params) => {
  const axios = require('axios');
  
  try {
    const url = `${INTERNAL_ENDPOINT}/src_cobranca_novo/integracao/servidorRestMercadoWeb.php`;
    
    // Montar parâmetros NA ORDEM EXATA EXIGIDA pela API interna
    // ORDEM OBRIGATÓRIA: acao, cpfCnpj, banco, operacoes, condicoes, dataPrimeiraParcela, percEntrada, percDesconto, token, usuario
    const queryParams = {};
    
    // 1. Ação (sempre primeiro)
    queryParams.acao = 'finalizarNegociacao';
    
    // 2. CPF/CNPJ (sempre segundo)
    queryParams.cpfCnpj = params.cpfCnpj;
    
    // 3. Banco (se fornecido)
    if (params.banco && params.banco.trim() !== '') {
      queryParams.banco = params.banco;
    }
    
    // 4. Operações (se fornecido)
    if (params.operacoes && params.operacoes.trim() !== '') {
      queryParams.operacoes = params.operacoes;
    }
    
    // 5. Condições (se fornecido)
    if (params.condicoes && params.condicoes.trim() !== '') {
      queryParams.condicoes = params.condicoes;
    }
    
    // 6. Data primeira parcela (se fornecido)
    if (params.dataPrimeiraParcela && params.dataPrimeiraParcela.trim() !== '') {
      queryParams.dataPrimeiraParcela = params.dataPrimeiraParcela;
    }
    
    // 7. Percentual entrada (se fornecido)
    if (params.percEntrada && params.percEntrada.trim() !== '') {
      queryParams.percEntrada = params.percEntrada;
    }
    
    // 8. Percentual desconto (se fornecido)
    if (params.percDesconto && params.percDesconto.trim() !== '') {
      queryParams.percDesconto = params.percDesconto;
    }
    
    // 9. Token (SEMPRE POR ÚLTIMO)
    queryParams.token = INTERNAL_TOKEN;
    
    // 10. Usuario (se fornecido)
    if (params.usuario && params.usuario.trim() !== '') {
      queryParams.usuario = params.usuario;
    }

    const response = await axios.get(url, { 
      params: queryParams,
      timeout: 30000, // Timeout de 30 segundos
      headers: {
        'User-Agent': 'API-Proxy/1.0'
      },
      // Configurações adicionais para debugging
      validateStatus: function (status) {
        return status >= 200 && status < 500; // Aceitar códigos de erro para debug
      }
    });
    
    // Verificar se o status é de sucesso
    if (response.status !== 200) {
      logger.error(`Erro HTTP ${response.status}: ${response.statusText}`);
      logger.error(`Resposta de erro:`, response.data);
      throw new Error(`Erro HTTP ${response.status}: ${response.statusText}`);
    }
    
    // Verificar se há dados na resposta
    if (response.data === null || response.data === undefined) {
      logger.error(`Resposta vazia do servidor interno`);
      throw new Error('Servidor interno retornou resposta vazia');
    }
    
    // Se a resposta for uma string, tentar fazer parse
    let parsedData = response.data;
    if (typeof response.data === 'string') {
      try {
        parsedData = JSON.parse(response.data);
        logger.info(`JSON parseado com sucesso:`, parsedData);
      } catch (parseError) {
        logger.error(`Erro ao fazer parse do JSON: ${parseError.message}`);
        logger.error(`Conteúdo da string: "${response.data}"`);
        
        // Se não for JSON válido, retornar como texto
        return {
          tipo: 'texto',
          conteudo: response.data,
          aviso: 'Resposta não é um JSON válido'
        };
      }
    }
    
    // Verificar se a resposta contém erro
    if (parsedData && typeof parsedData === 'object' && parsedData.erro) {
      logger.error(`Erro retornado pelo servidor interno: ${parsedData.erro}`);
      throw new Error(`Erro do servidor interno: ${parsedData.erro}`);
    }
    
    logger.info(`Dados finais processados:`, parsedData);
    
    return parsedData;
    
  } catch (error) {
    logger.error(`=== FINALIZAÇÃO NEGOCIAÇÃO - ERRO COMPLETO ===`);
    logger.error(`Tipo do erro: ${error.constructor.name}`);
    logger.error(`Mensagem: ${error.message}`);
    logger.error(`Código: ${error.code}`);
    logger.error(`Stack: ${error.stack}`);
    
    if (error.response) {
      console.log('');
      logger.error(`=== DETALHES DA RESPOSTA DE ERRO ===`);
      console.log('');
      logger.error(`Status: ${error.response.status}`);
      logger.error(`Headers:`, error.response.headers);
      logger.error(`Data:`, error.response.data);
    } else if (error.request) {
      console.log('');
      logger.error(`=== ERRO DE REQUISIÇÃO ===`);
      console.log('');
      logger.error(`Nenhuma resposta recebida`);
      logger.error(`Request config:`, error.config);
    }
    
    throw error;
  }
};

// Função específica para retornar boleto em base64
const fetchBoletoBase64 = async (cpfCnpj, nrAcordo) => {
  const axios = require('axios');
  
  try {
    const url = `${INTERNAL_ENDPOINT}/src_cobranca_novo/integracao/servidorRestMercadoWeb.php`;
    
    // Montar parâmetros NA ORDEM EXATA EXIGIDA pela API interna
    // ORDEM OBRIGATÓRIA: acao, cpfCnpj, nrAcordo, token
    const queryParams = {};
    
    // 1. Ação (sempre primeiro)
    queryParams.acao = 'retornarBoletoBase64';
    
    // 2. CPF/CNPJ (sempre segundo)
    queryParams.cpfCnpj = cpfCnpj;
    
    // 3. Número do acordo
    queryParams.nrAcordo = nrAcordo;
    
    // 4. Token (SEMPRE POR ÚLTIMO)
    queryParams.token = INTERNAL_TOKEN;

    const response = await axios.get(url, { 
      params: queryParams,
      timeout: 30000, // Timeout de 30 segundos
      headers: {
        'User-Agent': 'API-Proxy/1.0'
      },
      // Configurações adicionais para debugging
      validateStatus: function (status) {
        return status >= 200 && status < 500; // Aceitar códigos de erro para debug
      }
    });
    
    // Verificar se o status é de sucesso
    if (response.status !== 200) {
      logger.error(`Erro HTTP ${response.status}: ${response.statusText}`);
      logger.error(`Resposta de erro:`, response.data);
      throw new Error(`Erro HTTP ${response.status}: ${response.statusText}`);
    }
    
    // Verificar se há dados na resposta
    if (response.data === null || response.data === undefined) {
      logger.error(`Resposta vazia do servidor interno`);
      throw new Error('Servidor interno retornou resposta vazia');
    }
    
    // Se a resposta for uma string, tentar fazer parse
    let parsedData = response.data;
    if (typeof response.data === 'string') {
      try {
        parsedData = JSON.parse(response.data);
        logger.info(`JSON parseado com sucesso`);
      } catch (parseError) {
        logger.error(`Erro ao fazer parse do JSON: ${parseError.message}`);
        logger.error(`Conteúdo da string: "${response.data}"`);
        
        // Se não for JSON válido, retornar como texto
        return {
          tipo: 'texto',
          conteudo: response.data,
          aviso: 'Resposta não é um JSON válido'
        };
      }
    }
    
    // Verificar se a resposta contém erro
    if (parsedData && typeof parsedData === 'object' && parsedData.erro) {
      logger.error(`Erro retornado pelo servidor interno: ${parsedData.erro}`);
      throw new Error(`Erro do servidor interno: ${parsedData.erro}`);
    }
    

    logger.info(`Boleto gerado com sucesso para acordo: ${nrAcordo}`);
    
    return parsedData;
    
  } catch (error) {
    console.log('');
    logger.error(`=== BOLETO BASE64 - ERRO COMPLETO ===`);
    console.log('');
    logger.error(`Tipo do erro: ${error.constructor.name}`);
    logger.error(`Mensagem: ${error.message}`);
    logger.error(`Código: ${error.code}`);
    logger.error(`Stack: ${error.stack}`);
    
    if (error.response) {
      console.log('');
      logger.error(`=== DETALHES DA RESPOSTA DE ERRO ===`);
      console.log('');
      logger.error(`Status: ${error.response.status}`);
      logger.error(`Headers:`, error.response.headers);
      logger.error(`Data:`, error.response.data);
    } else if (error.request) {
      console.log('');
      logger.error(`=== ERRO DE REQUISIÇÃO ===`);
      console.log('');
      logger.error(`Nenhuma resposta recebida`);
      logger.error(`Request config:`, error.config);
    }
    
    throw error;
  }
};

// Middleware de validação de número de acordo
const validateNrAcordo = (req, res, next) => {
  const nrAcordo = req.query.nrAcordo || req.params.nrAcordo;
  
  if (!nrAcordo) {
    return res.status(400).json({ error: 'Número do acordo é obrigatório' });
  }
  
  // Validação básica de formato (apenas números)
  const cleanNrAcordo = nrAcordo.toString().replace(/\D/g, '');
  if (cleanNrAcordo.length === 0) {
    return res.status(400).json({ error: 'Número do acordo deve conter apenas números' });
  }
  
  req.cleanNrAcordo = cleanNrAcordo;
  next();
};

// Endpoint principal para consulta de clientes
app.get('/api/cliente/:cpfCnpj', 
  validateIP,
  validateToken,
  strictLimiter,
  validateCpfCnpj,
  checkCache('customer'),
  async (req, res) => {
    try {
      const customerData = await fetchCustomerData(req.cleanCpfCnpj);
      
      // Salvar no cache
      const cacheKey = getCacheKey(req.cleanCpfCnpj, 'customer');
      cache.set(cacheKey, {
        data: customerData,
        timestamp: Date.now()
      });
      
      logger.info(`Consulta de dados do cliente realizada com sucesso para CPF/CNPJ: ${req.cleanCpfCnpj}`);
      console.log('')

      res.json(customerData);
    } catch (error) {
      logger.error(`Erro na consulta de dados do cliente: ${error.message}`);
      
      if (error.code === 'ECONNREFUSED' || error.code === 'ETIMEDOUT') {
        res.status(503).json({ error: 'Serviço temporariamente indisponível' });
      } else if (error.response?.status === 404) {
        res.status(404).json({ error: 'Cliente não encontrado' });
      } else {
        res.status(500).json({ error: 'Erro interno do servidor' });
      }
    }
  }
);

// Endpoint para consulta de operações do cliente
app.get('/api/cliente/:cpfCnpj/operacoes', 
  validateIP,
  validateToken,
  strictLimiter,
  validateCpfCnpj,
  checkCache('operations'),
  async (req, res) => {
  if (req.tokenType !== 'full') return res.status(403).json({ error: 'Acesso não autorizado para este endpoint' });
    try {
      const operationsData = await fetchCustomerOperations(req.cleanCpfCnpj);
      
      // NOVO: Processar estatísticas dos bancos
      const processedData = processarEstatisticasBancos(operationsData);
      
      // Salvar no cache (agora com os dados processados)
      const cacheKey = getCacheKey(req.cleanCpfCnpj, 'operations');
      cache.set(cacheKey, {
        data: processedData, // Salvar dados processados no cache
        timestamp: Date.now()
      });
      
      // Log da consulta (sem dados sensíveis)
      logger.info(`Consulta de operações do cliente realizada com sucesso para CPF/CNPJ: ${req.cleanCpfCnpj}`);
      logger.info(`Estatísticas: ${processedData.estatisticasBancos.quantidadeBancosUnicos} bancos únicos, ${processedData.estatisticasBancos.totalContratos} contratos`);
      console.log('')

      res.json(processedData);
    } catch (error) {
      logger.error(`Erro na consulta de operações do cliente: ${error.message}`);
      
      if (error.code === 'ECONNREFUSED' || error.code === 'ETIMEDOUT') {
        res.status(503).json({ error: 'Serviço temporariamente indisponível' });
      } else if (error.response?.status === 404) {
        res.status(404).json({ error: 'Operações não encontradas para este cliente' });
      } else {
        res.status(500).json({ error: 'Erro interno do servidor' });
      }
    }
  }
);


// ENDPOINT DE SIMULAÇÃO CORRIGIDO
app.get('/api/cliente/:cpfCnpj/simulacao', 
  validateIP,
  validateToken,
  strictLimiter,
  validateCpfCnpj,
  checkCache('simulation'),
  async (req, res) => {
  if (req.tokenType !== 'full') return res.status(403).json({ error: 'Acesso não autorizado para este endpoint' });
    try {      
      // Extrair parâmetros - CORREÇÃO AQUI: verificar se o valor existe e não é string vazia
      const simulationParams = {
        cpfCnpj: req.cleanCpfCnpj,
        banco: req.query.banco && req.query.banco.trim() !== '' ? req.query.banco : '',
        operacoes: req.query.operacoes && req.query.operacoes.trim() !== '' ? req.query.operacoes : '',
        condicoes: req.query.condicoes && req.query.condicoes.trim() !== '' ? req.query.condicoes : '',
        dataPrimeiraParcela: req.query.dataPrimeiraParcela && req.query.dataPrimeiraParcela.trim() !== '' ? req.query.dataPrimeiraParcela : '',
        percEntrada: req.query.percEntrada && req.query.percEntrada.trim() !== '' ? req.query.percEntrada : '',
        percDesconto: req.query.percDesconto && req.query.percDesconto.trim() !== '' ? req.query.percDesconto : ''
      };
      
      logger.info(`Parâmetros processados:`, simulationParams);
      
      // VALIDAÇÃO ADICIONAL: verificar se parâmetros obrigatórios estão presentes
      if (!simulationParams.condicoes) {
        logger.warn(`Parâmetro 'condicoes' obrigatório não fornecido`);
        return res.status(400).json({
          error: 'Parâmetro obrigatório ausente',
          details: 'O parâmetro "condicoes" é obrigatório para simulação',
          exemplo: '/api/cliente/12345678901/simulacao?condicoes=1&banco=2000'
        });
      }
      
      // Fazer a requisição
      const simulationData = await fetchSimulationConditions(simulationParams);
      
      // Salvar no cache
      const cacheParams = [
        req.cleanCpfCnpj,
        simulationParams.banco || 'no_banco',
        simulationParams.operacoes || 'no_operacoes', 
        simulationParams.condicoes || 'no_condicoes',
        simulationParams.dataPrimeiraParcela || 'no_data',
        simulationParams.percEntrada || 'no_entrada',
        simulationParams.percDesconto || 'no_desconto'
      ].join('_');
      
      const cacheKey = getCacheKey(cacheParams, 'simulation');
      cache.set(cacheKey, {
        data: simulationData,
        params: simulationParams,
        timestamp: Date.now()
      });
      
      logger.info(`Dados retornados: ${JSON.stringify(simulationData)}`);
      console.log('')

      res.json(simulationData);
      
    } catch (error) {
      logger.error(`=== ERRO ENDPOINT SIMULAÇÃO ===`);
      logger.error(`Timestamp: ${new Date().toISOString()}`);
      logger.error(`CPF/CNPJ: ${req.cleanCpfCnpj}`);
      logger.error(`Erro: ${error.message}`);
      logger.error(`Stack: ${error.stack}`);
      
      // Tratamento específico de erros
      if (error.code === 'ECONNREFUSED') {
        res.status(503).json({ 
          error: 'Serviço interno indisponível',
          details: 'Não foi possível conectar ao servidor interno',
          debug: {
            endpoint: INTERNAL_ENDPOINT,
            timestamp: new Date().toISOString()
          }
        });
      } else if (error.code === 'ETIMEDOUT') {
        res.status(504).json({ 
          error: 'Timeout na consulta',
          details: 'Servidor interno demorou muito para responder'
        });
      } else if (error.message.includes('HTTP')) {
        res.status(502).json({ 
          error: 'Erro na comunicação com servidor interno',
          details: error.message
        });
      } else {
        res.status(500).json({ 
          error: 'Erro interno do servidor',
          details: 'Erro não identificado na simulação'
        });
      }
    }
  }
);

app.get('/api/cliente/:cpfCnpj/simulacao2',
  validateIP,
  validateToken,
  strictLimiter,
  validateCpfCnpj,
  async (req, res) => {
    try {
      const simulationParams = {
        cpfCnpj: req.cleanCpfCnpj,
        banco: req.query.banco || '',
        operacoes: req.query.operacoes || '',
        condicoes: req.query.condicoes || '',
        dataPrimeiraParcela: req.query.dataPrimeiraParcela || '',
        percEntrada: req.query.percEntrada || '',
        percDesconto: req.query.percDesconto || ''
      };

      if (!simulationParams.condicoes) {
        return res.status(400).json({
          error: 'Parâmetro obrigatório ausente',
          details: 'O parâmetro "condicoes" é obrigatório',
          exemplo: '/api/cliente/12345678901/simulacao2?condicoes=1&banco=2021'
        });
      }

      const simulationData = await fetchSimulationConditions(simulationParams);

      if (!simulationData?.condicoes || !Array.isArray(simulationData.condicoes) || simulationData.condicoes.length === 0) {
        return res.status(404).json({ error: 'Nenhuma condição encontrada' });
      }

      const labelCompleto = simulationData.condicoes[0].label;
      const { resumo } = extractLabelResumo(labelCompleto);

      return res.json({
        resumo
      });

    } catch (error) {
      logger.error(`Erro no endpoint /simulacao2: ${error.message}`);
      return res.status(500).json({ error: 'Erro interno ao processar a simulação reduzida' });
    }
  }
);



app.get('/api/cliente/:cpfCnpj/finalizar-negociacao', 
  validateIP,
  validateToken,
  strictLimiter,
  validateCpfCnpj,
  async (req, res) => {
    try {
      // Extrair parâmetros do query string
      const finalizacaoParams = {
        cpfCnpj: req.cleanCpfCnpj,
        banco: req.query.banco && req.query.banco.trim() !== '' ? req.query.banco : '',
        operacoes: req.query.operacoes && req.query.operacoes.trim() !== '' ? req.query.operacoes : '',
        condicoes: req.query.condicoes && req.query.condicoes.trim() !== '' ? req.query.condicoes : '',
        dataPrimeiraParcela: req.query.dataPrimeiraParcela && req.query.dataPrimeiraParcela.trim() !== '' ? req.query.dataPrimeiraParcela : '',
        percEntrada: req.query.percEntrada && req.query.percEntrada.trim() !== '' ? req.query.percEntrada : '',
        percDesconto: req.query.percDesconto && req.query.percDesconto.trim() !== '' ? req.query.percDesconto : '',
        usuario: req.query.usuario && req.query.usuario.trim() !== '' ? req.query.usuario : ''
      };
      
      logger.info(`Parâmetros processados:`, finalizacaoParams);
      
      // VALIDAÇÃO ADICIONAL: verificar se parâmetros obrigatórios estão presentes
      if (!finalizacaoParams.condicoes) {
        logger.warn(`Parâmetro 'condicoes' obrigatório não fornecido`);
        return res.status(400).json({
          error: 'Parâmetro obrigatório ausente',
          details: 'O parâmetro "condicoes" é obrigatório para finalizar negociação',
          exemplo: '/api/cliente/12345678901/finalizar-negociacao?condicoes=1&banco=2004'
        });
      }
      
      // Fazer a requisição
      const finalizacaoData = await fetchFinalizarNegociacao(finalizacaoParams);
      
      res.json(finalizacaoData);
      
    } catch (error) {
      logger.error(`=== ERRO ENDPOINT FINALIZAR NEGOCIAÇÃO (GET) ===`);
      logger.error(`Timestamp: ${new Date().toISOString()}`);
      logger.error(`CPF/CNPJ: ${req.cleanCpfCnpj}`);
      logger.error(`Erro: ${error.message}`);
      logger.error(`Stack: ${error.stack}`);
      
      // Tratamento específico de erros
      if (error.code === 'ECONNREFUSED') {
        res.status(503).json({ 
          error: 'Serviço interno indisponível',
          details: 'Não foi possível conectar ao servidor interno',
          debug: {
            endpoint: INTERNAL_ENDPOINT,
            timestamp: new Date().toISOString()
          }
        });
      } else if (error.code === 'ETIMEDOUT') {
        res.status(504).json({ 
          error: 'Timeout na consulta',
          details: 'Servidor interno demorou muito para responder'
        });
      } else if (error.message.includes('HTTP')) {
        res.status(502).json({ 
          error: 'Erro na comunicação com servidor interno',
          details: error.message
        });
      } else {
        res.status(500).json({ 
          error: 'Erro interno do servidor',
          details: 'Erro não identificado na finalização da negociação'
        });
      }
    }
  }
);

// Endpoint para gerar boleto em base64
app.get('/api/cliente/:cpfCnpj/boleto/:nrAcordo', 
  validateIP,
  validateToken,
  strictLimiter,
  validateCpfCnpj,
  validateNrAcordo,
  async (req, res) => {
    try {
      logger.info(`=== INÍCIO ENDPOINT BOLETO BASE64 ===`);
      logger.info(`Timestamp: ${new Date().toISOString()}`);
      logger.info(`CPF/CNPJ: ${req.cleanCpfCnpj}`);
      logger.info(`Número do Acordo: ${req.cleanNrAcordo}`);
      logger.info(`IP: ${req.clientIP}`);
      
      // Fazer a requisição
      const boletoData = await fetchBoletoBase64(req.cleanCpfCnpj, req.cleanNrAcordo);
      
      // Log do sucesso
      logger.info(`=== SUCESSO ENDPOINT BOLETO BASE64 ===`);
      logger.info(`Boleto gerado para acordo: ${req.cleanNrAcordo}`);
      logger.info(`Linha digitável: ${boletoData.linhaDigitavel ? 'Presente' : 'Ausente'}`);
      logger.info(`Código de barras: ${boletoData.codigoBarras ? 'Presente' : 'Ausente'}`);
      logger.info(`Base64: ${boletoData.base64 ? `Presente (${boletoData.base64.length} chars)` : 'Ausente'}`);
      
      res.json(boletoData);
      
    } catch (error) {
      logger.error(`=== ERRO ENDPOINT BOLETO BASE64 ===`);
      logger.error(`Timestamp: ${new Date().toISOString()}`);
      logger.error(`CPF/CNPJ: ${req.cleanCpfCnpj}`);
      logger.error(`Número do Acordo: ${req.cleanNrAcordo}`);
      logger.error(`Erro: ${error.message}`);
      logger.error(`Stack: ${error.stack}`);
      
      // Tratamento específico de erros
      if (error.code === 'ECONNREFUSED') {
        res.status(503).json({ 
          error: 'Serviço interno indisponível',
          details: 'Não foi possível conectar ao servidor interno',
          debug: {
            endpoint: INTERNAL_ENDPOINT,
            timestamp: new Date().toISOString()
          }
        });
      } else if (error.code === 'ETIMEDOUT') {
        res.status(504).json({ 
          error: 'Timeout na consulta',
          details: 'Servidor interno demorou muito para responder'
        });
      } else if (error.message.includes('HTTP')) {
        res.status(502).json({ 
          error: 'Erro na comunicação com servidor interno',
          details: error.message
        });
      } else {
        res.status(500).json({ 
          error: 'Erro interno do servidor',
          details: 'Erro não identificado na geração do boleto'
        });
      }
    }
  }
);

// Endpoint PDF aceita token full ou pdfOnly
app.get('/api/cliente/:cpfCnpj/boleto/:nrAcordo/pdf',
  validateIP,
  validateToken,
  strictLimiter,
  validateCpfCnpj,
  validateNrAcordo,
  async (req, res) => {
    try {
      const { cleanCpfCnpj, cleanNrAcordo } = req;

      const boletoData = await fetchBoletoBase64(cleanCpfCnpj, cleanNrAcordo);

      if (!boletoData?.pdf) {
        return res.status(404).json({ error: 'PDF do boleto não encontrado' });
      }

      const pdfBuffer = Buffer.from(boletoData.pdf, 'base64');

      res.setHeader('Content-Type', 'application/pdf');
      const data = new Date().toISOString().slice(0,10).replace(/-/g, '');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename=boleto_${req.cleanNrAcordo}_${data}.pdf`
      );
      res.send(pdfBuffer);

    } catch (error) {
      logger.error(`Erro ao retornar PDF do boleto: ${error.message}`);
      res.status(500).json({ error: 'Erro interno ao retornar boleto em PDF' });
    }
  }
);

// Endpoint PDF público - SEM AUTENTICAÇÃO
app.get('/api/public/cliente/:cpfCnpj/boleto/:nrAcordo/pdf',
  validateIP, // Manter validação de IP se necessário
  // Remover validateToken - sem autenticação
  validateCpfCnpj,
  validateNrAcordo,
  async (req, res) => {
    try {
      
      // Fazer a requisição para buscar o boleto
      const boletoData = await fetchBoletoBase64(req.cleanCpfCnpj, req.cleanNrAcordo);
      
      // Verificar se o PDF existe na resposta
      if (!boletoData?.pdf && !boletoData?.base64) {
        logger.warn(`PDF não encontrado para acordo: ${req.cleanNrAcordo}`);
        return res.status(404).json({ error: 'PDF do boleto não encontrado' });
      }

      // Use o campo pdf se existir, senão use base64
      const pdfData = boletoData.pdf || boletoData.base64;
      const pdfBuffer = Buffer.from(pdfData, 'base64');

      // Configurar headers para download do PDF
      res.setHeader('Content-Type', 'application/pdf');
      const data = new Date().toISOString().slice(0,10).replace(/-/g, '');
      res.setHeader(
        'Content-Disposition',
        `attachment; filename=boleto_${req.cleanNrAcordo}_${data}.pdf`
      );
      
      logger.info(`PDF público gerado com sucesso para acordo: ${req.cleanNrAcordo}`);
      res.send(pdfBuffer);

    } catch (error) {
      logger.error(`=== ERRO ENDPOINT BOLETO PDF PÚBLICO ===`);
      logger.error(`CPF/CNPJ: ${req.cleanCpfCnpj}`);
      logger.error(`Número do Acordo: ${req.cleanNrAcordo}`);
      logger.error(`Erro: ${error.message}`);
      
      // Tratamento de erros
      if (error.code === 'ECONNREFUSED') {
        res.status(503).json({ 
          error: 'Serviço interno indisponível',
          details: 'Não foi possível conectar ao servidor interno'
        });
      } else if (error.code === 'ETIMEDOUT') {
        res.status(504).json({ 
          error: 'Timeout na consulta',
          details: 'Servidor interno demorou muito para responder'
        });
      } else if (error.message.includes('HTTP')) {
        res.status(502).json({ 
          error: 'Erro na comunicação com servidor interno',
          details: error.message
        });
      } else {
        res.status(500).json({ 
          error: 'Erro interno do servidor',
          details: 'Erro não identificado na geração do boleto'
        });
      }
    }
  }
);

// Endpoint para retornar os próximos 5 dias no formato dd/mm/aaaa
app.get('/api/proximos-dias', 
  validateIP,
  async (req, res) => {
    try {
      const hoje = new Date();
      const proximosDias = [];
      
      // Gerar os próximos 5 dias (incluindo hoje)
      for (let i = 0; i < 5; i++) {
        const data = new Date(hoje);
        data.setDate(hoje.getDate() + i);
        
        // Formatação para dd/mm/aaaa
        const dia = String(data.getDate()).padStart(2, '0');
        const mes = String(data.getMonth() + 1).padStart(2, '0'); // +1 porque getMonth() retorna 0-11
        const ano = data.getFullYear();
        
        const dataFormatada = `${dia}/${mes}/${ano}`;
        
        // Determinar o nome do dia da semana
        const diasSemana = ['Domingo', 'Segunda-feira', 'Terça-feira', 'Quarta-feira', 'Quinta-feira', 'Sexta-feira', 'Sábado'];
        const diaSemana = diasSemana[data.getDay()];
        
        // Determinar se é hoje, amanhã, etc.
        let descricao = '';
        if (i === 0) descricao = 'Hoje';
        else if (i === 1) descricao = 'Amanhã';
        else descricao = `Em ${i} dias`;
        
        proximosDias.push({
          data: dataFormatada,
          diaSemana: diaSemana,
          descricao: descricao,
          indice: i
        });
      }
      
      logger.info(`Consulta de próximos 5 dias realizada - IP: ${req.clientIP}`);
      
      res.json({
        proximosDias: proximosDias,
        // Array simples apenas com as datas formatadas para facilitar o uso
        datasSimples: proximosDias.map(item => item.data)
      });
      
    } catch (error) {
      logger.error(`Erro ao gerar próximos dias: ${error.message}`);
      res.status(500).json({ 
        error: 'Erro interno do servidor',
        details: 'Erro ao calcular as próximas datas'
      });
    }
  }
);

// Limpeza automática do cache a cada 10 minutos
setInterval(() => {
  const now = Date.now();
  for (const [key, value] of cache.entries()) {
    if ((now - value.timestamp) > CACHE_TTL) {
      cache.delete(key);
    }
  }
  "logger.info(`Limpeza automática do cache executada. Itens em cache: ${cache.size}`);"
}, 10 * 60 * 1000); // 10 minutos

// Error handling global
app.use((error, req, res, next) => {
  logger.error(`Erro não tratado: ${error.message}`, { stack: error.stack });
  res.status(500).json({ error: 'Erro interno do servidor' });
});

// 404 handler
app.use('*', (req, res) => {
  res.status(404).json({ error: 'Endpoint não encontrado' });
});

// Inicialização do servidor
app.listen(PORT, () => {
  logger.info(`Proxy servidor iniciado na porta ${PORT}`);
  logger.info(`  - GET /api/cliente/:cpfCnpj - Dados do cliente`);
  logger.info(`  - GET /api/cliente/:cpfCnpj/operacoes - Operações do cliente`);
  logger.info(`  - GET /api/cliente/:cpfCnpj/operacoes/estatisticas - Operações do cliente+`);
  logger.info(`  - GET /api/cliente/:cpfCnpj/simulacao - Simulação (parâmetros configuráveis via URL)`);
  logger.info(`  - POST/GET /api/cliente/:cpfCnpj/finalizar-negociacao - Finalizar negociação`);
  logger.info(`  - GET /api/cliente/:cpfCnpj/boleto/:nrAcordo - Gerar boleto em base64`);
  logger.info(`IMPORTANTE: Endpoint de simulação aceita TODOS os parâmetros via URL - sem valores padrão!`);
});

// Graceful shutdown
process.on('SIGTERM', () => {
  logger.info('Recebido SIGTERM, encerrando servidor...');
  process.exit(0);
});

process.on('SIGINT', () => {
  logger.info('Recebido SIGINT, encerrando servidor...');
  process.exit(0);
});