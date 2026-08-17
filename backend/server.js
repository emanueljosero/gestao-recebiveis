const express = require("express");
const cors = require("cors");
const path = require("path");
const crypto = require("crypto");
const { parse } = require("csv-parse/sync");

const app = express();

const PORT =
    process.env.PORT ||
    3000;

// =====================================================
// GOOGLE SHEETS
// =====================================================

// Fonte ÚNICA de dados.
// Não existe arquivo Excel local como fallback.

const GOOGLE_SHEET_ID =
    "10Prml1-zaQlbVb7Q7rodGXQmmHNt0r5DxsEhoCRLgpE";

const GOOGLE_SHEET_ABA =
    "Pagina1";

// Cache de 30 segundos.

const CACHE_DURACAO_MS =
    30 * 1000;

let cacheDados = null;
let cacheAtualizadoEm = 0;

// =====================================================
// CONFIGURAÇÃO DA SENHA MENSAL
// =====================================================

const ACCESS_BASE =
    String(
        process.env.ACCESS_BASE ||
        ""
    ).trim();

const AUTH_SECRET =
    String(
        process.env.AUTH_SECRET ||
        ""
    ).trim();

const ACCESS_TIMEZONE =
    process.env.ACCESS_TIMEZONE ||
    "America/Fortaleza";

if (
    !/^\d{6}$/.test(
        ACCESS_BASE
    )
) {
    console.error("");
    console.error(
        "ERRO: ACCESS_BASE deve conter exatamente 6 números."
    );
    console.error(
        "Exemplo: ACCESS_BASE=482731"
    );
    console.error("");

    process.exit(1);
}

if (!AUTH_SECRET) {
    console.error("");
    console.error(
        "ERRO: AUTH_SECRET não foi configurado."
    );
    console.error("");

    process.exit(1);
}

// =====================================================
// EXPRESS
// =====================================================

app.use(cors());

app.use(
    express.json()
);

app.use(
    express.static(
        path.join(
            __dirname,
            "..",
            "frontend"
        )
    )
);

// =====================================================
// COOKIE / SESSÃO
// =====================================================

const COOKIE_NAME =
    "gestao_recebiveis_acesso";

const DURACAO_ACESSO_MS =
    12 *
    60 *
    60 *
    1000;

// =====================================================
// MÊS ATUAL
// =====================================================

function obterMesAtual() {
    const partes =
        new Intl.DateTimeFormat(
            "en-US",
            {
                timeZone:
                    ACCESS_TIMEZONE,

                month:
                    "numeric"
            }
        )
            .formatToParts(
                new Date()
            );

    const parteMes =
        partes.find(
            parte =>
                parte.type ===
                "month"
        );

    return Number(
        parteMes?.value
    );
}

function obterSenhaAtual() {
    const mesAtual =
        obterMesAtual();

    return (
        ACCESS_BASE +
        String(mesAtual)
    );
}

// =====================================================
// AUTENTICAÇÃO
// =====================================================

function compararSeguro(
    valor1,
    valor2
) {
    const a =
        Buffer.from(
            String(valor1)
        );

    const b =
        Buffer.from(
            String(valor2)
        );

    if (
        a.length !==
        b.length
    ) {
        return false;
    }

    return crypto
        .timingSafeEqual(
            a,
            b
        );
}

function gerarAssinatura(
    conteudo
) {
    return crypto
        .createHmac(
            "sha256",
            AUTH_SECRET
        )
        .update(
            conteudo
        )
        .digest(
            "hex"
        );
}

function gerarTokenAcesso() {
    const mesAtual =
        obterMesAtual();

    const expiraEm =
        Date.now() +
        DURACAO_ACESSO_MS;

    const payload =
        `${mesAtual}.${expiraEm}`;

    const assinatura =
        gerarAssinatura(
            payload
        );

    return (
        `${payload}.${assinatura}`
    );
}

function validarTokenAcesso(
    token
) {
    if (!token) {
        return false;
    }

    const partes =
        String(token)
            .split(".");

    if (
        partes.length !==
        3
    ) {
        return false;
    }

    const [
        mesToken,
        expiraEmTexto,
        assinaturaRecebida
    ] = partes;

    const mesAtual =
        obterMesAtual();

    if (
        Number(mesToken) !==
        mesAtual
    ) {
        return false;
    }

    const expiraEm =
        Number(
            expiraEmTexto
        );

    if (
        !expiraEm ||
        Date.now() >
        expiraEm
    ) {
        return false;
    }

    const payload =
        `${mesToken}.${expiraEmTexto}`;

    const assinaturaCorreta =
        gerarAssinatura(
            payload
        );

    return compararSeguro(
        assinaturaRecebida,
        assinaturaCorreta
    );
}

function obterCookies(req) {
    const cabecalho =
        req.headers.cookie ||
        "";

    return cabecalho
        .split(";")
        .map(
            item =>
                item.trim()
        )
        .filter(Boolean)
        .reduce(
            (
                cookies,
                item
            ) => {
                const indice =
                    item.indexOf(
                        "="
                    );

                if (
                    indice ===
                    -1
                ) {
                    return cookies;
                }

                const nome =
                    item.slice(
                        0,
                        indice
                    );

                const valor =
                    item.slice(
                        indice +
                        1
                    );

                cookies[nome] =
                    decodeURIComponent(
                        valor
                    );

                return cookies;
            },
            {}
        );
}

function estaAutenticado(
    req
) {
    const cookies =
        obterCookies(
            req
        );

    return validarTokenAcesso(
        cookies[
            COOKIE_NAME
        ]
    );
}

function protegerAPI(
    req,
    res,
    next
) {
    if (
        !estaAutenticado(
            req
        )
    ) {
        return res
            .status(401)
            .json({
                sucesso:
                    false,

                autenticado:
                    false,

                erro:
                    "Acesso não autorizado."
            });
    }

    next();
}

// =====================================================
// ROTAS DE ACESSO
// =====================================================

app.get(
    "/api/acesso/status",
    (req, res) => {
        res.json({
            sucesso:
                true,

            autenticado:
                estaAutenticado(
                    req
                )
        });
    }
);

app.post(
    "/api/acesso",
    (req, res) => {
        const senhaInformada =
            String(
                req.body?.senha ||
                ""
            ).trim();

        const senhaAtual =
            obterSenhaAtual();

        if (
            !compararSeguro(
                senhaInformada,
                senhaAtual
            )
        ) {
            return res
                .status(401)
                .json({
                    sucesso:
                        false,

                    erro:
                        "Chave de acesso incorreta."
                });
        }

        const token =
            gerarTokenAcesso();

        const seguro =
            process.env
                .NODE_ENV ===
            "production";

        const cookie = [
            `${COOKIE_NAME}=${encodeURIComponent(token)}`,
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            `Max-Age=${Math.floor(
                DURACAO_ACESSO_MS /
                1000
            )}`
        ];

        if (seguro) {
            cookie.push(
                "Secure"
            );
        }

        res.setHeader(
            "Set-Cookie",
            cookie.join(
                "; "
            )
        );

        res.json({
            sucesso:
                true,

            autenticado:
                true
        });
    }
);

app.post(
    "/api/acesso/sair",
    (req, res) => {
        const seguro =
            process.env
                .NODE_ENV ===
            "production";

        const cookie = [
            `${COOKIE_NAME}=`,
            "Path=/",
            "HttpOnly",
            "SameSite=Lax",
            "Max-Age=0"
        ];

        if (seguro) {
            cookie.push(
                "Secure"
            );
        }

        res.setHeader(
            "Set-Cookie",
            cookie.join(
                "; "
            )
        );

        res.json({
            sucesso:
                true
        });
    }
);

// =====================================================
// FUNÇÕES DE DATA
// =====================================================

function normalizarData(
    valor
) {
    if (
        valor === null ||
        valor === undefined
    ) {
        return "";
    }

    const texto =
        String(valor)
            .trim();

    if (!texto) {
        return "";
    }

    const formatoBR =
        texto.match(
            /^(\d{1,2})\/(\d{1,2})\/(\d{4})$/
        );

    if (formatoBR) {
        const dia =
            formatoBR[1]
                .padStart(
                    2,
                    "0"
                );

        const mes =
            formatoBR[2]
                .padStart(
                    2,
                    "0"
                );

        const ano =
            formatoBR[3];

        return (
            `${dia}/${mes}/${ano}`
        );
    }

    const formatoISO =
        texto.match(
            /^(\d{4})-(\d{1,2})-(\d{1,2})/
        );

    if (formatoISO) {
        const ano =
            formatoISO[1];

        const mes =
            formatoISO[2]
                .padStart(
                    2,
                    "0"
                );

        const dia =
            formatoISO[3]
                .padStart(
                    2,
                    "0"
                );

        return (
            `${dia}/${mes}/${ano}`
        );
    }

    return texto;
}

function converterTextoParaData(
    valor
) {
    if (!valor) {
        return null;
    }

    const normalizado =
        normalizarData(
            valor
        );

    const partes =
        String(
            normalizado
        )
            .split("/");

    if (
        partes.length !==
        3
    ) {
        return null;
    }

    const dia =
        Number(
            partes[0]
        );

    const mes =
        Number(
            partes[1]
        ) - 1;

    const ano =
        Number(
            partes[2]
        );

    if (
        !dia ||
        mes < 0 ||
        mes > 11 ||
        !ano
    ) {
        return null;
    }

    const data =
        new Date(
            ano,
            mes,
            dia
        );

    data.setHours(
        0,
        0,
        0,
        0
    );

    return data;
}

// =====================================================
// VALORES MONETÁRIOS
// =====================================================

function converterValor(
    valor
) {
    if (
        valor === null ||
        valor === undefined ||
        valor === ""
    ) {
        return 0;
    }

    if (
        typeof valor ===
        "number"
    ) {
        return valor;
    }

    let texto =
        String(valor)
            .trim()
            .replace(
                /\u00A0/g,
                ""
            )
            .replace(
                /\s/g,
                ""
            )
            .replace(
                /R\$/gi,
                ""
            );

    if (!texto) {
        return 0;
    }

    if (
        texto.includes(
            ","
        )
    ) {
        texto =
            texto
                .replace(
                    /\./g,
                    ""
                )
                .replace(
                    ",",
                    "."
                );
    }

    const numero =
        Number(texto);

    if (
        !Number.isFinite(
            numero
        )
    ) {
        return 0;
    }

    return numero;
}

function arredondarMoeda(
    valor
) {
    return (
        Math.round(
            (
                Number(valor) +
                Number.EPSILON
            ) *
            100
        ) /
        100
    );
}

// =====================================================
// NORMALIZAR SITUAÇÃO
// =====================================================
//
// Permite reconhecer:
//
// Quitada
// QUITADA
// quitada
// Quitado
// QUITADO
//
// independentemente de maiúsculas/minúsculas e acentos.

function normalizarSituacao(
    valor
) {
    return String(
        valor || ""
    )
        .trim()
        .normalize("NFD")
        .replace(
            /[\u0300-\u036f]/g,
            ""
        )
        .toUpperCase();
}

function situacaoQuitada(
    valor
) {
    const situacao =
        normalizarSituacao(
            valor
        );

    return (
        situacao ===
        "QUITADA" ||
        situacao ===
        "QUITADO"
    );
}

// =====================================================
// ATRASO
// =====================================================

function calcularDiasAtraso(
    dataVencimento
) {
    const vencimento =
        converterTextoParaData(
            dataVencimento
        );

    if (!vencimento) {
        return 0;
    }

    const hoje =
        new Date();

    hoje.setHours(
        0,
        0,
        0,
        0
    );

    if (
        vencimento >=
        hoje
    ) {
        return 0;
    }

    return Math.floor(
        (
            hoje -
            vencimento
        ) /
        (
            1000 *
            60 *
            60 *
            24
        )
    );
}

// =====================================================
// URL DO GOOGLE SHEETS
// =====================================================

function obterURLGoogleSheets() {
    const aba =
        encodeURIComponent(
            GOOGLE_SHEET_ABA
        );

    return (
        `https://docs.google.com/spreadsheets/d/${GOOGLE_SHEET_ID}/gviz/tq` +
        `?tqx=out:csv` +
        `&sheet=${aba}`
    );
}

// =====================================================
// BAIXAR GOOGLE SHEETS
// =====================================================

async function baixarDadosGoogleSheets() {
    const url =
        obterURLGoogleSheets();

    console.log(
        "Atualizando dados do Google Sheets..."
    );

    const resposta =
        await fetch(
            url,
            {
                method:
                    "GET",

                headers: {
                    "User-Agent":
                        "GestaoRecebiveis/1.0"
                }
            }
        );

    if (
        !resposta.ok
    ) {
        throw new Error(
            `Google Sheets respondeu com status ${resposta.status}.`
        );
    }

    const csv =
        await resposta.text();

    if (
        !csv ||
        !csv.trim()
    ) {
        throw new Error(
            "A planilha do Google Sheets retornou vazia."
        );
    }

    const registros =
        parse(
            csv,
            {
                columns:
                    true,

                skip_empty_lines:
                    true,

                relax_column_count:
                    true,

                bom:
                    true,

                trim:
                    true
            }
        );

    if (
        !Array.isArray(
            registros
        )
    ) {
        throw new Error(
            "Não foi possível interpretar os dados do Google Sheets."
        );
    }

    console.log(
        `Google Sheets carregado: ${registros.length} registros.`
    );

    return registros;
}

// =====================================================
// NORMALIZAR LINHAS DA PLANILHA
// =====================================================

function processarDados(
    dadosBrutos
) {
    return dadosBrutos
        .map(
            item => {
                const valorNF =
                    converterValor(
                        item
                            .VALOR_NF
                    );

                const valorRecebido =
                    converterValor(
                        item
                            .VALOR_RECEBIDO
                    );

                const situacao =
                    String(
                        item[
                            "SITUAÇÃO"
                        ] ||
                        ""
                    ).trim();

                // ==========================================
                // NOVA REGRA DE NEGÓCIO
                // ==========================================
                //
                // Se a nota estiver QUITADA:
                //
                // VALOR_NF = 10.000,00
                // RECEBIDO = 9.880,00
                //
                // Mesmo existindo diferença de 120,00,
                // o sistema considera SALDO = ZERO.
                //
                // Isso cobre descontos, retenções etc.
                //
                // A nota continua aparecendo normalmente
                // em RECEBIDOS pelo valor efetivamente pago.

                const quitada =
                    situacaoQuitada(
                        situacao
                    );

                const saldoCalculado =
                    Math.max(
                        valorNF -
                        valorRecebido,
                        0
                    );

                const saldo =
                    quitada
                        ?
                        0
                        :
                        arredondarMoeda(
                            saldoCalculado
                        );

                const dataEmissao =
                    normalizarData(
                        item
                            .DATA_EMISSAO
                    );

                const dataVencimento =
                    normalizarData(
                        item
                            .DATA_VENCIMENTO
                    );

                const dataRecebimento =
                    normalizarData(
                        item
                            .DATA_RECEBIMENTO
                    );

                return {
                    NF:
                        String(
                            item.NF ??
                            ""
                        ).trim(),

                    EMPRESA:
                        String(
                            item.EMPRESA ||
                            ""
                        ).trim(),

                    SITUACAO:
                        situacao,

                    CLIENTE:
                        String(
                            item.CLIENTE ||
                            ""
                        ).trim(),

                    DATA_EMISSAO:
                        dataEmissao,

                    DATA_VENCIMENTO:
                        dataVencimento,

                    DATA_RECEBIMENTO:
                        dataRecebimento,

                    VALOR_NF:
                        arredondarMoeda(
                            valorNF
                        ),

                    VALOR_RECEBIDO:
                        arredondarMoeda(
                            valorRecebido
                        ),

                    SALDO:
                        saldo,

                    DIAS_ATRASO:
                        saldo >
                        0
                            ?
                            calcularDiasAtraso(
                                dataVencimento
                            )
                            :
                            0
                };
            }
        )
        .filter(
            item =>
                item.NF ||
                item.CLIENTE ||
                item.EMPRESA
        );
}

// =====================================================
// CARREGAR DADOS
// =====================================================

async function carregarDados() {
    const agora =
        Date.now();

    const cacheValido =
        cacheDados &&
        (
            agora -
            cacheAtualizadoEm
        ) <
        CACHE_DURACAO_MS;

    if (
        cacheValido
    ) {
        return cacheDados;
    }

    const dadosBrutos =
        await baixarDadosGoogleSheets();

    const dados =
        processarDados(
            dadosBrutos
        );

    cacheDados =
        dados;

    cacheAtualizadoEm =
        Date.now();

    return dados;
}

// =====================================================
// API - ATUALIZAR DADOS
// =====================================================

app.post(
    "/api/atualizar",
    protegerAPI,
    async (
        req,
        res
    ) => {
        try {
            cacheDados =
                null;

            cacheAtualizadoEm =
                0;

            const dadosBrutos =
                await baixarDadosGoogleSheets();

            const dados =
                processarDados(
                    dadosBrutos
                );

            cacheDados =
                dados;

            cacheAtualizadoEm =
                Date.now();

            res.json({
                sucesso:
                    true,

                origem:
                    "Google Sheets",

                registros:
                    dados.length
            });

        } catch (erro) {
            console.error(
                "Erro ao atualizar dados:",
                erro
            );

            res
                .status(500)
                .json({
                    sucesso:
                        false,

                    origem:
                        "Google Sheets",

                    erro:
                        "Não foi possível atualizar os dados do Google Sheets."
                });
        }
    }
);

// =====================================================
// FILTROS
// =====================================================

function filtrarPorEmpresa(
    dados,
    empresa
) {
    if (!empresa) {
        return dados;
    }

    return dados.filter(
        item =>
            item.EMPRESA ===
            empresa
    );
}

function filtrarRecebimentosPorPeriodo(
    dados,
    ano,
    mes
) {
    return dados.filter(
        item => {
            if (
                item
                    .VALOR_RECEBIDO <=
                0
            ) {
                return false;
            }

            const data =
                converterTextoParaData(
                    item
                        .DATA_RECEBIMENTO
                );

            if (!data) {
                return false;
            }

            if (
                ano &&
                data
                    .getFullYear() !==
                Number(
                    ano
                )
            ) {
                return false;
            }

            if (
                mes &&
                (
                    data
                        .getMonth() +
                    1
                ) !==
                Number(
                    mes
                )
            ) {
                return false;
            }

            return true;
        }
    );
}

function obterAnosDisponiveis(
    dados
) {
    const anos = [];

    dados.forEach(
        item => {
            const emissao =
                converterTextoParaData(
                    item
                        .DATA_EMISSAO
                );

            const recebimento =
                converterTextoParaData(
                    item
                        .DATA_RECEBIMENTO
                );

            if (emissao) {
                anos.push(
                    emissao
                        .getFullYear()
                );
            }

            if (recebimento) {
                anos.push(
                    recebimento
                        .getFullYear()
                );
            }
        }
    );

    return [
        ...new Set(
            anos
        )
    ].sort(
        (
            a,
            b
        ) =>
            b -
            a
    );
}

// =====================================================
// PROTEGER APIs FINANCEIRAS
// =====================================================

app.use(
    "/api/resumo",
    protegerAPI
);

app.use(
    "/api/pendencias",
    protegerAPI
);

app.use(
    "/api/recebimentos",
    protegerAPI
);

app.use(
    "/api/graficos",
    protegerAPI
);

// =====================================================
// API - RESUMO
// =====================================================

app.get(
    "/api/resumo",
    async (
        req,
        res
    ) => {
        try {
            const dados =
                await carregarDados();

            const empresa =
                String(
                    req.query
                        .empresa ||
                    ""
                ).trim();

            const ano =
                String(
                    req.query
                        .ano ||
                    ""
                ).trim();

            const mes =
                String(
                    req.query
                        .mes ||
                    ""
                ).trim();

            const dadosEmpresa =
                filtrarPorEmpresa(
                    dados,
                    empresa
                );

            const recebimentosPeriodo =
                filtrarRecebimentosPorPeriodo(
                    dadosEmpresa,
                    ano,
                    mes
                );

            const hoje =
                new Date();

            hoje.setHours(
                0,
                0,
                0,
                0
            );

            const totalRecebido =
                recebimentosPeriodo
                    .reduce(
                        (
                            total,
                            item
                        ) =>
                            total +
                            item
                                .VALOR_RECEBIDO,
                        0
                    );

            const totalEmAberto =
                dadosEmpresa
                    .reduce(
                        (
                            total,
                            item
                        ) =>
                            total +
                            item
                                .SALDO,
                        0
                    );

            const totalVencido =
                dadosEmpresa
                    .reduce(
                        (
                            total,
                            item
                        ) => {
                            if (
                                item
                                    .SALDO <=
                                0
                            ) {
                                return total;
                            }

                            const vencimento =
                                converterTextoParaData(
                                    item
                                        .DATA_VENCIMENTO
                                );

                            if (
                                vencimento &&
                                vencimento <
                                hoje
                            ) {
                                return (
                                    total +
                                    item
                                        .SALDO
                                );
                            }

                            return total;
                        },
                        0
                    );

            const totalAVencer =
                dadosEmpresa
                    .reduce(
                        (
                            total,
                            item
                        ) => {
                            if (
                                item
                                    .SALDO <=
                                0
                            ) {
                                return total;
                            }

                            const vencimento =
                                converterTextoParaData(
                                    item
                                        .DATA_VENCIMENTO
                                );

                            if (
                                vencimento &&
                                vencimento >=
                                hoje
                            ) {
                                return (
                                    total +
                                    item
                                        .SALDO
                                );
                            }

                            return total;
                        },
                        0
                    );

            const empresas = [
                ...new Set(
                    dados
                        .map(
                            item =>
                                item
                                    .EMPRESA
                        )
                        .filter(
                            Boolean
                        )
                )
            ].sort();

            const anos =
                obterAnosDisponiveis(
                    dadosEmpresa
                );

            res.json({
                sucesso:
                    true,

                resumo: {
                    totalRecebido:
                        arredondarMoeda(
                            totalRecebido
                        ),

                    totalEmAberto:
                        arredondarMoeda(
                            totalEmAberto
                        ),

                    totalVencido:
                        arredondarMoeda(
                            totalVencido
                        ),

                    totalAVencer:
                        arredondarMoeda(
                            totalAVencer
                        )
                },

                empresas,
                anos
            });

        } catch (erro) {
            console.error(
                "Erro ao gerar resumo:",
                erro
            );

            res
                .status(500)
                .json({
                    sucesso:
                        false,

                    origem:
                        "Google Sheets",

                    erro:
                        "Não foi possível carregar os dados do Google Sheets."
                });
        }
    }
);

// =====================================================
// API - PENDÊNCIAS
// =====================================================

app.get(
    "/api/pendencias",
    async (
        req,
        res
    ) => {
        try {
            const dados =
                await carregarDados();

            const empresa =
                String(
                    req.query
                        .empresa ||
                    ""
                ).trim();

            const dadosFiltrados =
                filtrarPorEmpresa(
                    dados,
                    empresa
                );

            const hoje =
                new Date();

            hoje.setHours(
                0,
                0,
                0,
                0
            );

            // Notas quitadas já chegam aqui
            // obrigatoriamente com SALDO = 0.
            //
            // Portanto não aparecem nas pendências.

            const pendencias =
                dadosFiltrados
                    .filter(
                        item =>
                            item
                                .SALDO >
                            0
                    );

            const agrupados =
                {};

            pendencias.forEach(
                item => {
                    const cliente =
                        item.CLIENTE ||
                        "CLIENTE NÃO INFORMADO";

                    if (
                        !agrupados[
                            cliente
                        ]
                    ) {
                        agrupados[
                            cliente
                        ] = {
                            cliente,

                            totalEmAberto:
                                0,

                            totalVencido:
                                0,

                            totalAVencer:
                                0,

                            quantidadeNotas:
                                0,

                            quantidadeVencidas:
                                0,

                            maiorAtraso:
                                0,

                            notas:
                                []
                        };
                    }

                    const grupo =
                        agrupados[
                            cliente
                        ];

                    const vencimento =
                        converterTextoParaData(
                            item
                                .DATA_VENCIMENTO
                        );

                    const vencida =
                        vencimento &&
                        vencimento <
                        hoje;

                    grupo
                        .totalEmAberto +=
                        item
                            .SALDO;

                    grupo
                        .quantidadeNotas +=
                        1;

                    if (vencida) {
                        grupo
                            .totalVencido +=
                            item
                                .SALDO;

                        grupo
                            .quantidadeVencidas +=
                            1;

                    } else {
                        grupo
                            .totalAVencer +=
                            item
                                .SALDO;
                    }

                    if (
                        item
                            .DIAS_ATRASO >
                        grupo
                            .maiorAtraso
                    ) {
                        grupo
                            .maiorAtraso =
                            item
                                .DIAS_ATRASO;
                    }

                    grupo
                        .notas
                        .push({
                            NF:
                                item
                                    .NF,

                            DATA_EMISSAO:
                                item
                                    .DATA_EMISSAO,

                            DATA_VENCIMENTO:
                                item
                                    .DATA_VENCIMENTO,

                            VALOR_NF:
                                item
                                    .VALOR_NF,

                            VALOR_RECEBIDO:
                                item
                                    .VALOR_RECEBIDO,

                            SALDO:
                                item
                                    .SALDO,

                            VENCIDA:
                                Boolean(
                                    vencida
                                ),

                            DIAS_ATRASO:
                                item
                                    .DIAS_ATRASO
                        });
                }
            );

            const clientes =
                Object
                    .values(
                        agrupados
                    )
                    .map(
                        cliente => {
                            cliente
                                .totalEmAberto =
                                arredondarMoeda(
                                    cliente
                                        .totalEmAberto
                                );

                            cliente
                                .totalVencido =
                                arredondarMoeda(
                                    cliente
                                        .totalVencido
                                );

                            cliente
                                .totalAVencer =
                                arredondarMoeda(
                                    cliente
                                        .totalAVencer
                                );

                            cliente
                                .notas
                                .sort(
                                    (
                                        a,
                                        b
                                    ) =>
                                        b
                                            .DIAS_ATRASO -
                                        a
                                            .DIAS_ATRASO
                                );

                            return cliente;
                        }
                    )
                    .sort(
                        (
                            a,
                            b
                        ) => {
                            if (
                                b
                                    .totalVencido !==
                                a
                                    .totalVencido
                            ) {
                                return (
                                    b
                                        .totalVencido -
                                    a
                                        .totalVencido
                                );
                            }

                            return (
                                b
                                    .totalEmAberto -
                                a
                                    .totalEmAberto
                            );
                        }
                    );

            res.json({
                sucesso:
                    true,

                clientes
            });

        } catch (erro) {
            console.error(
                "Erro ao gerar pendências:",
                erro
            );

            res
                .status(500)
                .json({
                    sucesso:
                        false,

                    origem:
                        "Google Sheets",

                    erro:
                        "Não foi possível carregar os dados do Google Sheets."
                });
        }
    }
);

// =====================================================
// API - RECEBIMENTOS
// =====================================================

app.get(
    "/api/recebimentos",
    async (
        req,
        res
    ) => {
        try {
            const dados =
                await carregarDados();

            const empresa =
                String(
                    req.query
                        .empresa ||
                    ""
                ).trim();

            const ano =
                String(
                    req.query
                        .ano ||
                    ""
                ).trim();

            const mes =
                String(
                    req.query
                        .mes ||
                    ""
                ).trim();

            const dadosEmpresa =
                filtrarPorEmpresa(
                    dados,
                    empresa
                );

            const recebimentos =
                filtrarRecebimentosPorPeriodo(
                    dadosEmpresa,
                    ano,
                    mes
                );

            const agrupados =
                {};

            recebimentos.forEach(
                item => {
                    const cliente =
                        item.CLIENTE ||
                        "CLIENTE NÃO INFORMADO";

                    if (
                        !agrupados[
                            cliente
                        ]
                    ) {
                        agrupados[
                            cliente
                        ] = {
                            cliente,

                            totalRecebido:
                                0,

                            quantidadeNotas:
                                0,

                            notas:
                                []
                        };
                    }

                    const grupo =
                        agrupados[
                            cliente
                        ];

                    grupo
                        .totalRecebido +=
                        item
                            .VALOR_RECEBIDO;

                    grupo
                        .quantidadeNotas +=
                        1;

                    grupo
                        .notas
                        .push({
                            NF:
                                item
                                    .NF,

                            DATA_EMISSAO:
                                item
                                    .DATA_EMISSAO,

                            DATA_RECEBIMENTO:
                                item
                                    .DATA_RECEBIMENTO,

                            VALOR_NF:
                                item
                                    .VALOR_NF,

                            VALOR_RECEBIDO:
                                item
                                    .VALOR_RECEBIDO
                        });
                }
            );

            const clientes =
                Object
                    .values(
                        agrupados
                    )
                    .map(
                        cliente => {
                            cliente
                                .totalRecebido =
                                arredondarMoeda(
                                    cliente
                                        .totalRecebido
                                );

                            cliente
                                .notas
                                .sort(
                                    (
                                        a,
                                        b
                                    ) => {
                                        const dataA =
                                            converterTextoParaData(
                                                a
                                                    .DATA_RECEBIMENTO
                                            );

                                        const dataB =
                                            converterTextoParaData(
                                                b
                                                    .DATA_RECEBIMENTO
                                            );

                                        return (
                                            dataB -
                                            dataA
                                        );
                                    }
                                );

                            return cliente;
                        }
                    )
                    .sort(
                        (
                            a,
                            b
                        ) =>
                            b
                                .totalRecebido -
                            a
                                .totalRecebido
                    );

            res.json({
                sucesso:
                    true,

                clientes
            });

        } catch (erro) {
            console.error(
                "Erro ao gerar recebimentos:",
                erro
            );

            res
                .status(500)
                .json({
                    sucesso:
                        false,

                    origem:
                        "Google Sheets",

                    erro:
                        "Não foi possível carregar os dados do Google Sheets."
                });
        }
    }
);

// =====================================================
// API - GRÁFICOS
// =====================================================

app.get(
    "/api/graficos",
    async (
        req,
        res
    ) => {
        try {
            const dados =
                await carregarDados();

            const empresa =
                String(
                    req.query
                        .empresa ||
                    ""
                ).trim();

            const anoInformado =
                String(
                    req.query
                        .ano ||
                    ""
                ).trim();

            const dadosEmpresa =
                filtrarPorEmpresa(
                    dados,
                    empresa
                );

            const anos =
                obterAnosDisponiveis(
                    dadosEmpresa
                );

            let anoGrafico =
                anoInformado
                    ?
                    Number(
                        anoInformado
                    )
                    :
                    null;

            if (
                !anoGrafico &&
                anos.length >
                0
            ) {
                anoGrafico =
                    anos[0];
            }

            const faturadoMes =
                new Array(
                    12
                )
                    .fill(
                        0
                    );

            const recebidoMes =
                new Array(
                    12
                )
                    .fill(
                        0
                    );

            dadosEmpresa.forEach(
                item => {
                    const emissao =
                        converterTextoParaData(
                            item
                                .DATA_EMISSAO
                        );

                    if (
                        emissao &&
                        emissao
                            .getFullYear() ===
                        anoGrafico
                    ) {
                        faturadoMes[
                            emissao
                                .getMonth()
                        ] +=
                            item
                                .VALOR_NF;
                    }

                    const recebimento =
                        converterTextoParaData(
                            item
                                .DATA_RECEBIMENTO
                        );

                    if (
                        recebimento &&
                        recebimento
                            .getFullYear() ===
                        anoGrafico
                    ) {
                        recebidoMes[
                            recebimento
                                .getMonth()
                        ] +=
                            item
                                .VALOR_RECEBIDO;
                    }
                }
            );

            const hoje =
                new Date();

            hoje.setHours(
                0,
                0,
                0,
                0
            );

            let recebidoAcumulado =
                0;

            let vencidoAtual =
                0;

            dadosEmpresa.forEach(
                item => {
                    recebidoAcumulado +=
                        item
                            .VALOR_RECEBIDO;

                    // Quitadas possuem SALDO = 0,
                    // portanto não entram aqui.

                    if (
                        item
                            .SALDO >
                        0
                    ) {
                        const vencimento =
                            converterTextoParaData(
                                item
                                    .DATA_VENCIMENTO
                            );

                        if (
                            vencimento &&
                            vencimento <
                            hoje
                        ) {
                            vencidoAtual +=
                                item
                                    .SALDO;
                        }
                    }
                }
            );

            const baseInadimplencia =
                recebidoAcumulado +
                vencidoAtual;

            const indiceInadimplencia =
                baseInadimplencia >
                0
                    ?
                    (
                        vencidoAtual /
                        baseInadimplencia
                    ) *
                    100
                    :
                    0;

            res.json({
                sucesso:
                    true,

                anoGrafico,

                mensal: {
                    faturado:
                        faturadoMes
                            .map(
                                arredondarMoeda
                            ),

                    recebido:
                        recebidoMes
                            .map(
                                arredondarMoeda
                            )
                },

                inadimplencia: {
                    indice:
                        arredondarMoeda(
                            indiceInadimplencia
                        ),

                    recebido:
                        arredondarMoeda(
                            recebidoAcumulado
                        ),

                    vencido:
                        arredondarMoeda(
                            vencidoAtual
                        )
                }
            });

        } catch (erro) {
            console.error(
                "Erro ao gerar gráficos:",
                erro
            );

            res
                .status(500)
                .json({
                    sucesso:
                        false,

                    origem:
                        "Google Sheets",

                    erro:
                        "Não foi possível carregar os dados do Google Sheets."
                });
        }
    }
);

// =====================================================
// ROTA PRINCIPAL
// =====================================================

app.get(
    "/",
    (req, res) => {
        res.sendFile(
            path.join(
                __dirname,
                "..",
                "frontend",
                "index.html"
            )
        );
    }
);

// =====================================================
// INICIAR SERVIDOR
// =====================================================

app.listen(
    PORT,
    () => {
        console.log("");
        console.log(
            `Gestão de Recebíveis rodando em http://localhost:${PORT}`
        );
        console.log(
            "Fonte de dados: Google Sheets"
        );
        console.log(
            `Aba: ${GOOGLE_SHEET_ABA}`
        );
        console.log("");
    }
);