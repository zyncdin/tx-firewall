export type EvmChain = "base" | "arbitrum" | "optimism" | "ethereum";
export type SupportedChain = EvmChain | "solana" | "ton";

export interface EvmChainConfig {
  chain: EvmChain;
  chainId: number;
  caip2: `eip155:${number}`;
  nativeSymbol: string;
  weth: `0x${string}`;
  usdc: `0x${string}`;
  /** Canonical DEX routers used for live multi-block Buy -> Approve -> Sell round-trips */
  routers: {
    uniswapV2?: `0x${string}`;
    uniswapV3?: `0x${string}`;
    aerodromeV2?: `0x${string}`;
    aerodromeV2Factory?: `0x${string}`;
    aerodromeSlipstream?: `0x${string}`;
    velodromeV2?: `0x${string}`;
    velodromeV2Factory?: `0x${string}`;
    pancakeV2?: `0x${string}`;
    pancakeV3?: `0x${string}`;
    camelotV2?: `0x${string}`;
  };
  /** Known canonical DEX routers (still warn if unlimited approval) */
  trustedSpenders: ReadonlySet<string>;
  rpcs: string[];
  /** OP Stack GasPriceOracle predeploy for L1 data fee accounting */
  opGasPriceOracle?: `0x${string}`;
}

export const CAIP2_BASE = "eip155:8453" as const;
export const CAIP2_SOLANA = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" as const;

/**
 * Canonical blue-chip managed assets (e.g., Circle USDC, Tether USDT, Paxos PYUSD, Coinbase cbBTC, JitoSOL).
 * Their real on-chain admin/proxy/mint/freeze/extension fields are STILL surfaced transparently in authorityAndCode,
 * while preventing false-positive BLOCK verdicts on regulated stablecoins and canonical LSTs.
 */
export const CANONICAL_ASSETS: Record<SupportedChain, ReadonlyMap<string, { symbol: string; name: string }>> = {
  base: new Map([
    ["0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", { symbol: "USDC", name: "USD Coin" }],
    ["0x4200000000000000000000000000000000000006", { symbol: "WETH", name: "Wrapped Ether" }],
    ["0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf", { symbol: "cbBTC", name: "Coinbase Wrapped BTC" }],
    ["0x2ae3f1ec7f1f5012cfeab0185bfc7aa3cf0dec22", { symbol: "cbETH", name: "Coinbase Wrapped Staked ETH" }],
    ["0x50c5725949a6f0c72e6c4a641f24049a917db0cb", { symbol: "DAI", name: "Dai Stablecoin" }],
  ]),
  arbitrum: new Map([
    ["0xaf88d065e77c8cc2239327c5edb3a432268e5831", { symbol: "USDC", name: "USD Coin" }],
    ["0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", { symbol: "USDT", name: "Tether USD" }],
    ["0x82af49447d8a07e3bd95bd0d56f35241523fbab1", { symbol: "WETH", name: "Wrapped Ether" }],
    ["0x2f2a2543b76a4166549f7aab2e75bef0aefc5b0f", { symbol: "WBTC", name: "Wrapped BTC" }],
  ]),
  optimism: new Map([
    ["0x0b2c639c533813f4aa9d7837caf62653d097ff85", { symbol: "USDC", name: "USD Coin" }],
    ["0x94b008aa00579c1307b0ef2c499ad98a8ce58e58", { symbol: "USDT", name: "Tether USD" }],
    ["0x4200000000000000000000000000000000000006", { symbol: "WETH", name: "Wrapped Ether" }],
  ]),
  ethereum: new Map([
    ["0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", { symbol: "USDC", name: "USD Coin" }],
    ["0xdac17f958d2ee523a2206206994597c13d831ec7", { symbol: "USDT", name: "Tether USD" }],
    ["0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", { symbol: "WETH", name: "Wrapped Ether" }],
    ["0x2260fac5e5542a773aa44fbcfedf7c193bc2c599", { symbol: "WBTC", name: "Wrapped BTC" }],
  ]),
  solana: new Map([
    ["EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", { symbol: "USDC", name: "USD Coin" }],
    ["Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB", { symbol: "USDT", name: "Tether USD" }],
    ["2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", { symbol: "PYUSD", name: "PayPal USD" }],
    ["So11111111111111111111111111111111111111112", { symbol: "WSOL", name: "Wrapped SOL" }],
    ["J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn", { symbol: "JitoSOL", name: "Jito Staked SOL" }],
    ["mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So", { symbol: "mSOL", name: "Marinade Staked SOL" }],
  ]),
  ton: new Map([
    ["EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs", { symbol: "USD₮", name: "Tether USD" }],
  ]),
};

function parseRpcList(primary: string | undefined, fallbacks: string[]): string[] {
  const list = [primary, ...fallbacks].filter((v): v is string => Boolean(v && v.trim()));
  return Array.from(new Set(list));
}

export const EVM_CHAINS: Record<EvmChain, EvmChainConfig> = {
  base: {
    chain: "base",
    chainId: 8453,
    caip2: "eip155:8453",
    nativeSymbol: "ETH",
    weth: "0x4200000000000000000000000000000000000006",
    usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    routers: {
      uniswapV2: "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24",
      uniswapV3: "0x2626664c2603336E57B271c5C0b26F421741e481",
      aerodromeV2: "0xcF77a3Ba9A5CA399B7c97c74d54e5b1Beb874E43",
      aerodromeV2Factory: "0x420DD381b31aEf6683db6B902084cB0FFECe40Da",
      aerodromeSlipstream: "0xBE6D8f0d05cC4be24d5167a3eF062215bE6D18a5",
      pancakeV2: "0x8cFe327CEc66d1C090Dd72bd0FF11d690C33a2Eb",
      pancakeV3: "0x1b81D678ffb9C0263b24A97847620C99d213eB14",
    },
    trustedSpenders: new Set([
      "0x2626664c2603336e57b271c5c0b26f421741e481", // Uniswap SwapRouter02
      "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24", // Uniswap V2 Router
      "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43", // Aerodrome Router
      "0xbe6d8f0d05cc4be24d5167a3ef062215be6d18a5", // Aerodrome Slipstream Router
      "0x000000000022d473030f116ddee9f6b43ac78ba3", // Permit2
      "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", // Uniswap Universal Router
      "0x6ff5693b99212da76ad316178a184ab56d299b43", // Uniswap Universal Router v2
      "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch Aggregation Router v6
    ]),
    rpcs: parseRpcList(process.env.RPC_BASE, [
      "https://base-rpc.publicnode.com",
      "https://base.drpc.org",
      "https://mainnet.base.org",
    ]),
    opGasPriceOracle: "0x420000000000000000000000000000000000000F",
  },
  arbitrum: {
    chain: "arbitrum",
    chainId: 42161,
    caip2: "eip155:42161",
    nativeSymbol: "ETH",
    weth: "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    usdc: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    routers: {
      uniswapV2: "0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24",
      uniswapV3: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
      pancakeV2: "0x8cFe327CEc66d1C090Dd72bd0FF11d690C33a2Eb",
      pancakeV3: "0x1b81D678ffb9C0263b24A97847620C99d213eB14",
      camelotV2: "0xc873fEcbd354f5A56E00E710B90EF4201db2448d",
    },
    trustedSpenders: new Set([
      "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",
      "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24",
      "0xc873fecbd354f5a56e00e710b90ef4201db2448d",
      "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
      "0x111111125421ca6dc452d289314280a0f8842a65",
    ]),
    rpcs: parseRpcList(process.env.RPC_ARBITRUM, [
      "https://arbitrum-one-rpc.publicnode.com",
      "https://arbitrum.drpc.org",
      "https://arb1.arbitrum.io/rpc",
    ]),
  },
  optimism: {
    chain: "optimism",
    chainId: 10,
    caip2: "eip155:10",
    nativeSymbol: "ETH",
    weth: "0x4200000000000000000000000000000000000006",
    usdc: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    routers: {
      uniswapV2: "0x4A7b5Da61326A6379179b40d00F57E5bbDC962c2",
      uniswapV3: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
      velodromeV2: "0xa062aE8A9c5e11aaA026fc2670B0D65cCc8B2858",
      velodromeV2Factory: "0xF1046053aa5682b4F9a81b5481394DA16BE5FF5a",
    },
    trustedSpenders: new Set([
      "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",
      "0x4a7b5da61326a6379179b40d00f57e5bbdc962c2",
      "0xa062ae8a9c5e11aaa026fc2670b0d65ccc8b2858",
      "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
      "0x111111125421ca6dc452d289314280a0f8842a65",
    ]),
    rpcs: parseRpcList(process.env.RPC_OPTIMISM, [
      "https://optimism-rpc.publicnode.com",
      "https://optimism.drpc.org",
      "https://mainnet.optimism.io",
    ]),
    opGasPriceOracle: "0x420000000000000000000000000000000000000F",
  },
  ethereum: {
    chain: "ethereum",
    chainId: 1,
    caip2: "eip155:1",
    nativeSymbol: "ETH",
    weth: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
    usdc: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    routers: {
      uniswapV2: "0x7a250d5630B4cF539739dF2C5dAcb4c659F2488D",
      uniswapV3: "0x68b3465833fb72A70ecDF485E0e4C7bD8665Fc45",
      pancakeV2: "0xEfF92A263d31888d860bD50809A8D171709b7b1c",
      pancakeV3: "0x1b81D678ffb9C0263b24A97847620C99d213eB14",
    },
    trustedSpenders: new Set([
      "0x7a250d5630b4cf539739df2c5dacb4c659f2488d",
      "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45",
      "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad",
      "0x111111125421ca6dc452d289314280a0f8842a65",
    ]),
    rpcs: parseRpcList(process.env.RPC_ETHEREUM, [
      "https://ethereum-rpc.publicnode.com",
      "https://eth.drpc.org",
    ]),
  },
};

export const APP_CONFIG = {
  port: Number(process.env.PORT ?? 4020),
  host: process.env.HOST ?? "0.0.0.0",
  publicBaseUrl: (process.env.PUBLIC_BASE_URL ?? "http://localhost:4020").replace(/\/+$/, ""),
  contactEmail: (process.env.CONTACT_EMAIL ?? "contact@zyncd.app").trim() || "contact@zyncd.app",
  x402Enabled: process.env.X402_ENABLED === "true",
  facilitatorUrl: process.env.FACILITATOR_URL ?? "https://api.cdp.coinbase.com/platform/v2/x402",
  // Coinbase CDP facilitator credentials. Only payments settled through the CDP facilitator are indexed in the
  // Coinbase x402 Bazaar (the directory agents search), and that facilitator rejects unauthenticated requests.
  cdpApiKeyId: (process.env.CDP_API_KEY_ID ?? "").trim(),
  cdpApiKeySecret: (process.env.CDP_API_KEY_SECRET ?? "").trim(),
  basePayTo: process.env.BASE_PAYTO_ADDRESS ?? "",
  solanaPayTo: process.env.SOLANA_PAYTO_ADDRESS ?? "",
  prices: {
    txPreflight: process.env.PRICE_TX_PREFLIGHT ?? "$0.01",
    txBind: process.env.PRICE_TX_BIND ?? "$0.015",
    tokenSafety: process.env.PRICE_TOKEN_SAFETY ?? "$0.015",
    addressRisk: process.env.PRICE_ADDRESS_RISK ?? "$0.005",
    watchLease: process.env.PRICE_WATCH_LEASE ?? "$0.02",
    mcpCall: process.env.PRICE_MCP_CALL ?? "$0.015",
  },
  attesterPrivateKey: process.env.ATTESTER_PRIVATE_KEY ?? "",
  watchDbPath: process.env.WATCH_DB_PATH ?? "data/watch-leases.sqlite",
  watchPollIntervalMs: Number(process.env.WATCH_POLL_INTERVAL_MS ?? 60_000),
  solanaRpcs: parseRpcList(process.env.RPC_SOLANA, [
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
  ]),
  jupiterApiUrl: (process.env.JUPITER_API_URL ?? "https://lite-api.jup.ag/swap/v1").replace(/\/+$/, ""),
  tonApiUrl: (process.env.TONAPI_URL ?? "https://tonapi.io").replace(/\/+$/, ""),
  tonApiKey: process.env.TONAPI_KEY ?? "",
  stonfiApiUrl: (process.env.STONFI_API_URL ?? "https://api.ston.fi").replace(/\/+$/, ""),
  simTimeoutMs: Number(process.env.SIM_TIMEOUT_MS ?? 6000),
  evmMaxGas: BigInt(process.env.EVM_MAX_GAS ?? "3000000"),
  rateLimitFreeRpm: Number(process.env.RATE_LIMIT_FREE_RPM ?? 60),
  rateLimitPaidRpm: Number(process.env.RATE_LIMIT_PAID_RPM ?? 120),
  trustProxy: process.env.TRUST_PROXY === "true",
  /**
   * Optional deployed TxFirewallAccount EIP-7702 singleton address (advertised by GET /v1/attester
   * and automatically treated as a known verified EIP-7702 delegate in address risk reports).
   */
  txFirewallAccountAddress: /^0x[0-9a-fA-F]{40}$/.test((process.env.TX_FIREWALL_ACCOUNT_ADDRESS ?? "").trim())
    ? (process.env.TX_FIREWALL_ACCOUNT_ADDRESS ?? "").trim()
    : "",
  /**
   * EIP-7702 delegate implementations you consider well-known (comma-separated addresses, e.g. audited smart-wallet
   * implementations). A delegation to one of these is reported as informational instead of "unverified code".
   */
  known7702Delegates: new Set(
    [
      ...(process.env.KNOWN_7702_DELEGATES ?? "").split(","),
      process.env.TX_FIREWALL_ACCOUNT_ADDRESS ?? "",
    ]
      .map((a) => a.trim().toLowerCase())
      .filter((a) => /^0x[0-9a-f]{40}$/.test(a))
  ),
  /** Trusted reverse-proxy hops in front of the server; client IP is read that many entries from the right of X-Forwarded-For */
  trustedProxyHops: Math.max(1, Number(process.env.TRUSTED_PROXY_HOPS ?? 1) || 1),
  /** Optional edge header carrying the real client IP (e.g. cf-connecting-ip, fly-client-ip); only honoured when TRUST_PROXY=true */
  clientIpHeader: (process.env.CLIENT_IP_HEADER ?? "").trim().toLowerCase(),
} as const;

export function isEvmChain(chain: SupportedChain): chain is EvmChain {
  return chain === "base" || chain === "arbitrum" || chain === "optimism" || chain === "ethereum";
}
