import type { Hex } from "viem";
import { isEvmChain } from "../config.ts";
import { runEvmAddressRisk } from "../engines/evm/addressRisk.ts";
import { runEvmTxPreflight } from "../engines/evm/preflight.ts";
import { runEvmTokenSafety } from "../engines/evm/tokenSafety.ts";
import { runSolanaAddressRisk } from "../engines/solana/addressRisk.ts";
import { runSolanaTxPreflight } from "../engines/solana/preflight.ts";
import { runSolanaTokenSafety } from "../engines/solana/tokenSafety.ts";
import { runTonAddressRisk } from "../engines/ton/addressRisk.ts";
import { runTonTxPreflight } from "../engines/ton/preflight.ts";
import { runTonTokenSafety } from "../engines/ton/tokenSafety.ts";
import type {
  AddressRiskRequest,
  AddressRiskResponse,
  TokenSafetyRequest,
  TokenSafetyResponse,
  TxPreflightRequest,
  TxPreflightResponse,
} from "../types.ts";

export async function executeTxPreflight(req: TxPreflightRequest): Promise<TxPreflightResponse> {
  if (req.chain === "solana") {
    return runSolanaTxPreflight({
      transactionBase64: req.transactionBase64,
      signer: req.signer,
    });
  }
  if (req.chain === "ton") {
    return runTonTxPreflight({
      bocBase64: req.bocBase64,
      sender: req.sender,
      ignoreSignatureCheck: req.ignoreSignatureCheck,
    });
  }
  return runEvmTxPreflight({
    chain: req.chain,
    from: req.from,
    to: req.to,
    data: req.data as Hex,
    value: req.value,
    gas: req.gas,
  });
}

export async function executeTokenSafety(req: TokenSafetyRequest): Promise<TokenSafetyResponse> {
  if (req.chain === "solana") {
    return runSolanaTokenSafety({
      tokenAddress: req.tokenAddress,
      testAmountNative: req.testAmountNative,
    });
  }
  if (req.chain === "ton") {
    return runTonTokenSafety({
      tokenAddress: req.tokenAddress,
      testAmountNative: req.testAmountNative,
    });
  }
  if (isEvmChain(req.chain)) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(req.tokenAddress)) {
      throw new Error(`Invalid EVM tokenAddress '${req.tokenAddress}' for chain '${req.chain}'`);
    }
    return runEvmTokenSafety({
      chain: req.chain,
      tokenAddress: req.tokenAddress,
      testAmountNative: req.testAmountNative,
    });
  }
  throw new Error(`Unsupported chain: ${String(req.chain)}`);
}

export async function executeAddressRisk(req: AddressRiskRequest): Promise<AddressRiskResponse> {
  if (req.chain === "solana") {
    return runSolanaAddressRisk({ address: req.address });
  }
  if (req.chain === "ton") {
    return runTonAddressRisk({ address: req.address });
  }
  if (isEvmChain(req.chain)) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(req.address)) {
      throw new Error(`Invalid EVM address '${req.address}' for chain '${req.chain}'`);
    }
    return runEvmAddressRisk({
      chain: req.chain,
      address: req.address,
    });
  }
  throw new Error(`Unsupported chain: ${String(req.chain)}`);
}
