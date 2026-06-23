"use client";

// @ts-ignore
import * as aesjs from "aes-js";
import { useCallback, useEffect, useMemo, useState } from "react";
import dynamic from "next/dynamic";
import {
  ArrowDownLeft,
  ArrowUpRight,
  CheckCircle2,
  ChevronRight,
  Clock,
  Coins,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  WalletCards,
} from "lucide-react";
import {
  createPublicClient,
  createWalletClient,
  defineChain,
  formatEther,
  http,
  isAddress,
  parseEther,
} from "viem";
import { generateMnemonic, mnemonicToAccount, english } from "viem/accounts";
import * as aesjs from "aes-js";

const QRCodeSVG = dynamic(
  () => import("qrcode.react").then((mod) => mod.QRCodeSVG),
  { ssr: false },
);

const hardhatChain = defineChain({
  id: 31337,
  name: "Hardhat",
  nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
  rpcUrls: { default: { http: ["http://127.0.0.1:8545"] } },
});

const SUPPORTED_CHAINS = [
  {
    id: 31337,
    name: "Hardhat",
    label: "Local",
    chain: hardhatChain,
    rpc: "http://127.0.0.1:8545",
  },
  {
    id: 11155111,
    name: "Sepolia",
    label: "Test",
    chain: defineChain({
      id: 11155111,
      name: "Sepolia",
      nativeCurrency: { decimals: 18, name: "Sepolia Ether", symbol: "ETH" },
      rpcUrls: { default: { http: ["https://rpc.sepolia.org"] } },
    }),
    rpc: "https://rpc.sepolia.org",
  },
  {
    id: 1,
    name: "Ethereum",
    label: "Main",
    chain: defineChain({
      id: 1,
      name: "Ethereum",
      nativeCurrency: { decimals: 18, name: "Ether", symbol: "ETH" },
      rpcUrls: { default: { http: ["https://eth.llamarpc.com"] } },
    }),
    rpc: "https://eth.llamarpc.com",
  },
] as const;

const STORAGE_KEYS = {
  vault: "solidity_wallet_vault",
  wallets: "solidity_wallet_accounts",
  activeIndex: "solidity_wallet_active_index",
  history: "solidity_wallet_history",
  chainIndex: "solidity_wallet_chain_index",
};

const LEGACY_KEYS = {
  vault: "encrypted_wallet",
  wallets: "clam_wallets",
  address: "wallet_address",
  history: "clam_history",
};

const KDF_ITERATIONS = 250_000;
const legacyAes = aesjs as unknown as {
  ModeOfOperation: {
    ctr: new (key: Uint8Array) => { decrypt(data: Uint8Array): Uint8Array };
  };
};

type WalletAccount = { address: `0x${string}`; index: number };
type TxRecord = {
  hash: string;
  from: string;
  to: string;
  amount: string;
  type: "SEND" | "RECEIVE";
  chain: string;
  time: string;
};
type VaultEnvelope = {
  version: 2;
  kdf: "PBKDF2-SHA256";
  cipher: "AES-GCM";
  iterations: number;
  salt: string;
  iv: string;
  data: string;
};

function bytesToBase64(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes));
}

function base64ToBytes(value: string) {
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

function bytesToHex(bytes: Uint8Array) {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex: string) {
  const normalized = hex.startsWith("0x") ? hex.slice(2) : hex;
  return Uint8Array.from(normalized.match(/.{1,2}/g)?.map((byte) => Number.parseInt(byte, 16)) ?? []);
}

function toArrayBuffer(bytes: Uint8Array) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function looksLikeMnemonic(value: string | null) {
  return Boolean(value && value.trim().split(/\s+/).length >= 12);
}

async function deriveAesKey(password: string, salt: Uint8Array, iterations: number) {
  const passwordKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: toArrayBuffer(salt), iterations, hash: "SHA-256" },
    passwordKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptMnemonic(mnemonic: string, password: string): Promise<VaultEnvelope> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKey(password, salt, KDF_ITERATIONS);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(new TextEncoder().encode(mnemonic)),
  );

  return {
    version: 2,
    kdf: "PBKDF2-SHA256",
    cipher: "AES-GCM",
    iterations: KDF_ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    data: bytesToBase64(new Uint8Array(encrypted)),
  };
}

async function decryptMnemonic(envelope: VaultEnvelope, password: string) {
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const key = await deriveAesKey(password, salt, envelope.iterations);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(base64ToBytes(envelope.data)),
  );
  return new TextDecoder().decode(decrypted);
}

function decryptLegacyMnemonic(password: string) {
  const encryptedHex = localStorage.getItem(LEGACY_KEYS.vault);
  if (!encryptedHex) return null;

  try {
    const key = new TextEncoder().encode(password.padEnd(32, "0")).slice(0, 32);
    const aesCtr = new legacyAes.ModeOfOperation.ctr(key);
    const decrypted = aesCtr.decrypt(hexToBytes(encryptedHex));
    const mnemonic = new TextDecoder().decode(decrypted);
    return looksLikeMnemonic(mnemonic) ? mnemonic : null;
  } catch {
    return null;
  }
}

function shortAddress(address: string) {
  if (!address) return "";
  return `${address.slice(0, 6)}...${address.slice(-4)}`;
}

function parseStoredAccounts(raw: string | null): WalletAccount[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item) => isAddress(item.address) && Number.isInteger(item.index))
      .map((item) => ({ address: item.address, index: item.index }));
  } catch {
    return [];
  }
}

function BrandMark({ className = "h-10 w-10" }: { className?: string }) {
  return (
    <div className={`${className} grid place-items-center rounded-xl bg-slate-950 text-white shadow-lg shadow-cyan-200`}>
      <div className="h-5 w-5 rounded-md border-2 border-cyan-300 bg-emerald-400/20 rotate-45" />
    </div>
  );
}

export default function Home() {
  const [wallets, setWallets] = useState<WalletAccount[]>([]);
  const [activeIdx, setActiveIdx] = useState(0);
  const [draftMnemonic, setDraftMnemonic] = useState("");
  const [password, setPassword] = useState("");
  const [unlockPass, setUnlockPass] = useState("");
  const [isSaved, setIsSaved] = useState(false);
  const [isUnlocked, setIsUnlocked] = useState(false);
  const [isLegacyVault, setIsLegacyVault] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState("");
  const [balancesMap, setBalancesMap] = useState<Record<string, string>>({});
  const [history, setHistory] = useState<TxRecord[]>([]);
  const [currentChainIdx, setCurrentChainIdx] = useState(0);
  const [showReceive, setShowReceive] = useState(false);
  const [showSend, setShowSend] = useState(false);
  const [showBackup, setShowBackup] = useState(false);
  const [showMnemonic, setShowMnemonic] = useState(false);
  const [selectedTx, setSelectedTx] = useState<TxRecord | null>(null);
  const [exportedSecret, setExportedSecret] = useState("");
  const [sendTo, setSendTo] = useState("");
  const [sendAmount, setSendAmount] = useState("");
  const [copied, setCopied] = useState(false);

  const activeWallet = wallets[activeIdx] ?? wallets[0];
  const activeAddress = activeWallet?.address ?? "";
  const activeChain = SUPPORTED_CHAINS[currentChainIdx];

  const totalBalance = useMemo(() => {
    return Object.values(balancesMap)
      .reduce((sum, value) => sum + Number.parseFloat(value || "0"), 0)
      .toFixed(4);
  }, [balancesMap]);

  useEffect(() => {
    const savedVault = localStorage.getItem(STORAGE_KEYS.vault);
    const legacyVault = localStorage.getItem(LEGACY_KEYS.vault);
    const savedAccounts = parseStoredAccounts(
      localStorage.getItem(STORAGE_KEYS.wallets) ?? localStorage.getItem(LEGACY_KEYS.wallets),
    );
    const savedHistory = localStorage.getItem(STORAGE_KEYS.history) ?? localStorage.getItem(LEGACY_KEYS.history);
    const savedActiveIndex = Number(localStorage.getItem(STORAGE_KEYS.activeIndex) ?? 0);
    const savedChainIndex = Number(localStorage.getItem(STORAGE_KEYS.chainIndex) ?? 0);

    setIsSaved(Boolean(savedVault || legacyVault));
    setIsLegacyVault(Boolean(!savedVault && legacyVault));
    setWallets(savedAccounts);
    setActiveIdx(Number.isInteger(savedActiveIndex) ? savedActiveIndex : 0);
    setCurrentChainIdx(SUPPORTED_CHAINS[savedChainIndex] ? savedChainIndex : 0);

    if (savedHistory) {
      try {
        const parsed = JSON.parse(savedHistory);
        if (Array.isArray(parsed)) setHistory(parsed.slice(0, 20));
      } catch {
        setHistory([]);
      }
    }
  }, []);

  async function readVault(passwordValue: string) {
    const rawVault = localStorage.getItem(STORAGE_KEYS.vault);
    if (rawVault) {
      const envelope = JSON.parse(rawVault) as VaultEnvelope;
      const mnemonic = await decryptMnemonic(envelope, passwordValue);
      if (!looksLikeMnemonic(mnemonic)) throw new Error("Invalid vault");
      return mnemonic;
    }

    const legacyMnemonic = decryptLegacyMnemonic(passwordValue);
    if (legacyMnemonic) return legacyMnemonic;
    throw new Error("Invalid password");
  }

  async function writeVault(mnemonic: string, passwordValue: string, accounts: WalletAccount[]) {
    const envelope = await encryptMnemonic(mnemonic, passwordValue);
    localStorage.setItem(STORAGE_KEYS.vault, JSON.stringify(envelope));
    localStorage.setItem(STORAGE_KEYS.wallets, JSON.stringify(accounts));
    localStorage.setItem(STORAGE_KEYS.activeIndex, String(activeIdx));
    localStorage.setItem(STORAGE_KEYS.chainIndex, String(currentChainIdx));
    localStorage.removeItem(LEGACY_KEYS.vault);
    localStorage.removeItem(LEGACY_KEYS.wallets);
    localStorage.removeItem(LEGACY_KEYS.address);
    setIsLegacyVault(false);
  }

  const refreshAllBalances = useCallback(async (list = wallets) => {
    if (list.length === 0) return;
    setIsLoading(true);
    setError("");

    try {
      const client = createPublicClient({
        chain: activeChain.chain,
        transport: http(activeChain.rpc, { timeout: 7000 }),
      });
      const entries = await Promise.all(
        list.map(async (wallet) => {
          try {
            const balance = await client.getBalance({ address: wallet.address });
            return [wallet.address, formatEther(balance)] as const;
          } catch {
            return [wallet.address, "0"] as const;
          }
        }),
      );
      setBalancesMap(Object.fromEntries(entries));
    } catch {
      setError("RPC 连接失败，请检查网络或本地节点。");
    } finally {
      setIsLoading(false);
    }
  }, [activeChain.chain, activeChain.rpc, wallets]);

  useEffect(() => {
    if (isSaved && wallets.length > 0) void refreshAllBalances(wallets);
  }, [isSaved, refreshAllBalances, wallets]);

  function addHistory(record: Omit<TxRecord, "time" | "chain">) {
    const next = [
      { ...record, chain: activeChain.name, time: new Date().toLocaleString() },
      ...history,
    ].slice(0, 20);
    setHistory(next);
    localStorage.setItem(STORAGE_KEYS.history, JSON.stringify(next));
  }

  function createNewWallet() {
    const mnemonic = generateMnemonic(english);
    const account = mnemonicToAccount(mnemonic, { accountIndex: 0 });
    setDraftMnemonic(mnemonic);
    setWallets([{ address: account.address, index: 0 }]);
    setActiveIdx(0);
    setError("");
  }

  async function saveWallet() {
    if (password.length < 10) {
      setError("生产钱包密码至少需要 10 位。");
      return;
    }
    if (!looksLikeMnemonic(draftMnemonic) || wallets.length === 0) {
      setError("请先创建钱包并备份助记词。");
      return;
    }

    try {
      await writeVault(draftMnemonic, password, wallets);
      setIsSaved(true);
      setIsUnlocked(true);
      setPassword("");
      setShowMnemonic(false);
      await refreshAllBalances(wallets);
    } catch {
      setError("保存钱包失败，请刷新后重试。");
    }
  }

  async function handleUnlock() {
    if (unlockPass.length < 6) {
      setError("请输入钱包密码。");
      return;
    }

    try {
      const mnemonic = await readVault(unlockPass);
      if (isLegacyVault) await writeVault(mnemonic, unlockPass, wallets);
      setIsUnlocked(true);
      setUnlockPass("");
      setError("");
      await refreshAllBalances(wallets);
    } catch {
      setUnlockPass("");
      setError("密码错误，解锁失败。");
    }
  }

  function handleResetWallet() {
    const shouldReset = confirm("这只会删除 Solidity Wallet 的本地数据。没有备份助记词时，资产将无法恢复。确认重置？");
    if (!shouldReset) return;
    Object.values(STORAGE_KEYS).forEach((key) => localStorage.removeItem(key));
    Object.values(LEGACY_KEYS).forEach((key) => localStorage.removeItem(key));
    window.location.reload();
  }

  async function addAccount() {
    const pwd = prompt("输入钱包密码派生新账户：");
    if (!pwd) return;

    try {
      const mnemonic = await readVault(pwd);
      const nextIndex = wallets.length;
      const account = mnemonicToAccount(mnemonic, { accountIndex: nextIndex });
      const nextWallets = [...wallets, { address: account.address, index: nextIndex }];
      setWallets(nextWallets);
      localStorage.setItem(STORAGE_KEYS.wallets, JSON.stringify(nextWallets));
      await refreshAllBalances(nextWallets);
    } catch {
      setError("密码错误，无法派生新账户。");
    }
  }

  async function exportSecret(type: "MNEMONIC" | "PRIVATE_KEY") {
    const pwd = prompt("请输入钱包密码验证：");
    if (!pwd) return;

    try {
      const mnemonic = await readVault(pwd);
      if (type === "MNEMONIC") {
        setExportedSecret(mnemonic);
      } else {
        const account = mnemonicToAccount(mnemonic, { accountIndex: activeWallet.index });
        const hdKey = account.getHdKey();
        if (!hdKey.privateKey) throw new Error("Missing private key");
        setExportedSecret(`0x${bytesToHex(hdKey.privateKey)}`);
      }
      setShowBackup(true);
      setError("");
    } catch {
      setError("密码错误，无法导出密钥。");
    }
  }

  async function sendTransaction() {
    if (!activeWallet) return;
    if (!isAddress(sendTo)) {
      setError("接收地址格式无效。");
      return;
    }

    let amount;
    try {
      amount = parseEther(sendAmount);
    } catch {
      setError("转账数量格式无效。");
      return;
    }
    if (amount <= 0n) {
      setError("转账数量必须大于 0。");
      return;
    }

    const pwd = prompt("输入钱包密码授权转账：");
    if (!pwd) return;

    try {
      const mnemonic = await readVault(pwd);
      const account = mnemonicToAccount(mnemonic, { accountIndex: activeWallet.index });
      const client = createWalletClient({
        account,
        chain: activeChain.chain,
        transport: http(activeChain.rpc, { timeout: 10000 }),
      });
      const hash = await client.sendTransaction({ to: sendTo, value: amount });
      addHistory({ hash, from: activeWallet.address, to: sendTo, amount: sendAmount, type: "SEND" });
      setShowSend(false);
      setSendTo("");
      setSendAmount("");
      setTimeout(() => void refreshAllBalances(), 1200);
    } catch {
      setError("交易失败：请确认余额、RPC 网络和本地节点配置。");
    }
  }

  async function injectHardhatFunds() {
    if (activeChain.id !== 31337 || !activeAddress) return;
    try {
      const faucet = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
      const client = createWalletClient({ chain: hardhatChain, transport: http(activeChain.rpc) });
      const hash = await client.sendTransaction({
        account: faucet,
        to: activeAddress,
        value: parseEther("100"),
      });
      addHistory({ hash, from: "Hardhat faucet", to: activeAddress, amount: "100", type: "RECEIVE" });
      setTimeout(() => void refreshAllBalances(), 1200);
    } catch {
      setError("注入失败：请确认 Hardhat 节点正在运行。");
    }
  }

  async function copyText(value: string) {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  }

  if (isSaved && !isUnlocked) {
    return (
      <main className="min-h-screen bg-[#f7f9fb] px-5 py-8 text-slate-950">
        <section className="mx-auto flex min-h-[80vh] w-full max-w-sm flex-col justify-center">
          <div className="mb-8 flex justify-center">
            <BrandMark className="h-20 w-20" />
          </div>
          <h1 className="text-center text-3xl font-black">Solidity Wallet</h1>
          <p className="mt-2 text-center text-xs font-bold uppercase tracking-[0.24em] text-slate-400">
            Secure local vault
          </p>
          {isLegacyVault && (
            <div className="mt-6 rounded-2xl border border-amber-200 bg-amber-50 p-4 text-xs font-semibold text-amber-800">
              检测到旧版 CLAM vault。解锁成功后会自动迁移到 AES-GCM 加密格式。
            </div>
          )}
          <div className="mt-8 space-y-3">
            <input
              className="w-full rounded-2xl border border-slate-200 bg-white px-5 py-4 text-center text-lg font-bold outline-none transition focus:border-cyan-400"
              type="password"
              placeholder="输入钱包密码"
              value={unlockPass}
              onChange={(event) => setUnlockPass(event.target.value)}
              onKeyDown={(event) => event.key === "Enter" && void handleUnlock()}
            />
            <button
              className="w-full rounded-2xl bg-slate-950 py-4 text-sm font-black text-white shadow-xl shadow-slate-200 transition active:scale-[0.98]"
              onClick={() => void handleUnlock()}
            >
              解锁钱包
            </button>
            <button
              className="w-full py-3 text-[11px] font-black uppercase tracking-widest text-slate-400 transition hover:text-rose-500"
              onClick={handleResetWallet}
            >
              重置本钱包
            </button>
          </div>
          {error && <p className="mt-5 rounded-xl bg-rose-50 p-3 text-center text-xs font-bold text-rose-600">{error}</p>}
        </section>
      </main>
    );
  }

  return (
    <main className="min-h-screen bg-[#f7f9fb] px-5 py-6 text-slate-950">
      <div className="mx-auto w-full max-w-md pb-16">
        <header className="mb-6 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <BrandMark />
            <div>
              <p className="text-xl font-black leading-none">Solidity Wallet</p>
              <p className="mt-1 text-[10px] font-black uppercase tracking-[0.22em] text-slate-400">EVM Vault</p>
            </div>
          </div>
          {isSaved && (
            <button
              className="grid h-10 w-10 place-items-center rounded-xl border border-slate-200 bg-white text-slate-500 transition hover:text-slate-950"
              title="锁定钱包"
              onClick={() => setIsUnlocked(false)}
            >
              <Lock size={17} />
            </button>
          )}
        </header>

        {error && (
          <div className="mb-4 rounded-2xl border border-rose-100 bg-rose-50 p-4 text-xs font-bold text-rose-700">
            {error}
          </div>
        )}

        {isSaved ? (
          <>
            <section className="mb-4 rounded-3xl border border-slate-200 bg-white p-5 shadow-sm">
              <div className="mb-5 flex items-center justify-between">
                <div className="flex items-center gap-2 text-slate-400">
                  <WalletCards size={15} />
                  <span className="text-[11px] font-black uppercase tracking-widest">Portfolio</span>
                </div>
                <div className="relative group">
                  <button className="flex items-center gap-2 rounded-xl bg-slate-100 px-3 py-2 text-[11px] font-black">
                    <span className="h-2 w-2 rounded-full bg-emerald-500" />
                    {activeChain.name}
                    <ChevronRight className="rotate-90 text-slate-400" size={13} />
                  </button>
                  <div className="invisible absolute right-0 z-30 mt-2 w-44 rounded-2xl border border-slate-100 bg-white p-2 opacity-0 shadow-xl transition group-hover:visible group-hover:opacity-100">
                    {SUPPORTED_CHAINS.map((chain, index) => (
                      <button
                        key={chain.id}
                        className={`flex w-full items-center justify-between rounded-xl px-3 py-2 text-left text-xs font-bold transition ${
                          currentChainIdx === index ? "bg-cyan-50 text-cyan-700" : "text-slate-500 hover:bg-slate-50"
                        }`}
                        onClick={() => {
                          setCurrentChainIdx(index);
                          localStorage.setItem(STORAGE_KEYS.chainIndex, String(index));
                        }}
                      >
                        {chain.name}
                        <span className="text-[9px] uppercase tracking-widest">{chain.label}</span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              <p className="text-[11px] font-black uppercase tracking-widest text-slate-400">Total balance</p>
              <div className="mt-2 flex items-end justify-between">
                <h2 className="text-5xl font-black tracking-tight">{totalBalance}</h2>
                <span className="mb-2 rounded-full bg-emerald-50 px-3 py-1 text-xs font-black text-emerald-700">ETH</span>
              </div>

              <div className="mt-6 rounded-2xl bg-slate-50 p-4">
                <div className="flex items-center justify-between">
                  <p className="text-[11px] font-black uppercase tracking-widest text-slate-400">
                    Account #{activeWallet?.index ?? 0}
                  </p>
                  <button
                    className="text-slate-400 transition hover:text-slate-900"
                    title="刷新余额"
                    onClick={() => void refreshAllBalances()}
                  >
                    <RefreshCw className={isLoading ? "animate-spin" : ""} size={15} />
                  </button>
                </div>
                <p className="mt-2 text-3xl font-black">
                  {Number.parseFloat(balancesMap[activeAddress] || "0").toFixed(4)}
                  <span className="ml-2 text-base text-cyan-600">ETH</span>
                </p>
                <button
                  className="mt-3 flex w-full items-center justify-between rounded-xl border border-slate-200 bg-white px-3 py-2 text-left font-mono text-xs text-slate-500"
                  onClick={() => void copyText(activeAddress)}
                >
                  {activeAddress}
                  <Copy size={14} />
                </button>
              </div>
            </section>

            <section className="mb-5 flex gap-2 overflow-x-auto pb-1">
              {wallets.map((wallet, index) => (
                <button
                  key={wallet.address}
                  className={`shrink-0 rounded-xl border px-4 py-2 text-xs font-black transition ${
                    activeIdx === index
                      ? "border-slate-950 bg-slate-950 text-white"
                      : "border-slate-200 bg-white text-slate-500"
                  }`}
                  onClick={() => {
                    setActiveIdx(index);
                    localStorage.setItem(STORAGE_KEYS.activeIndex, String(index));
                  }}
                >
                  Acc #{wallet.index}
                </button>
              ))}
              <button
                className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-dashed border-slate-300 bg-white text-slate-500"
                title="派生账户"
                onClick={() => void addAccount()}
              >
                <Plus size={17} />
              </button>
              <button
                className="grid h-10 w-10 shrink-0 place-items-center rounded-xl border border-slate-200 bg-white text-slate-500"
                title="导出密钥"
                onClick={() => void exportSecret("MNEMONIC")}
              >
                <KeyRound size={16} />
              </button>
            </section>

            <section className="grid grid-cols-3 gap-3">
              <button className="wallet-action" onClick={() => setShowReceive(true)}>
                <ArrowDownLeft />
                <span>接收</span>
              </button>
              <button className="wallet-action" onClick={() => setShowSend(true)}>
                <ArrowUpRight />
                <span>发送</span>
              </button>
              <button
                className="wallet-action wallet-action-primary"
                disabled={activeChain.id !== 31337}
                onClick={() => void injectHardhatFunds()}
              >
                <Coins />
                <span>注入</span>
              </button>
            </section>

            <section className="mt-6 overflow-hidden rounded-3xl border border-cyan-200 bg-slate-950 p-5 text-white shadow-xl shadow-cyan-100">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2 text-cyan-200">
                    <ShieldCheck size={15} />
                    <span className="text-[11px] font-black uppercase tracking-widest">Extension Mode</span>
                  </div>
                  <h3 className="mt-3 text-2xl font-black tracking-tight">dApp 连接中心已加入</h3>
                  <p className="mt-2 text-sm font-medium leading-6 text-slate-300">
                    扩展目录现在包含 Manifest V3、popup、background、content script 和注入式 EIP-1193 provider。
                  </p>
                </div>
                <span className="rounded-full bg-emerald-400/10 px-3 py-1 text-[10px] font-black uppercase tracking-widest text-emerald-300">
                  Ready
                </span>
              </div>

              <div className="mt-5 grid grid-cols-2 gap-3">
                <div className="rounded-2xl bg-white/10 p-4">
                  <p className="text-[10px] font-black uppercase tracking-widest text-slate-400">Provider</p>
                  <p className="mt-2 text-sm font-black">window.ethereum</p>
                  <p className="mt-1 text-xs font-semibold text-slate-400">accounts / chainId / switch chain</p>
                </div>
                <div className="rounded-2xl bg-white/10 p-4">
                  <p className="text-[10px] font-black uppercase tracking-widest text-slate-400">Permissions</p>
                  <p className="mt-2 text-sm font-black">站点授权队列</p>
                  <p className="mt-1 text-xs font-semibold text-slate-400">允许 / 拒绝 / 撤销连接</p>
                </div>
              </div>

              <div className="mt-4 rounded-2xl border border-white/10 bg-white/5 p-4">
                <p className="text-[10px] font-black uppercase tracking-widest text-slate-400">加载路径</p>
                <p className="mt-2 break-all font-mono text-[11px] text-cyan-100">
                  /Users/linyuanyuan/solidity-wallet/extension
                </p>
              </div>
            </section>

            <section className="mt-6 rounded-3xl border border-slate-200 bg-white p-5 shadow-sm">
              <div className="mb-4 flex items-center justify-between">
                <div className="flex items-center gap-2 text-slate-400">
                  <Clock size={14} />
                  <span className="text-[11px] font-black uppercase tracking-widest">Activity</span>
                </div>
                <button
                  className="text-slate-300 transition hover:text-rose-500"
                  title="清空活动"
                  onClick={() => {
                    setHistory([]);
                    localStorage.removeItem(STORAGE_KEYS.history);
                  }}
                >
                  <Trash2 size={14} />
                </button>
              </div>
              {history.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-slate-200 py-8 text-center text-xs font-bold text-slate-300">
                  暂无交易记录
                </div>
              ) : (
                <div className="space-y-2">
                  {history.map((item) => (
                    <button
                      key={item.hash}
                      className="flex w-full items-center justify-between rounded-2xl p-3 text-left transition hover:bg-slate-50"
                      onClick={() => setSelectedTx(item)}
                    >
                      <div className="flex items-center gap-3">
                        <div className={`rounded-xl p-2 ${item.type === "SEND" ? "bg-rose-50 text-rose-600" : "bg-emerald-50 text-emerald-600"}`}>
                          {item.type === "SEND" ? <ArrowUpRight size={16} /> : <ArrowDownLeft size={16} />}
                        </div>
                        <div>
                          <p className="text-sm font-black">{item.type === "SEND" ? "转出" : "存入"}</p>
                          <p className="font-mono text-[10px] text-slate-400">{shortAddress(item.hash)}</p>
                        </div>
                      </div>
                      <div className="text-right">
                        <p className="text-sm font-black">{item.type === "SEND" ? "-" : "+"}{item.amount} ETH</p>
                        <p className="text-[10px] font-bold text-slate-300">{item.chain}</p>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </section>
          </>
        ) : (
          <>
            <section className="rounded-3xl border border-slate-200 bg-white p-6 shadow-sm">
              {!draftMnemonic ? (
                <div className="py-14 text-center">
                  <BrandMark className="mx-auto h-16 w-16" />
                  <h1 className="mt-6 text-3xl font-black">创建 Solidity Wallet</h1>
                  <p className="mx-auto mt-3 max-w-xs text-sm font-medium leading-6 text-slate-500">
                    本地生成 EVM 助记词，使用 WebCrypto AES-GCM 加密保存。请先离线备份助记词。
                  </p>
                  <button
                    className="mt-8 rounded-2xl bg-slate-950 px-8 py-4 text-sm font-black text-white shadow-xl shadow-slate-200 transition active:scale-[0.98]"
                    onClick={createNewWallet}
                  >
                    创建新钱包
                  </button>
                </div>
              ) : (
                <div className="space-y-5">
                  <div className="flex items-center justify-between">
                    <div>
                      <p className="text-lg font-black">备份助记词</p>
                      <p className="mt-1 text-xs font-bold text-slate-400">保存后将不再默认显示。</p>
                    </div>
                    <button
                      className="grid h-10 w-10 place-items-center rounded-xl bg-slate-100 text-slate-600"
                      onClick={() => setShowMnemonic(!showMnemonic)}
                    >
                      {showMnemonic ? <EyeOff size={17} /> : <Eye size={17} />}
                    </button>
                  </div>
                  <div className="grid grid-cols-3 gap-2">
                    {draftMnemonic.split(" ").map((word, index) => (
                      <div key={`${word}-${index}`} className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-center">
                        <span className="block text-[9px] font-black text-slate-300">{index + 1}</span>
                        <span className="text-xs font-black text-slate-700">{showMnemonic ? word : "••••"}</span>
                      </div>
                    ))}
                  </div>
                  <input
                    className="w-full rounded-2xl border border-slate-200 bg-slate-50 px-5 py-4 text-center text-sm font-bold outline-none transition focus:border-cyan-400"
                    type="password"
                    placeholder="设置至少 10 位密码"
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                  />
                  <button
                    className="w-full rounded-2xl bg-slate-950 py-4 text-sm font-black text-white"
                    onClick={() => void saveWallet()}
                  >
                    加密保存并进入
                  </button>
                </div>
              )}
            </section>

            <section className="mt-6 rounded-3xl border border-cyan-200 bg-slate-950 p-5 text-white shadow-xl shadow-cyan-100">
              <div className="flex items-center gap-2 text-cyan-200">
                <ShieldCheck size={15} />
                <span className="text-[11px] font-black uppercase tracking-widest">Extension Mode</span>
              </div>
              <h3 className="mt-3 text-2xl font-black tracking-tight">小狐狸式扩展已开始接入</h3>
              <p className="mt-2 text-sm font-medium leading-6 text-slate-300">
                已新增 Manifest V3 扩展、站点授权、撤销连接、网络切换和测试 dApp。加载 extension 目录即可体验。
              </p>
            </section>
          </>
        )}
      </div>

      {showReceive && (
        <Modal onClose={() => setShowReceive(false)}>
          <h3 className="text-center text-lg font-black">接收 ETH</h3>
          <div className="mx-auto mt-6 grid h-48 w-48 place-items-center rounded-3xl border border-slate-100 bg-white">
            <QRCodeSVG value={activeAddress} size={164} bgColor="#FFFFFF" fgColor="#020617" level="H" />
          </div>
          <p className="mt-5 break-all rounded-2xl bg-slate-50 p-4 text-center font-mono text-xs text-slate-500">
            {activeAddress}
          </p>
          <button className="mt-5 w-full rounded-2xl bg-slate-950 py-4 text-sm font-black text-white" onClick={() => void copyText(activeAddress)}>
            {copied ? "已复制" : "复制地址"}
          </button>
        </Modal>
      )}

      {showSend && (
        <Modal onClose={() => setShowSend(false)}>
          <h3 className="text-lg font-black">发送资产</h3>
          <div className="mt-5 space-y-4">
            <label className="block">
              <span className="mb-2 block text-[11px] font-black uppercase tracking-widest text-slate-400">接收地址</span>
              <input
                className="w-full rounded-2xl border border-slate-200 bg-slate-50 p-4 font-mono text-sm outline-none focus:border-cyan-400"
                value={sendTo}
                onChange={(event) => setSendTo(event.target.value)}
              />
            </label>
            <label className="block">
              <span className="mb-2 block text-[11px] font-black uppercase tracking-widest text-slate-400">数量 ETH</span>
              <input
                className="w-full rounded-2xl border border-slate-200 bg-slate-50 p-4 text-sm outline-none focus:border-cyan-400"
                type="number"
                min="0"
                step="0.0001"
                value={sendAmount}
                onChange={(event) => setSendAmount(event.target.value)}
              />
            </label>
          </div>
          <button className="mt-6 w-full rounded-2xl bg-slate-950 py-4 text-sm font-black text-white" onClick={() => void sendTransaction()}>
            确认发送
          </button>
        </Modal>
      )}

      {showBackup && (
        <Modal onClose={() => setShowBackup(false)}>
          <div className="mb-5 flex items-center justify-between">
            <h3 className="text-lg font-black">安全保险箱</h3>
            <ShieldCheck className="text-emerald-600" size={22} />
          </div>
          {exportedSecret.startsWith("0x") ? (
            <div className="rounded-2xl border border-rose-100 bg-rose-50 p-4">
              <p className="mb-3 text-center text-[11px] font-black uppercase tracking-widest text-rose-500">当前账户私钥</p>
              <p className="break-all text-center font-mono text-xs leading-6 text-rose-800">{exportedSecret}</p>
            </div>
          ) : (
            <div className="grid grid-cols-3 gap-2">
              {exportedSecret.split(" ").map((word, index) => (
                <div key={`${word}-${index}`} className="rounded-xl border border-slate-100 bg-slate-50 p-3 text-center">
                  <span className="block text-[9px] font-black text-slate-300">{index + 1}</span>
                  <span className="text-xs font-black text-slate-700">{word}</span>
                </div>
              ))}
            </div>
          )}
          <div className="mt-5 rounded-2xl border border-amber-100 bg-amber-50 p-4 text-xs font-bold leading-5 text-amber-800">
            请离线保存。任何人拿到助记词或私钥，都可以完全控制你的资产。
          </div>
          <div className="mt-5 grid grid-cols-2 gap-3">
            <button className="rounded-2xl bg-slate-100 py-4 text-sm font-black text-slate-700" onClick={() => void copyText(exportedSecret)}>
              复制
            </button>
            <button className="rounded-2xl bg-slate-950 py-4 text-sm font-black text-white" onClick={() => setShowBackup(false)}>
              完成
            </button>
          </div>
          <button className="mt-3 w-full text-xs font-black text-slate-400" onClick={() => void exportSecret("PRIVATE_KEY")}>
            查看当前账户私钥
          </button>
        </Modal>
      )}

      {selectedTx && (
        <Modal onClose={() => setSelectedTx(null)}>
          <h3 className="mb-5 flex items-center gap-2 text-lg font-black">
            交易详情 <CheckCircle2 className="text-emerald-600" size={18} />
          </h3>
          <div className="space-y-3">
            <Detail label="Hash" value={selectedTx.hash} />
            <Detail label="From" value={selectedTx.from} />
            <Detail label="To" value={selectedTx.to} />
            <Detail label="Network" value={selectedTx.chain} />
            <Detail label="Time" value={selectedTx.time} />
          </div>
          <button className="mt-5 w-full rounded-2xl bg-slate-950 py-4 text-sm font-black text-white" onClick={() => void copyText(selectedTx.hash)}>
            复制 Hash
          </button>
        </Modal>
      )}
    </main>
  );
}

function Modal({ children, onClose }: { children: React.ReactNode; onClose: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-end justify-center bg-slate-950/40 p-0 backdrop-blur-sm sm:items-center sm:p-6" onClick={onClose}>
      <div className="w-full max-w-md rounded-t-3xl bg-white p-6 shadow-2xl sm:rounded-3xl" onClick={(event) => event.stopPropagation()}>
        {children}
      </div>
    </div>
  );
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-2xl bg-slate-50 p-4">
      <p className="mb-1 text-[10px] font-black uppercase tracking-widest text-slate-400">{label}</p>
      <p className="break-all font-mono text-xs font-semibold text-slate-700">{value}</p>
    </div>
  );
}
