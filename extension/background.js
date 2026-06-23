const CHAINS = [
  {
    chainId: "0x7a69",
    name: "Hardhat",
    rpcUrl: "http://127.0.0.1:8545",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  },
  {
    chainId: "0xaa36a7",
    name: "Sepolia",
    rpcUrl: "https://rpc.sepolia.org",
    nativeCurrency: { name: "Sepolia Ether", symbol: "ETH", decimals: 18 },
  },
  {
    chainId: "0x1",
    name: "Ethereum",
    rpcUrl: "https://eth.llamarpc.com",
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  },
];

const ACCOUNTS = [
  {
    address: "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    index: 0,
    name: "Account 1",
  },
  {
    address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    index: 1,
    name: "Account 2",
  },
];

const DEFAULT_STATE = {
  accounts: ACCOUNTS,
  selectedAccount: ACCOUNTS[0],
  chains: CHAINS,
  selectedChain: CHAINS[0],
  permissions: {},
  pendingApprovals: {},
  locked: true,
};

async function readState() {
  return chrome.storage.local.get(DEFAULT_STATE);
}

async function writeState(patch) {
  await chrome.storage.local.set(patch);
}

function normalizeOrigin(sender) {
  try {
    return new URL(sender.origin || sender.url || "").origin;
  } catch {
    return "";
  }
}

function rpcError(code, message) {
  return { code, message };
}

function connectedAccounts(state, origin) {
  if (state.locked || !state.permissions[origin]) return [];
  return [state.selectedAccount.address];
}

async function handleWalletCommand(message) {
  const state = await readState();

  if (message.command === "approveOrigin") {
    const pendingApprovals = { ...state.pendingApprovals };
    delete pendingApprovals[message.origin];
    await writeState({
      pendingApprovals,
      permissions: {
        ...state.permissions,
        [message.origin]: {
          origin: message.origin,
          accountAddress: state.selectedAccount.address,
          connectedAt: Date.now(),
        },
      },
    });
    return { ok: true };
  }

  if (message.command === "rejectOrigin") {
    const pendingApprovals = { ...state.pendingApprovals };
    delete pendingApprovals[message.origin];
    await writeState({ pendingApprovals });
    return { ok: true };
  }

  if (message.command === "revokeOrigin") {
    const permissions = { ...state.permissions };
    delete permissions[message.origin];
    await writeState({ permissions });
    return { ok: true };
  }

  if (message.command === "setLocked") {
    await writeState({ locked: Boolean(message.locked) });
    return { ok: true };
  }

  if (message.command === "selectAccount") {
    const selectedAccount = state.accounts.find((account) => account.address === message.address);
    if (!selectedAccount) throw rpcError(4100, "Unknown account.");
    await writeState({ selectedAccount });
    return { ok: true };
  }

  if (message.command === "selectChain") {
    const selectedChain = state.chains.find((chain) => chain.chainId === message.chainId);
    if (!selectedChain) throw rpcError(4902, "Unknown chain.");
    await writeState({ selectedChain });
    return { ok: true };
  }

  throw rpcError(4200, `Unsupported wallet command: ${message.command}`);
}

async function handleProviderRequest(message, sender) {
  const origin = normalizeOrigin(sender);
  const state = await readState();
  const method = message.method;

  if (method === "eth_chainId") return state.selectedChain.chainId;
  if (method === "net_version") return String(Number.parseInt(state.selectedChain.chainId, 16));
  if (method === "eth_accounts") return connectedAccounts(state, origin);

  if (method === "eth_requestAccounts") {
    if (state.locked) throw rpcError(4100, "Solidity Wallet is locked.");
    if (state.permissions[origin]) return [state.selectedAccount.address];

    await writeState({
      pendingApprovals: {
        ...state.pendingApprovals,
        [origin]: {
          origin,
          requestedAt: Date.now(),
          type: "connect",
        },
      },
    });
    throw rpcError(4001, "Open Solidity Wallet to approve this site.");
  }

  if (method === "wallet_switchEthereumChain") {
    const requestedChainId = message.params?.[0]?.chainId;
    const selectedChain = state.chains.find((chain) => chain.chainId.toLowerCase() === String(requestedChainId).toLowerCase());
    if (!selectedChain) throw rpcError(4902, "Unknown chain.");
    await writeState({ selectedChain });
    return null;
  }

  if (["personal_sign", "eth_signTypedData_v4", "eth_sendTransaction"].includes(method)) {
    if (!state.permissions[origin]) throw rpcError(4100, "Site is not connected.");
    throw rpcError(4200, `${method} confirmation UI is not implemented yet.`);
  }

  throw rpcError(4200, `Unsupported method: ${method}`);
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.target === "solidity-wallet-background") {
    handleProviderRequest(message, sender)
      .then((result) => sendResponse({ id: message.id, result }))
      .catch((error) => sendResponse({ id: message.id, error }));
    return true;
  }

  if (message?.target === "solidity-wallet-command") {
    handleWalletCommand(message)
      .then((result) => sendResponse({ result }))
      .catch((error) => sendResponse({ error }));
    return true;
  }

  return false;
});

chrome.runtime.onInstalled.addListener(async () => {
  const state = await readState();
  await writeState({
    accounts: state.accounts?.length ? state.accounts : ACCOUNTS,
    selectedAccount: state.selectedAccount?.address ? state.selectedAccount : ACCOUNTS[0],
    chains: state.chains?.length ? state.chains : CHAINS,
    selectedChain: state.selectedChain?.chainId ? state.selectedChain : CHAINS[0],
    permissions: state.permissions || {},
    pendingApprovals: state.pendingApprovals || {},
    locked: state.locked,
  });
});
