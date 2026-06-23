function shortAddress(address) {
  return `${address.slice(0, 6)}...${address.slice(-4)}`;
}

function formatTime(timestamp) {
  return new Date(timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function sendCommand(command) {
  return chrome.runtime.sendMessage({
    target: "solidity-wallet-command",
    ...command,
  });
}

async function readState() {
  return chrome.storage.local.get({
    locked: true,
    accounts: [],
    chains: [],
    selectedAccount: null,
    selectedChain: null,
    permissions: {},
    pendingApprovals: {},
  });
}

function renderAccountSelect(state) {
  const select = document.getElementById("accountSelect");
  select.innerHTML = state.accounts
    .map(
      (account) => `
        <option value="${account.address}" ${account.address === state.selectedAccount.address ? "selected" : ""}>
          ${account.name || `Account ${account.index + 1}`} - ${shortAddress(account.address)}
        </option>
      `,
    )
    .join("");
}

function renderChainSelect(state) {
  const select = document.getElementById("chainSelect");
  select.innerHTML = state.chains
    .map(
      (chain) => `
        <option value="${chain.chainId}" ${chain.chainId === state.selectedChain.chainId ? "selected" : ""}>
          ${chain.name}
        </option>
      `,
    )
    .join("");
}

function renderApprovals(state) {
  const list = document.getElementById("approvalList");
  const approvals = Object.values(state.pendingApprovals).sort((a, b) => b.requestedAt - a.requestedAt);
  if (approvals.length === 0) {
    list.className = "empty";
    list.textContent = "暂无待授权站点";
    return;
  }

  list.className = "stack";
  list.innerHTML = approvals
    .map(
      (approval) => `
        <article class="site-row">
          <div>
            <strong>${approval.origin}</strong>
            <span>${formatTime(approval.requestedAt)} 请求连接</span>
          </div>
          <div class="actions">
            <button class="secondary" data-action="reject" data-origin="${approval.origin}">拒绝</button>
            <button data-action="approve" data-origin="${approval.origin}">允许</button>
          </div>
        </article>
      `,
    )
    .join("");
}

function renderConnectedSites(state) {
  const list = document.getElementById("connectedList");
  const permissions = Object.values(state.permissions).sort((a, b) => b.connectedAt - a.connectedAt);
  document.getElementById("permissionCount").textContent = `${permissions.length} connected`;

  if (permissions.length === 0) {
    list.className = "empty";
    list.textContent = "暂无已连接站点";
    return;
  }

  list.className = "stack";
  list.innerHTML = permissions
    .map(
      (permission) => `
        <article class="site-row">
          <div>
            <strong>${permission.origin}</strong>
            <span>${shortAddress(permission.accountAddress)} · ${formatTime(permission.connectedAt)}</span>
          </div>
          <button class="secondary" data-action="revoke" data-origin="${permission.origin}">撤销</button>
        </article>
      `,
    )
    .join("");
}

async function render() {
  const state = await readState();
  if (!state.selectedAccount || !state.selectedChain) return;

  document.getElementById("lockState").textContent = state.locked ? "Locked" : "Unlocked";
  document.getElementById("lockState").className = state.locked ? "pill danger" : "pill";
  document.getElementById("lockButton").textContent = state.locked ? "解锁" : "锁定";
  document.getElementById("address").textContent = shortAddress(state.selectedAccount.address);

  renderAccountSelect(state);
  renderChainSelect(state);
  renderApprovals(state);
  renderConnectedSites(state);
}

document.addEventListener("click", async (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;

  const action = target.dataset.action;
  const origin = target.dataset.origin;
  if (!action || !origin) return;

  if (action === "approve") await sendCommand({ command: "approveOrigin", origin });
  if (action === "reject") await sendCommand({ command: "rejectOrigin", origin });
  if (action === "revoke") await sendCommand({ command: "revokeOrigin", origin });
  await render();
});

document.getElementById("lockButton").addEventListener("click", async () => {
  const state = await readState();
  await sendCommand({ command: "setLocked", locked: !state.locked });
  await render();
});

document.getElementById("accountSelect").addEventListener("change", async (event) => {
  await sendCommand({ command: "selectAccount", address: event.target.value });
  await render();
});

document.getElementById("chainSelect").addEventListener("change", async (event) => {
  await sendCommand({ command: "selectChain", chainId: event.target.value });
  await render();
});

chrome.storage.onChanged.addListener(() => {
  render();
});

render();
