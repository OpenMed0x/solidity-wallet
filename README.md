# Solidity Wallet

Solidity Wallet is an EVM wallet product prototype aimed at the MetaMask class of user experience: local vault, derived accounts, network switching, receive/send flows, key export, lock/unlock, and transaction history.

## Current Production-Minded Slice

- Local EVM wallet generation with BIP-39 mnemonic support through `viem`.
- Encrypted browser vault using WebCrypto PBKDF2-SHA256 and AES-GCM.
- Automatic migration from the old `clam-wallet` AES-CTR local vault.
- Multi-account derivation from the same mnemonic.
- Network switching for Hardhat, Sepolia, and Ethereum.
- Balance refresh with RPC timeout/error handling.
- Receive flow with QR code and copyable address.
- Send flow with address validation, amount validation, and password authorization.
- Scoped reset that only removes Solidity Wallet storage keys.
- Security center for mnemonic and current private key export.
- Manifest V3 extension shell with popup, background service worker, content script, and injected EIP-1193-style `window.ethereum`.
- First-pass dApp connection flow with per-origin pending approvals and stored permissions.

## Run Locally

```bash
npm run dev
```

Open `http://localhost:3000`.

For local Hardhat testing, run a node on `http://127.0.0.1:8545`. The local faucet action only works on the Hardhat network.

## Load The Extension Prototype

1. Open Chrome or Edge extension management.
2. Enable developer mode.
3. Choose "Load unpacked".
4. Select `extension/`.

The extension currently supports:

- `eth_chainId`
- `net_version`
- `eth_accounts`
- `eth_requestAccounts`
- `wallet_switchEthereumChain` for known built-in chains

The popup includes development lock/unlock, account selection, network selection, pending site approvals, rejection, and connected-site revocation. Signing and transaction confirmations are intentionally stubbed until the full approval UI is implemented.

To test provider injection quickly, open `extension/test-dapp.html` in a browser tab after loading the unpacked extension.

## MetaMask-Class Roadmap

1. Wire the extension popup to the real encrypted vault instead of the temporary development accounts.
2. Add confirmation windows for `personal_sign`, `eth_signTypedData_v4`, and `eth_sendTransaction`.
3. Add richer account exposure controls per site.
4. Add transaction confirmation screens with decoded contract calls, gas controls, nonce controls, and phishing/risk warnings.
5. Add custom network and token management, ERC-20 detection, and NFT read-only viewing.
6. Add session security: auto-lock timer, password change, vault re-encryption, and optional biometric/native-keychain adapter.
7. Add test coverage for vault migration, encryption/decryption, account derivation, transaction validation, and EIP-1193 request handling.

## Security Notes

This app is still a prototype. Do not store mainnet funds in it until the extension provider, signing flows, threat model, tests, and third-party security review are complete.
# solidity-wallet
