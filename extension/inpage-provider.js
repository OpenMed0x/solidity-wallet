(() => {
  if (window.ethereum?.isSolidityWallet) return;

  let requestId = 0;
  const listeners = new Map();

  function emit(eventName, payload) {
    const handlers = listeners.get(eventName) || [];
    handlers.forEach((handler) => handler(payload));
  }

  const provider = {
    isSolidityWallet: true,
    isMetaMask: false,
    selectedAddress: null,
    chainId: null,
    request({ method, params = [] }) {
      const id = ++requestId;
      return new Promise((resolve, reject) => {
        function onMessage(event) {
          if (event.source !== window) return;
          if (event.data?.target !== "solidity-wallet-inpage") return;
          if (event.data.id !== id) return;
          window.removeEventListener("message", onMessage);

          if (event.data.error) {
            reject(Object.assign(new Error(event.data.error.message), event.data.error));
            return;
          }

          if (method === "eth_requestAccounts" && Array.isArray(event.data.result)) {
            provider.selectedAddress = event.data.result[0] || null;
            emit("accountsChanged", event.data.result);
          }
          if (method === "eth_chainId") {
            provider.chainId = event.data.result;
          }
          resolve(event.data.result);
        }

        window.addEventListener("message", onMessage);
        window.postMessage(
          {
            target: "solidity-wallet-content",
            id,
            method,
            params,
          },
          window.location.origin,
        );
      });
    },
    on(eventName, handler) {
      const handlers = listeners.get(eventName) || [];
      handlers.push(handler);
      listeners.set(eventName, handlers);
      return provider;
    },
    removeListener(eventName, handler) {
      const handlers = listeners.get(eventName) || [];
      listeners.set(
        eventName,
        handlers.filter((item) => item !== handler),
      );
      return provider;
    },
  };

  Object.defineProperty(window, "ethereum", {
    configurable: true,
    enumerable: false,
    value: provider,
    writable: false,
  });

  window.dispatchEvent(new Event("ethereum#initialized"));
})();
