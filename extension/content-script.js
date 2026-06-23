const script = document.createElement("script");
script.src = chrome.runtime.getURL("inpage-provider.js");
script.onload = () => script.remove();
(document.head || document.documentElement).appendChild(script);

window.addEventListener("message", (event) => {
  if (event.source !== window) return;
  if (event.data?.target !== "solidity-wallet-content") return;

  chrome.runtime.sendMessage(
    {
      target: "solidity-wallet-background",
      id: event.data.id,
      method: event.data.method,
      params: event.data.params,
    },
    (response) => {
      window.postMessage(
        {
          target: "solidity-wallet-inpage",
          id: event.data.id,
          result: response?.result,
          error: response?.error,
        },
        window.location.origin,
      );
    },
  );
});
