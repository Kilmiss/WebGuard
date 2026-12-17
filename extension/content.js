// WEBGUARD Passive Content Monitor (respects browser sandbox boundaries)
(function () {
  const pageOrigin = window.location.origin;
  const pageHost = window.location.hostname;

  const thirdPartyScripts = [];
  const mixedContent = [];

  document.querySelectorAll('script[src]').forEach((el) => {
    try {
      const u = new URL(el.getAttribute('src'), pageOrigin);
      if (u.hostname !== pageHost) thirdPartyScripts.push(u.hostname);
      if (window.location.protocol === 'https:' && u.protocol === 'http:') mixedContent.push(u.href);
    } catch {
      // ignore invalid script src
    }
  });

  let crossOriginPasswordForm = false;
  document.querySelectorAll('form').forEach((form) => {
    const hasPw = form.querySelector('input[type="password"]');
    if (!hasPw) return;
    const action = form.getAttribute('action');
    if (!action) return;
    try {
      const actionUrl = new URL(action, pageOrigin);
      if (actionUrl.hostname !== pageHost) {
        crossOriginPasswordForm = true;
      }
    } catch {
      // ignore
    }
  });

  chrome.runtime.sendMessage({
    type: 'PAGE_TELEMETRY',
    payload: {
      thirdPartyHosts: Array.from(new Set(thirdPartyScripts)),
      mixedContentCount: mixedContent.length,
      crossOriginPasswordForm
    }
  });
})();
