document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const hostEl = document.getElementById('hostLabel');
  const scoreEl = document.getElementById('scoreVal');
  const verdictEl = document.getElementById('verdictVal');
  const tlsEl = document.getElementById('tlsVal');
  const trackerEl = document.getElementById('trackerVal');
  const depEl = document.getElementById('depVal');
  const hostCountEl = document.getElementById('hostCountVal');
  const recEl = document.getElementById('recText');

  if (!tab?.url) {
    hostEl.textContent = 'No inspectable webpage open';
    return;
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(tab.url);
    hostEl.textContent = parsedUrl.hostname;
  } catch {
    hostEl.textContent = tab.url;
    return;
  }

  const renderReport = (report) => {
    if (!report) return;
    scoreEl.textContent = `${report.securityScore ?? '--'}/100`;
    verdictEl.textContent = report.classification || 'Scanned';
    tlsEl.textContent = report.tlsValid ? 'Valid TLS' : 'TLS Warning';
    trackerEl.textContent = String(report.trackerCount ?? 0);
    depEl.textContent = String(report.vulnerableDepsCount ?? 0);
    hostCountEl.textContent = String(report.domTelemetry?.thirdPartyHosts?.length ?? 0);
    if (report.domTelemetry?.crossOriginPasswordForm) {
      recEl.textContent = 'Warning: Password form posts to an external domain.';
    }
  };

  const state = await chrome.storage.local.get({ tabReports: {}, blocklist: [] });
  renderReport(state.tabReports[tab.id]);

  document.getElementById('scanBtn').addEventListener('click', () => {
    verdictEl.textContent = 'Scanning...';
    chrome.runtime.sendMessage({ type: 'SCAN_NOW', url: tab.url, tabId: tab.id }, (resp) => {
      if (resp?.report) renderReport(resp.report);
      else verdictEl.textContent = 'Backend offline';
    });
  });

  document.getElementById('grantTempBtn').addEventListener('click', () => {
    chrome.runtime.sendMessage(
      { type: 'GRANT_TEMP_PERMISSION', origin: parsedUrl.origin, permission: 'location', minutes: 15 },
      () => {
        recEl.textContent = `Temporary 15-minute location grant logged for ${parsedUrl.hostname}.`;
      }
    );
  });

  document.getElementById('blockSiteBtn').addEventListener('click', async () => {
    const current = await chrome.storage.local.get({ blocklist: [] });
    const next = Array.from(new Set([...current.blocklist, parsedUrl.hostname]));
    await chrome.storage.local.set({ blocklist: next });
    recEl.textContent = `${parsedUrl.hostname} added to WEBGUARD blocklist.`;
  });
});
