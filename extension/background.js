// WEBGUARD Background Service Worker (Chrome MV3 & Firefox WebExtensions)
const DEFAULT_API_BASE = 'http://localhost:3000';
const TEMP_PERMISSION_ALARM_PREFIX = 'wg-expire-perm:';

const KNOWN_HIGH_RISK_EXTS = ['.exe', '.dll', '.scr', '.bat', '.cmd', '.ps1', '.vbs', '.msi', '.hta', '.sh'];

async function getConfig() {
  const data = await chrome.storage.local.get({
    apiBase: DEFAULT_API_BASE,
    emergencyMode: false,
    allowlist: [],
    blocklist: [],
    tempPermissions: {},
    tabReports: {}
  });
  return data;
}

async function scanUrlWithBackend(url) {
  if (!url || (!url.startsWith('http://') && !url.startsWith('https://'))) return null;
  const config = await getConfig();
  try {
    const res = await fetch(`${config.apiBase}/api/extension/check?url=${encodeURIComponent(url)}`);
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

async function updateTabBadge(tabId, report) {
  if (!report) return;
  const score = Number(report.securityScore ?? 0);
  const color = score >= 85 ? '#16A34A' : score >= 60 ? '#D97706' : '#DC2626';
  await chrome.action.setBadgeBackgroundColor({ tabId, color });
  await chrome.action.setBadgeText({ tabId, text: String(score) });
}

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === 'complete' && tab.url) {
    const config = await getConfig();
    let hostname = '';
    try {
      hostname = new URL(tab.url).hostname.toLowerCase();
    } catch {
      return;
    }

    if (config.blocklist.includes(hostname)) {
      chrome.notifications.create({
        type: 'basic',
        iconUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
        title: 'WEBGUARD Blocked Domain',
        message: `${hostname} is on your blocklist.`
      });
    }

    const report = await scanUrlWithBackend(tab.url);
    if (report) {
      const tabReports = { ...config.tabReports, [tabId]: { ...report, url: tab.url, updatedAt: Date.now() } };
      await chrome.storage.local.set({ tabReports });
      await updateTabBadge(tabId, report);

      if (report.classification === 'Malicious' || report.classification === 'High Risk') {
        chrome.notifications.create({
          type: 'basic',
          iconUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
          title: `WEBGUARD ${report.classification} Warning`,
          message: `${hostname} scored ${report.securityScore}/100. Review security details before entering sensitive data.`
        });
      }
    }
  }
});

// Download Protection Listener
chrome.downloads.onCreated.addListener((downloadItem) => {
  const filename = (downloadItem.filename || downloadItem.url || '').toLowerCase();
  const isRisky = KNOWN_HIGH_RISK_EXTS.some((ext) => filename.endsWith(ext));
  const hasDoubleExt = /\.[a-z0-9]{2,4}\.(exe|bat|ps1|vbs|scr|msi)$/i.test(filename);
  if (isRisky || hasDoubleExt) {
    chrome.notifications.create({
      type: 'basic',
      iconUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
      title: 'WEBGUARD Download Warning',
      message: hasDoubleExt
        ? `Double-extension executable detected (${filename}). Scan before opening.`
        : `Executable/script download detected (${filename}). Never run untrusted downloads.`
    });
  }
});

// Auto-expire temporary permissions using chrome.alarms
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (!alarm.name.startsWith(TEMP_PERMISSION_ALARM_PREFIX)) return;
  const key = alarm.name.slice(TEMP_PERMISSION_ALARM_PREFIX.length);
  const config = await getConfig();
  const nextPerms = { ...config.tempPermissions };
  delete nextPerms[key];
  await chrome.storage.local.set({ tempPermissions: nextPerms });
});

// Messages from content script & popup
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === 'PAGE_TELEMETRY' && sender.tab?.id) {
    getConfig().then(async (config) => {
      const prev = config.tabReports[sender.tab.id] || {};
      const tabReports = {
        ...config.tabReports,
        [sender.tab.id]: { ...prev, domTelemetry: message.payload }
      };
      await chrome.storage.local.set({ tabReports });
      if (message.payload?.crossOriginPasswordForm) {
        chrome.notifications.create({
          type: 'basic',
          iconUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
          title: 'WEBGUARD Anti-Phishing Alert',
          message: 'Password form on this page submits credentials to a third-party domain.'
        });
      }
      sendResponse({ ok: true });
    });
    return true;
  }

  if (message?.type === 'GRANT_TEMP_PERMISSION') {
    const { origin, permission, minutes } = message;
    const key = `${origin}|${permission}`;
    const expiresAt = Date.now() + (Number(minutes) || 15) * 60000;
    getConfig().then(async (config) => {
      const tempPermissions = { ...config.tempPermissions, [key]: { origin, permission, expiresAt } };
      await chrome.storage.local.set({ tempPermissions });
      chrome.alarms.create(`${TEMP_PERMISSION_ALARM_PREFIX}${key}`, { delayInMinutes: Number(minutes) || 15 });
      sendResponse({ ok: true, expiresAt });
    });
    return true;
  }

  if (message?.type === 'SCAN_NOW' && message.url && message.tabId) {
    scanUrlWithBackend(message.url).then(async (report) => {
      if (report) {
        const config = await getConfig();
        const tabReports = { ...config.tabReports, [message.tabId]: { ...report, url: message.url, updatedAt: Date.now() } };
        await chrome.storage.local.set({ tabReports });
        await updateTabBadge(message.tabId, report);
      }
      sendResponse({ report });
    });
    return true;
  }
});
