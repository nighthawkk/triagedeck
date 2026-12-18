/**
 * TriageDeck MV3 background service worker.
 * Keeps sidePanel.open() synchronous in contextMenus.onClicked to preserve user gesture.
 */

const PENDING_ACTION_KEY = 'triagedeck_pending_action';

function setupSidePanelBehavior() {
  if (chrome?.sidePanel?.setPanelBehavior) {
    // Route toolbar action & Alt+Shift+T through chrome.action.onClicked so Chrome reliably grants activeTab.
    chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }).catch(() => {});
  }
}

function registerContextMenus() {
  if (!chrome?.contextMenus) return;
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: 'triagedeck-extract-selection',
      title: 'Extract IOCs in TriageDeck',
      contexts: ['selection'],
    });
    chrome.contextMenus.create({
      id: 'triagedeck-decode-selection',
      title: 'Decode Selection in TriageDeck',
      contexts: ['selection'],
    });
    chrome.contextMenus.create({
      id: 'triagedeck-scan-page',
      title: 'Scan Page for IOCs in TriageDeck',
      contexts: ['page'],
    });
  });
}

setupSidePanelBehavior();

chrome.runtime.onInstalled.addListener(() => {
  setupSidePanelBehavior();
  registerContextMenus();
});

chrome.runtime.onStartup?.addListener(() => {
  setupSidePanelBehavior();
});

chrome.action?.onClicked?.addListener((tab) => {
  // Opening inside action.onClicked preserves user gesture for sidePanel.open() AND grants activeTab on that tab.
  if (chrome?.sidePanel?.open && (tab?.windowId !== undefined || tab?.id !== undefined)) {
    const target = tab.windowId !== undefined ? { windowId: tab.windowId } : { tabId: tab.id };
    chrome.sidePanel.open(target).catch(() => {});
  }
});

chrome.contextMenus.onClicked.addListener((info, tab) => {
  // CRITICAL: Must call sidePanel.open synchronously inside the user-gesture handler before any await.
  if (tab?.windowId !== undefined && chrome?.sidePanel?.open) {
    chrome.sidePanel.open({ windowId: tab.windowId }).catch(() => {});
  }

  let type = 'extract';
  if (info.menuItemId === 'triagedeck-decode-selection') type = 'decode';
  else if (info.menuItemId === 'triagedeck-scan-page') type = 'scan-tab';

  const payload = {
    type,
    text: info.selectionText || '',
    tabId: tab?.id ?? null,
    timestamp: Date.now(),
  };

  chrome.storage?.local?.set({ [PENDING_ACTION_KEY]: payload }).catch(() => {});
  chrome.runtime?.sendMessage({ type: 'PENDING_ACTION', payload }).catch(() => {});
});
