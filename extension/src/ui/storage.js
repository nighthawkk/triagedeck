/**
 * Storage abstraction over chrome.storage.local with localStorage + in-memory fallback
 * so the extension UI also works gracefully during standalone browser previews or tests.
 */

const memoryFallback = new Map();
const PREFIX = 'triagedeck:';

function hasChromeStorage() {
  return typeof globalThis.chrome !== 'undefined' && Boolean(globalThis.chrome?.storage?.local);
}

export const storage = {
  async get(key, defaultValue = null) {
    if (hasChromeStorage()) {
      const result = await chrome.storage.local.get(key);
      return Object.prototype.hasOwnProperty.call(result, key) ? result[key] : defaultValue;
    }
    try {
      if (typeof globalThis.localStorage !== 'undefined') {
        const raw = globalThis.localStorage.getItem(`${PREFIX}${key}`);
        if (raw !== null) return JSON.parse(raw);
      }
    } catch {
      // ignore localStorage restrictions
    }
    return memoryFallback.has(key) ? memoryFallback.get(key) : defaultValue;
  },

  async set(key, value) {
    if (hasChromeStorage()) {
      await chrome.storage.local.set({ [key]: value });
      return;
    }
    memoryFallback.set(key, value);
    try {
      if (typeof globalThis.localStorage !== 'undefined') {
        globalThis.localStorage.setItem(`${PREFIX}${key}`, JSON.stringify(value));
      }
    } catch {
      // ignore
    }
  },

  async remove(key) {
    if (hasChromeStorage()) {
      await chrome.storage.local.remove(key);
      return;
    }
    memoryFallback.delete(key);
    try {
      if (typeof globalThis.localStorage !== 'undefined') {
        globalThis.localStorage.removeItem(`${PREFIX}${key}`);
      }
    } catch {
      // ignore
    }
  },
};
