/**
 * TriageDeck core configuration and tier limits.
 */

export const CONFIG = Object.freeze({
  APP_NAME: 'TriageDeck',
  VERSION: '1.1.0',

  // Launch v1.1 100% Free for fastest CWS review & adoption; set false + add Polar IDs to enable Pro in v1.2.
  FREE_LAUNCH_MODE: true,

  // Polar.sh public Customer Portal License API (unauthenticated endpoints, safe in MV3 client)
  POLAR_API_BASE: 'https://api.polar.sh/v1',
  POLAR_API_VERSION: '2026-10',

  // Configure these before enabling Pro (see store/LAUNCH_CHECKLIST.md).
  // While POLAR_ORGANIZATION_ID is empty and FREE_LAUNCH_MODE is false, Settings exposes Local Dev Preview.
  POLAR_ORGANIZATION_ID: '',
  POLAR_BENEFIT_ID: '',
  POLAR_CHECKOUT_URL: 'https://polar.sh',

  PRO_PRICE_DISPLAY: '$15 one-time',

  FREE_LIMITS: Object.freeze({
    maxQueryIocs: 3,
    maxBatchTabs: 1,
    maxCustomLookups: 0,
    maxSavedRecipes: 0,
  }),

  PRO_LIMITS: Object.freeze({
    maxQueryIocs: Infinity,
    maxBatchTabs: 15,
    maxCustomLookups: 50,
    maxSavedRecipes: 50,
  }),

  // Revalidate cached license every 7 days when online; keep offline grace if offline.
  LICENSE_REVALIDATE_MS: 7 * 24 * 60 * 60 * 1000,
});
