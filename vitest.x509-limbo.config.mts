import { defineConfig, mergeConfig } from 'vitest/config';
import base from './vitest.config.mjs';

/**
 * The x509-limbo run alone (`npm run test:x509-limbo`). Its suite file is fetched, not committed
 * (`scripts/fetch-x509-limbo.mjs`), so `npm test` leaves the run out: it collects `*.test.ts`,
 * and this collects the one `*.suite.ts`.
 */
export default mergeConfig(base, defineConfig({ test: { include: ['src/integrations/spiffe/__tests__/x509-limbo.suite.ts'] } }));
