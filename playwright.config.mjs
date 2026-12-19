import { defineConfig } from '@playwright/test';
import { existsSync } from 'node:fs';
const baseURL='http://127.0.0.1:4173/asn1radar/';
const executablePath=process.env.CHROMIUM_PATH || (!process.env.CI && existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);
export default defineConfig({
  testDir:'test/browser',
  testMatch:/radar\.spec\.mjs$/,
  timeout:30000,workers:2,fullyParallel:true,reporter:'list',
  use:{baseURL,headless:true,locale:'ja-JP',viewport:{width:1366,height:850},launchOptions:{executablePath}},
  webServer:{command:'node scripts/serve.mjs',url:baseURL,reuseExistingServer:false,timeout:10000},
});
