import { defineConfig } from '@playwright/test';
import common from './playwright.config.mjs';
export default defineConfig({...common,webServer:undefined,testMatch:/standalone\.spec\.mjs$/});
