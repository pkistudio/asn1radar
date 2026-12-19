import { test,expect } from '@playwright/test';
import { pathToFileURL } from 'node:url';
import { pdfLike } from '../fixtures/encoded.mjs';
test('downloaded single HTML runs directly without a network connection',async({page,context})=>{
  await context.setOffline(true);
  await page.goto(pathToFileURL('site/index.html').href);
  await expect(page.locator('.detail-name')).toContainText('Certificate');
  await page.locator('[data-action="paste"]').click();
  await page.locator('#text-input').fill('AABB3006020101020103FF300302017F');
  await page.locator('[data-action="scan-text"]').click();
  await expect(page.locator('.count')).toHaveText('2');
  await page.locator('#file').setInputFiles({name:'contents.pdf',mimeType:'application/pdf',buffer:pdfLike});
  await expect(page.locator('.source-range')).toContainText('HEX');
  await expect(page.locator('#detail-body')).toContainText('signedData');
});
