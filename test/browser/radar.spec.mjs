import { test, expect } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { cert, csr, makeInput } from '../fixtures/mixed.mjs';
import { content, pdfLike, pdfPrefix } from '../fixtures/encoded.mjs';
import { signedPDF } from '../fixtures/pdf.mjs';
const core=createRequire(import.meta.url)('@pkistudio/dereditor/core');
const act=(p,k)=>p.locator('[data-action="'+k+'"]').first();
async function loaded(page) {
  await page.goto('./');
  await expect(page.locator('.detail-name')).toContainText('Certificate');
  await expect(page.locator('#working')).toBeHidden();
}
async function paste(page,text,format='auto') {
  await act(page,'paste').click();
  await page.locator('#encoding').selectOption(format);
  await page.locator('#text-input').fill(text);
  await act(page,'scan-text').click();
}
async function download(page,action) {
  const got=page.waitForEvent('download');
  await act(page,action).click();
  const file=await got;
  return {name:file.suggestedFilename(),bytes:await readFile(await file.path())};
}
async function demo(page,id) {
  await act(page,'samples').click();
  await act(page,'demo-'+id).click();
  await expect(page.locator('#working')).toBeHidden();
}
async function loadFile(page,buffer,name='test.bin') {
  await page.locator('#file').setInputFiles({name,mimeType:'application/octet-stream',buffer});
  await expect(page.locator('.source strong')).toHaveText(name);
  await expect(page.locator('#working')).toBeHidden();
}
async function level(page,id) {
  await act(page,'level-'+id).click();
  await expect(act(page,'level-'+id)).toHaveAttribute('aria-pressed','true');
  await expect(page.locator('#working')).toBeHidden();
}

test('the Help dialog includes the release version and the MIT license offline', async ({page,context}) => {
  await loaded(page);
  await context.setOffline(true);
  const {version} = JSON.parse(await readFile('package.json','utf8'));
  await act(page,'help').click();
  const section = page.locator('#dialog details').filter({hasText: 'バージョンとライセンス'});
  await section.locator('summary').click();
  await expect(section.locator('p')).toHaveText('ASN.1 Radar v'+version);
  await expect(section.locator('pre')).toContainText((await readFile('LICENSE','utf8')).trim());
});

for (const kind of ['pkcs7','cades']) {
  test('released PDF round-trip in all scan levels · '+kind,async({page,context})=>{
    const {name,bytes,cms,start,end}=signedPDF(kind);
    await loaded(page);
    await context.setOffline(true);
    await expect(act(page,'level-standard')).toHaveAttribute('aria-pressed','true');
    await loadFile(page,bytes,name);
    for (const mode of ['standard','fast','deep']) {
      if (mode!=='standard') await level(page,mode);
      await page.locator('#query').fill('signedData');
      await expect(page.locator('#rows .subtype')).toHaveCount(mode==='fast'?0:1);
      if (mode==='fast') continue;
      await expect(page.locator('.detail-name h2')).toHaveText('ContentInfo');
      await expect(page.locator('.source-range')).toContainText('HEX');
      const file=await download(page,'extract');
      expect(file.name).toBe('0-'+start+'-'+end+'-hex.der');
      expect(file.bytes.equals(cms)).toBeTruthy();
    }
  });
}

test('Standard finds padded CMS, Fast retains raw-only scanning, settings and exports agree',async({page,context})=>{
  await loaded(page);
  await context.setOffline(true);
  await expect(act(page,'level-standard')).toHaveAttribute('aria-pressed','true');
  await loadFile(page,pdfLike,'synthetic-contents.pdf');
  await expect(page.locator('#rows .active')).toContainText('signedData');
  await expect(page.locator('.source-range')).toContainText('HEX');
  await expect(page.locator('.decoded-range')).toContainText(content.length+' B');
  await expect(page.locator('#detail-body')).toContainText('1.2.840.113549.1.7.2');
  await act(page,'radix').click();
  const start=pdfPrefix.length,end=start+content.length*2;
  await expect(page.locator('.source-range')).toContainText('['+start+', '+end+')');
  await act(page,'focus').click();
  await expect(page.locator('#zoom-value')).not.toHaveText('1×');
  await act(page,'tab-tree').click();
  await expect(page.locator('.nodes')).toContainText('signedData');
  await act(page,'tab-hex').click();
  await expect(page.locator('.hexdump')).toContainText('30 23 06 09');
  const file=await download(page,'extract');
  expect(file.name).toBe('0-'+start+'-'+end+'-hex.der');
  expect(file.bytes.equals(content)).toBeTruthy();
  await act(page,'export').click();
  expect((await download(page,'source')).bytes.equals(pdfLike)).toBeTruthy();
  await act(page,'export').click();
  const metadata=(await download(page,'report-json')).bytes.toString();
  expect(metadata).not.toMatch(/"bytes":|"samples"|synthetic-contents|302306092a8648/i);
  const report=JSON.parse(metadata);
  expect(report.summary.discovery.level).toBe('standard');
  expect(report.findings.find(f=>f.start===String(start)&&f.decoded).decoded).toMatchObject({
    encoding:'hex',start:'0',end:String(content.length),fieldStart:String(start),fieldEnd:String(end+256),
  });
  await level(page,'fast');
  await expect(page.locator('#rows')).not.toContainText('signedData');
  await expect(page.locator('.field-tag')).toHaveCount(0);
  await act(page,'settings').click();
  await expect(page.locator('input[value="fast"]')).toBeChecked();
  await page.locator('input[value="deep"]').check();
  await act(page,'apply').click();
  await expect(act(page,'level-deep')).toHaveAttribute('aria-pressed','true');
  await page.locator('#query').fill('signedData');
  await expect(page.locator('#rows tr')).toHaveCount(1);
  await act(page,'settings').click();
  await act(page,'defaults').click();
  await expect(page.locator('input[value="standard"]')).toBeChecked();
  await act(page,'apply').click();
  await expect(act(page,'level-standard')).toHaveAttribute('aria-pressed','true');
});

test('Deep projects a bit-aligned Base64 subrange across a chunk and preserves the original file',async({page})=>{
  await loaded(page);
  const data=Buffer.concat([Buffer.of(0x89,0xab),cert,Buffer.of(0xff)]);
  const wrapped=data.toString('base64').match(/.{1,64}/g).join('\r\n');
  const file=Buffer.concat([Buffer.alloc(65535),Buffer.from(wrapped)]);
  await loadFile(page,file,'packet.txt');
  await expect(page.locator('.source-range')).toHaveCount(0);
  await level(page,'deep');
  await expect(page.locator('.source-range')).toContainText('Base64');
  await expect(page.locator('.decoded-range')).toContainText('0x0002');
  await page.locator('#filter').selectOption('base64');
  await expect(page.locator('#rows .field-tag').first()).toHaveText('Base64');
  await page.locator('#query').fill('certificate');
  await expect(page.locator('.detail-name h2')).toHaveText('Certificate');
  expect((await download(page,'extract')).bytes.equals(cert)).toBeTruthy();
  await act(page,'export').click();
  const events=(await download(page,'report-ndjson')).bytes.toString().trim().split('\n').map(s=>JSON.parse(s));
  const hit=events.find(e=>e.finding?.candidates[0]?.name==='PKI.Certificate').finding;
  expect(hit.start).toBe('65537');
  expect(hit.decoded).toMatchObject({encoding:'base64',fieldStart:'65535',start:'2',end:String(cert.length+2)});
  expect(events.at(-1).discovery).toMatchObject({level:'deep',fields:{base64:1}});
  await act(page,'export').click();
  expect((await download(page,'source')).bytes.equals(file)).toBeTruthy();
  await act(page,'mode-ber').click();
  await expect(act(page,'mode-ber')).toHaveAttribute('aria-pressed','true');
  await expect(act(page,'level-deep')).toHaveAttribute('aria-pressed','true');
});

test('sample shows both encodings and mixed PEM files retain binary input',async({page})=>{
  await loaded(page);
  await demo(page,'encoded');
  await expect(page.locator('#rows .field-tag')).toHaveText(['HEX','Base64']);
  await level(page,'deep');
  await expect(page.locator('#rows .field-tag')).toHaveText(['HEX','Base64','Base64']);
  await expect(page.locator('#rows')).toContainText('SubjectPublicKeyInfo');
  await level(page,'fast');
  await expect(page.locator('.field-tag')).toHaveCount(0);
  await level(page,'standard');
  await paste(page,'試料 <'+cert.toString('hex')+'> "'+csr.toString('base64')+'"','UTF-8');
  await expect(page.locator('.source strong')).toHaveText('貼り付けデータ');
  await expect(page.locator('#rows .field-tag')).toHaveText(['HEX','Base64']);
  await expect(page.locator('.source-range')).toContainText('0x0008');
  const pem=Buffer.from('-----BEGIN CERTIFICATE-----\n'+cert.toString('base64')+'\n-----END CERTIFICATE-----\n');
  const mixed=Buffer.concat([pem,csr]);
  await loadFile(page,mixed,'mixed.pem');
  await expect(page.locator('#rows')).toContainText('CertificationRequest');
  await expect(page.locator('.source-range')).toContainText('Base64');
  await act(page,'export').click();
  expect((await download(page,'source')).bytes.equals(mixed)).toBeTruthy();
});

test('subpath, zero external requests, offline rescan, no web storage and private metadata',async({page,context})=>{
  const requests=[],violations=[],errors=[];
  context.on('request',request=>requests.push(request.url()));
  page.on('pageerror',e=>errors.push(e.message));
  page.on('console',m=>{if(m.type()==='error')violations.push(m.text());});
  await loaded(page);
  await expect(page.locator('#rows tr')).toHaveCount(5);
  await expect(page.locator('.count')).toHaveText('25');
  await context.setOffline(true);
  await loadFile(page,makeInput(),'private-name.bin');
  await expect(page.locator('#rows')).toContainText('CertificationRequest');
  await act(page,'export').click();
  const report=await download(page,'report-json');
  const parsed=JSON.parse(report.bytes);
  expect(parsed.summary.bytesRead).toBe('1048576');
  expect(parsed.findings.find(f=>f.start==='131071').candidates[0].name).toBe('PKI.Certificate');
  expect(report.bytes.toString()).not.toMatch(/"bytes":|"samples"|example\.test|private-name\.bin|MIHaMIG/);
  expect(requests.filter(url=>/^https?:/.test(url))).toEqual(['http://127.0.0.1:4173/asn1radar/']);
  expect(await page.evaluate(()=>[localStorage.length,sessionStorage.length])).toEqual([0,0]);
  expect(violations).toEqual([]);
  expect(errors).toEqual([]);
});

test('map, zoom, related findings, tree to hex navigation and exact DerEditor handoff',async({page})=>{
  await loaded(page);
  await page.locator('.range-label').filter({hasText:'CSR'}).click();
  await expect(page.locator('.detail-name h2')).toHaveText('CertificationRequest');
  await act(page,'focus').click();
  await expect(page.locator('#zoom-value')).not.toHaveText('1×');
  await act(page,'fit').click();
  await expect(page.locator('#zoom-value')).toHaveText('1×');
  await act(page,'tab-tree').click();
  await expect(page.locator('.nodes')).toContainText('1.3.101.112');
  await page.locator('.node-row:visible').first().click();
  await expect(page.locator('.hexdump mark')).toBeVisible();
  const {name,bytes}=await download(page,'extract');
  expect(name).toEqual('0-400-553.der');
  expect(bytes.equals(csr)).toBeTruthy();
  const parsed=core.parseInput(bytes,{format:'der'});
  expect(Buffer.from(core.getNodeBytes(parsed.nodes,parsed.nodes[0].id)).equals(csr)).toBeTruthy();
  await act(page,'expandAll').click();
  await expect(page.locator('#rows tr')).toHaveCount(25);
  await page.locator('#query').fill('subjectpublickeyinfo');
  await expect(page.locator('#rows tr')).toHaveCount(3);
  await page.locator('#rows .hit-title').last().click();
  await expect(page.locator('.detail-name')).toContainText('0x0290');
  await act(page,'radix').click();
  await expect(page.locator('.detail-name')).toContainText('[656, 700)');
  await page.locator('#query').fill('not here');
  await expect(page.locator('#nothing')).toContainText('一致する結果');
  await act(page,'reset-filter').click();
  await expect(page.locator('#rows tr')).toHaveCount(25);
});
test('hex paste, invalid input, ambiguity, BER EOC and partial extraction guard',async({page})=>{
  await loaded(page);
  await paste(page,'AA D','HEX');
  await expect(page.locator('#dialog-error')).toBeVisible();
  await page.locator('#text-input').fill('AA BB 30 06 02 01 01 02 01 03 FF 30 03 02 01 7F');
  await act(page,'scan-text').click();
  await expect(page.locator('.count')).toHaveText('2');
  await expect(page.locator('#rows')).toContainText('0x0002');
  await expect(page.locator('#rows')).toContainText('0x000B');
  await demo(page,'pairs');
  await expect(page.locator('#candidate option')).toHaveCount(2);
  await page.locator('#candidate').selectOption('1');
  await expect(page.locator('.warn')).toContainText('複数');
  await demo(page,'ber');
  await expect(act(page,'mode-ber')).toHaveAttribute('aria-pressed','true');
  await expect(page.locator('.detail-body')).toContainText('不定長');
  const output=await download(page,'extract');
  expect(output.name).toMatch(/\.ber$/);
  expect(output.bytes.toString('hex')).toBe('308030800402000000000000');
  await page.locator('#filter').selectOption('partial');
  await expect(act(page,'extract')).toBeDisabled();
  await act(page,'mode-der').click();
  await expect(act(page,'mode-der')).toHaveAttribute('aria-pressed','true');
});
test('schema validation errors, file import and exact strict constraints',async({page})=>{
  await loaded(page);
  await act(page,'settings').click();
  await page.locator('#profile').uncheck();
  await page.locator('#roots').selectOption('schema');
  await act(page,'apply').click();
  await expect(page.locator('#dialog-error')).toContainText('定義');
  await page.locator('#schema-text').fill('X DEFINITIONS ::= BEGIN A ::= Wrong END');
  await act(page,'apply').click();
  await expect(page.locator('#dialog-error')).toContainText('Unresolved reference');
  await page.locator('#schema-text').fill('');
  await page.locator('#schema-files').setInputFiles('test/fixtures/radar.asn1');
  await expect(page.locator('#schema-text')).toHaveValue(/SIZE/);
  await act(page,'apply').click();
  await expect(page.locator('#working')).toBeHidden();
  await paste(page,'30060201070401aa30050201070400');
  await expect(page.locator('.detail-name')).toContainText('Sample');
  await expect(page.locator('#rows .typename')).toHaveText(['Sample','SEQUENCE']);
});
test('multi-file definitions preserve source locations until edited',async({page})=>{
  await loaded(page);
  await act(page,'settings').click();
  const source=(name,text)=>({name,mimeType:'text/plain',buffer:Buffer.from(text)});
  await page.locator('#schema-files').setInputFiles([
    source('types.asn1','Types DEFINITIONS ::= BEGIN Id ::= INTEGER END'),
    source('records.asn1','Records DEFINITIONS ::= BEGIN\r\nIMPORTS Id FROM Types;\r\nEntry ::= SEQUENCE { id Id, value Missing } END'),
  ]);
  const field=page.locator('#schema-text');
  await expect(field).toHaveValue(/Missing/);
  await act(page,'apply').click();
  await expect(page.locator('#dialog-error')).toContainText('records.asn1:3:');
  await field.fill((await field.inputValue()).replace('Missing','BOOLEAN'));
  await act(page,'apply').click();
  await expect(page.locator('#dialog')).not.toBeVisible();
  await expect(page.locator('#working')).toBeHidden();
  await paste(page,'30060201070101ff','HEX');
  await expect(page.locator('.detail-name h2')).toHaveText('Entry');
});
test('PEM file, Base64 text, safe value display, clearing and empty input',async({page})=>{
  await loaded(page);
  const pem=Buffer.from('-----BEGIN CERTIFICATE-----\r\n'+cert.toString('base64')+'\r\n-----END CERTIFICATE-----\r\n');
  await loadFile(page,pem,'a & b.crt');
  await expect(page.locator('.sample-tag')).toHaveText('PEM');
  expect((await download(page,'extract')).bytes.equals(cert)).toBeTruthy();
  await paste(page,'-----BEGIN CERTIFICATE-----\n'+' '.repeat(8192)+'ABCD\n-----END REQUEST-----','PEM');
  await expect(page.locator('#dialog-error')).toContainText('PEM');
  await page.locator('#text-input').fill(' \n'+pem+'\r\n'+pem+'\t');
  await act(page,'scan-text').click();
  await expect(page.locator('.source strong')).toHaveText('貼り付けデータ');
  await act(page,'export').click();
  expect((await download(page,'source')).bytes.equals(Buffer.concat([cert,cert]))).toBeTruthy();
  await paste(page,csr.toString('base64'),'Base64');
  await expect(page.locator('.detail-name h2')).toHaveText('CertificationRequest');
  await loadFile(page,Buffer.from('30070c053c696d673e','hex'),'<img>.bin');
  await act(page,'tab-tree').click();
  await expect(page.locator('.nodes')).toContainText('<img>');
  await expect(page.locator('img')).toHaveCount(0);
  await act(page,'clear').click();
  await expect(page.locator('#welcome')).toBeVisible();
  await expect(page.locator('#details')).toHaveText('');
  await loadFile(page,Buffer.alloc(0),'empty.bin');
  await expect(page.locator('#nothing')).toContainText('見つかりません');
  await act(page,'export').click();
  const data = (await download(page,'report-ndjson')).bytes.toString();
  expect(JSON.parse(data).hits).toBe('0');
});
test('explicit inference, downloadable definitions, and approved rescan within the tab',async({page})=>{
  await loaded(page);
  await demo(page,'unknown');
  await expect(page.locator('#rows tr')).toHaveCount(12);
  await act(page,'infer').click();
  await expect(page.locator('dialog pre')).toContainText('field3 BOOLEAN OPTIONAL');
  await expect(page.locator('.proposal')).toContainText('2 / 2');
  expect((await download(page,'proposal-asn1')).bytes.toString()).toContain('RadarInferred');
  await act(page,'add-proposal').click();
  await expect(page.locator('.detail-name h2')).toHaveText('Unknown001');
  await expect(page.locator('#rows .typename').first()).toHaveText('Unknown001');
});

test('drag and drop, capped report, pagination and cancellation leave a usable scanner',async({page})=>{
  await loaded(page);
  await page.evaluate(()=>{
    const drop=new DataTransfer();
    drop.items.add(new File([new Uint8Array([48,0])],'dragged.bin'));
    document.dispatchEvent(new DragEvent('drop',{dataTransfer:drop,bubbles:true}));
  });
  await expect(page.locator('.source strong')).toHaveText('dragged.bin');
  await loadFile(page,Buffer.from('3000'.repeat(10200),'hex'),'many.bin');
  await expect(page.locator('#limits')).toContainText('200');
  await expect(page.locator('#rows tr')).toHaveCount(120);
  await act(page,'next').click();
  await expect(page.locator('#rows tr').first()).toContainText('0x00F0');
  await page.evaluate(()=>{
    const dt=new DataTransfer();
    dt.items.add(new File([new Uint8Array(4_000_000).fill(48)],'large.bin'));
    document.dispatchEvent(new DragEvent('drop',{dataTransfer:dt,bubbles:true}));
  });
  await expect(page.locator('#working')).toBeVisible();
  await act(page,'cancel').click();
  await expect(page.locator('.source strong')).toHaveText('many.bin');
  await demo(page,'pki');
  await expect(page.locator('.detail-name h2')).toHaveText('Certificate');
});

for (const [width,height] of [[320,740],[390,844],[768,1024],[1024,768],[1440,900]]) {
  test('layout, language and theme at '+width+' px',async({page})=>{
    await page.setViewportSize({width,height});
    await loaded(page);
    const check=async()=>{
      expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
      expect(await page.locator('.toolbar .btn').evaluateAll(buttons=>buttons.every(b=>b.scrollWidth<=b.clientWidth+1))).toBeTruthy();
    };
    await check();
    await act(page,'language').click();
    await expect(page.locator('html')).toHaveAttribute('lang','en');
    await act(page,'theme').click();
    await expect(page.locator('html')).toHaveAttribute('data-theme','dark');
    await check();
    await act(page,'settings').click();
    await expect(page.getByRole('heading',{name:'Scan settings'})).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.locator('#dialog')).not.toBeVisible();
    await demo(page,'pairs');
    await check();
  });
}

test('keyboard focus and accessibility of light, dark and settings views',async({page})=>{
  await page.addInitScript({path:'node_modules/axe-core/axe.min.js'});
  await loaded(page);
  const violations=[];
  for (const view of ['light','dark','settings']) {
    if (view==='dark') await act(page,'theme').click();
    if (view==='settings') await act(page,'settings').click();
    const issues=await page.evaluate(async()=>{
      const {violations}=await window.axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21a','wcag21aa']}});
      return violations.map(r=>({id:r.id,nodes:r.nodes.slice(0,3).map(n=>[n.target,n.failureSummary])}));
    });
    if (issues.length) violations.push({view,issues});
  }
  expect(violations).toEqual([]);
  await page.keyboard.press('Escape');
  await page.keyboard.press('/');
  await expect(page.locator('#query')).toBeFocused();
});
