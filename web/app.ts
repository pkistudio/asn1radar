import { compileSchema, jsonReplacer } from '../src/index.js';
import type { Finding, InferenceResult } from '../src/index.js';
import { action, el, esc, icon, japanese, levels, logo, pretty, size, t, toggleLanguage } from './ui.js';
import { decodeText, defaults, example, localFile } from './data.js';
import type { DocumentData } from './data.js';
import { close, dialogError, errorText, help, inferenceDialog, insertSource, modal, paste, readOptions, settingsDialog } from './dialogs.js';
import { ByteMap, mapShell, zoomTools } from './map.js';
import { Results } from './results.js';
import { hexText, Inspector } from './inspector.js';
import type { Job, Preferences, Reply, ScanReport } from './protocol.js';

declare const __RADAR_WORKER__: string;
declare const __VERSION__: string;
let options=defaults();
let doc: DocumentData|undefined;
let report: ScanReport|undefined;
let proposal: InferenceResult|undefined;
let map: ByteMap;
let results: Results|undefined;
let inspector=new Inspector();
let job: Worker|undefined;
let workerUrl='';
let dark=matchMedia('(prefers-color-scheme: dark)').matches;
let hex=true;
let noticeTimer=0;
let loadingId=0;
const app=el('app');
const dialog=el<HTMLDialogElement>('dialog');
const file=el<HTMLInputElement>('file');
const sample=example('pki');

function notify(message:string) {
  el('notice').textContent=message;
  window.clearTimeout(noticeTimer);
  noticeTimer=window.setTimeout(()=>el('notice').textContent='',3500);
}
function save(blob:Blob,name:string) {
  const a=document.createElement('a');
  const url=URL.createObjectURL(blob);
  a.download=name;
  a.href=url;
  a.click();
  window.setTimeout(()=>URL.revokeObjectURL(url),3000);
}
function asText(text:string,name:string,mime='text/plain') {
  save(new Blob([text],{type:mime+';charset=utf-8'}),name);
}
function menuButton(id:string,label:string,sub:string) {
  return '<button data-action="'+id+'"><span>'+label+'</span><small>'+sub+'</small></button>';
}

function shell() {
  map?.dispose();
  document.documentElement.lang=japanese?'ja':'en';
  document.documentElement.dataset.theme=dark?'dark':'light';
  const local=t('ローカル処理','Local only'), open=t('ファイルを開く','Open file'), pasteText=t('貼り付け','Paste');
  const examples=t('サンプル','Samples'), settings=t('スキャン設定','Scan settings'), exportLabel=t('エクスポート','Export');
  const menuAttrs='aria-haspopup="true" aria-expanded="false"';
  app.innerHTML=
    '<header class="app-header"><div class="wrap header-row"><div class="brand">'+logo+
      '<h1>ASN.1 Radar</h1><span class="family">PKI Studio</span></div><div class="utilities">'+
    action('help','shield',t('ローカル処理について','Local only · About local processing'),'local-only','<span>'+local+'</span>')+
    '<i class="sep"></i>'+action('language','globe',t('EN · Switch to English','日本語に切り替える'),'lang','<span>'+t('EN','日本語')+'</span>')+
    action('theme',dark?'sun':'moon',dark?t('ライトモード','Light theme'):t('ダークモード','Dark theme'))+
    action('help','help',t('ヘルプ','Help'))+'</div></div></header>'+
    '<main class="wrap"><div class="toolbar"><div class="toolbar-group input-actions">'+
    action('open','folder',open,'btn primary',open)+action('paste','paste',pasteText,'btn',pasteText)+
    '<div class="menu-wrap">'+action('samples','sample',examples,'btn',examples+icon('down',14),menuAttrs)+
    '<div class="menu" id="samples" hidden>'+
    menuButton('demo-pki',t('PKI 混在データ','Mixed PKI data'),'Certificate, CSR, SPKI, CMS')+
    menuButton('demo-encoded',t('HEX と Base64','HEX and Base64'),t('Deep でデータ途中の SPKI も検出','Deep also finds an embedded SPKI'))+
    menuButton('demo-pairs',t('2 つの SEQUENCE','Two sequences'),t('16 バイト・定義の曖昧性','16 bytes · ambiguous types'))+
    menuButton('demo-ber',t('不定長と欠損','Indefinite and truncated'),'BER · EOC · OCTET STRING')+
    menuButton('demo-unknown',t('繰り返し構造','Repeated records'),t('12 件の標本・定義の推測','12 samples · schema inference'))+
    '<p>'+t('サンプルに合わせて設定を切り替えます。','Each example uses its own settings.')+'</p></div></div></div>'+
    '<div class="scan-level"><div class="segment" role="group" aria-label="'+t('探索レベル','Scan level')+'">'+
    levels().map(([id,label,hint])=>'<button data-action="level-'+id+'" aria-pressed="'+(options.level===id)+'" title="'+esc(hint)+'">'+label+'</button>').join('')+
    '</div></div><div class="toolbar-group config-actions"><div class="segment" role="group" aria-label="'+t('符号化方式','Encoding rules')+'">'+
    ['der','ber'].map(mode=>'<button data-action="mode-'+mode+'" aria-pressed="'+(mode===options.mode)+'">'+mode.toUpperCase()+'</button>').join('')+'</div>'+
    action('settings','settings',settings,'btn',settings+(options.sources.length?'<i class="enabled"></i>':''))+
    '<i class="sep"></i><div class="menu-wrap">'+action('export','download',exportLabel,'btn',exportLabel+icon('down',14),menuAttrs+(!report?' disabled':''))+
    '<div class="menu align-right" id="export" hidden>'+
      menuButton('report-json',t('解析レポート','Analysis report'),'JSON · '+t('型、位置、判定根拠','Types, ranges and evidence'))+
      menuButton('report-ndjson',t('イベント一覧','Scan events'),'NDJSON · '+t('検出結果と集計','Findings and summary'))+
      menuButton('source',t('入力データ','Input bytes'),t('走査したバイト列を保存','Save the scanned binary'))+'</div></div></div></div>'+
    '<div id="limits" hidden></div><section id="overview" class="overview"><div id="file-bar"></div>'+
    mapShell()+'</section><section id="welcome" hidden></section>'+
    '<div class="workbench" id="workbench"><section id="results" class="panel"></section>'+
    '<section class="panel" id="details" aria-label="'+t('選択範囲の詳細','Finding details')+'"></section></div></main>'+
    '<footer class="wrap"><span>'+icon('info',15)+t('構造と型を識別します。署名や証明書の信頼性は検証しません。',
      'Identifies structure and type. Signatures and trust are not verified.')+'</span><div>'+
      '<button class="base" data-action="radix" title="'+t('オフセットの表示切り替え','Toggle offset base')+'">'+
      t('位置','Offsets')+' <b>'+(hex?'HEX':'DEC')+'</b>'+icon('down',13)+'</button>'+
      '<button data-action="help" class="version">v'+__VERSION__+'</button></div></footer>'+
    '<div id="working" hidden><div>'+icon('target',24)+'<strong id="working-name"></strong>'+
      '<progress id="progress" max="100" value="0"></progress><button data-action="cancel" class="btn">'+t('中止','Cancel')+'</button></div></div>';
  el('drop').innerHTML='<div>'+icon('folder',42)+'<strong>'+t('ここにファイルをドロップ','Drop a file here')+'</strong></div>';
  map=new ByteMap(id=>results?.show(id));
  display();
}

function selected(f?:Finding) {
  if (!report || !doc || !results) return;
  map.update(doc.blob,report.samples,results.roots,f,hex);
  inspector.show(f,doc.blob,hex);
}
function display() {
  const loaded=!!doc&&!!report;
  el('overview').hidden=!loaded;
  el('workbench').hidden=!loaded;
  el('welcome').hidden=loaded;
  el('limits').hidden=true;
  const exp=document.querySelector<HTMLButtonElement>('[data-action="export"]')!;
  exp.disabled=!loaded;
  if (!doc || !report) {
    results=undefined;
    el('welcome').innerHTML='<div class="drop-zone">'+icon('folder',42)+'<h2>'+
      t('ファイルをドロップしてスキャン','Drop a file to scan')+'</h2><p>'+
      t('バイナリを開くか、16進数・PEM・Base64 のテキストを貼り付けてください。',
        'Open a binary file or paste hex, PEM or Base64 text.')+'</p><div>'+
      action('open','folder',t('ファイルを開く','Open file'),'btn primary',t('ファイルを開く','Open file'))+
      '<button data-action="demo-pki" class="btn">'+t('サンプルを試す','Try sample')+'</button></div></div>';
    return;
  }
  const {summary,elapsed,omitted}=report;
  const limited=summary.coverage==='limited';
  el('file-bar').innerHTML='<div class="source">'+icon('file',19)+'<strong title="'+esc(doc.name)+'">'+esc(doc.name)+'</strong>'+
    (doc.sample?'<span class="sample-tag">'+t('サンプル','Sample')+'</span>':'')+
    (doc.format?'<span class="sample-tag">'+esc(doc.format)+'</span>':'')+
    '<span class="size">'+size(doc.blob.size)+'</span>'+action('clear','close',t('入力を閉じる','Clear input'))+'</div>'+
    '<button class="status" data-action="help" title="'+t('走査の統計','Scan statistics')+'">'+
    icon(limited?'warning':'pass',16)+(limited?t('制限あり','Limited'):t('スキャン完了','Scan complete'))+
    '<span>·</span><span>'+pretty(summary.hits+summary.partials)+t(' 件',' found')+'</span>'+
    '<span>·</span><span>'+Math.max(1,Math.round(elapsed))+' ms</span></button>'+zoomTools();
  if (limited || omitted) {
    const warnings=[];
    if(limited) warnings.push(t('走査上限で '+summary.dropped+' 件を除外しました。','Scan limits affected '+summary.dropped+' candidates.'));
    if(omitted) warnings.push(t('表示とレポートから '+omitted+' 件を省略しました。','View and exports omit '+omitted+' findings.'));
    el('limits').innerHTML=icon('warning',16)+'<span>'+warnings.join(' ')+'</span><button class="link" data-action="help">'+t('詳細','Details')+'</button>';
    el('limits').hidden=false;
  }
  if (results?.report!==report) results=new Results(report,hex,selected);
  results.hex=hex;
  results.mount();
  selected(results.active);
}
function stop() {
  if (job) job.terminate();
  job=undefined;
  if (workerUrl) URL.revokeObjectURL(workerUrl);
  workerUrl='';
  el('working').hidden=true;
}
function failure(message:string) {
  stop();
  if (dialog.open) dialogError(errorText(message));
  else modal(t('処理できませんでした','Could not complete the operation'),'<p>'+esc(errorText(message))+'</p>',
    '<button class="btn primary" data-action="close">'+t('閉じる','Close')+'</button>');
}
function start(data:DocumentData,config:Preferences,action:Job['action']='scan') {
  stop();
  loadingId++;
  el('working-name').textContent=action==='scan'?t('スキャン中…','Scanning…'):t('定義を推測中…','Inferring schema…');
  el<HTMLProgressElement>('progress').value=0;
  el('working').hidden=false;
  const url=URL.createObjectURL(new Blob([__RADAR_WORKER__],{type:'text/javascript'}));
  workerUrl=url;
  const worker=job=new Worker(url);
  worker.onerror=e=>{ if(job===worker) failure(e.message||t('解析処理を起動できません。','Worker could not start.')); };
  worker.onmessage=({data:reply}:MessageEvent<Reply>)=>{
    if(worker!==job) return;
    if (reply.kind==='progress') {
      el<HTMLProgressElement>('progress').value=reply.processed/Math.max(1,data.blob.size)*100;
      return;
    }
    stop();
    if (reply.kind==='error') { failure(reply.message); return; }
    if (reply.kind==='proposal') {
      proposal=reply.proposal;
      inferenceDialog(proposal);
      return;
    }
    proposal=undefined;
    doc=data;
    report=reply.report;
    options=config;
    results=undefined;
    inspector.dispose(); inspector=new Inspector();
    shell();
    el('announcer').textContent=t('スキャン完了、'+report.findings.length+' 件を表示','Scan complete, '+report.findings.length+' findings');
  };
  worker.postMessage({action,blob:data.blob,options:config} satisfies Job);
}
function setOptions(config: Preferences) {
  if(config.roots==='schema' && !config.profile && !config.sources.length) throw new Error('NEED_SCHEMA');
  if(config.sources.length) compileSchema({profile:config.profile?'pki':undefined,sources:config.sources});
  close();
  if(doc) start(doc,config);
  else { options=config; shell(); }
}
function toggleMenu(id?:string) {
  for (const menu of document.querySelectorAll<HTMLElement>('.menu')) {
    menu.hidden=menu.id!==id || !menu.hidden;
    menu.previousElementSibling!.setAttribute('aria-expanded',String(!menu.hidden));
  }
}
async function load(file:File) {
  const id=++loadingId;
  try {
    const data=await localFile(file);
    if (id===loadingId) start(data,options);
  } catch (e) { if(id===loadingId) failure(errorText(e)); }
}

async function handle(key:string) {
  if (key==='cancel') { stop(); notify(t('処理を中止しました','Operation cancelled')); return; }
  if (job) return;
  if (key==='open') { file.value=''; file.click(); return; }
  if (key==='paste') { paste(); return; }
  if (key==='help') { help(report); return; }
  if (key==='theme') { dark=!dark; shell(); return; }
  if (key==='language') { toggleLanguage(); shell(); return; }
  if (key==='radix') { hex=!hex; shell(); return; }
  if (key==='settings') { settingsDialog(options); return; }
  if (key==='close') { close(); return; }
  if (key==='load-schema') { el('schema-files').click(); return; }
  if (key==='sample-schema') { insertSource(); return; }
  if (key==='defaults') { settingsDialog(defaults()); return; }
  if (key==='apply') { setOptions(readOptions(options.mode)); return; }
  if (key==='scan-text') {
    const data=decodeText(el<HTMLTextAreaElement>('text-input').value,el<HTMLSelectElement>('encoding').value);
    close();
    start({...data,name:t('貼り付けデータ','Pasted data')},options); return;
  }
  if (key.startsWith('mode-')) {
    const mode=key==='mode-ber'?'ber':'der';
    if (mode!==options.mode) setOptions({...options,mode});
    return;
  }
  if (key.startsWith('level-')) {
    const level=levels().find(([id])=>key==='level-'+id)?.[0];
    if (level && level!==options.level) setOptions({...options,level});
    return;
  }
  if (key.startsWith('demo-')) {
    const demo=example(key.slice(5));
    if (key==='demo-encoded') demo.options.level=options.level;
    start(demo.data,demo.options);
    return;
  }
  if (key==='clear') {
    loadingId++;
    doc=undefined; report=undefined; results=undefined; proposal=undefined;
    options=defaults(); inspector.dispose(); inspector=new Inspector();
    shell();
    return;
  }
  if (!doc || !results || !report) return;
  if (key==='infer') { start(doc,options,'infer'); return; }
  if (key==='add-proposal' && proposal?.asn1) {
    setOptions({...options,sources:[...options.sources,{name:'proposed.asn1',text:proposal.asn1}]}); return;
  }
  if(key==='proposal-asn1' && proposal) { asText(proposal.asn1,'proposals.asn1'); return; }
  if(key==='proposal-report' && proposal) {
    const {asn1,...metadata}=proposal;
    asText(JSON.stringify(metadata,jsonReplacer,2),'proposals.json','application/json'); return;
  }
  if (key==='source') { save(doc.blob,'radar-input.bin'); return; }
  if (key==='report-json' || key==='report-ndjson') {
    const {summary,findings,relations,diagnostics,omitted}=report;
    const metadata={summary,findings,relations,diagnostics,omitted};
    if (key==='report-json') asText(JSON.stringify(metadata,jsonReplacer,2),'asn1radar.json','application/json');
    else {
      const events=[...findings.map(finding=>({kind:'hit',finding})),...relations,...diagnostics,{...summary,omitted}];
      asText(events.map(e=>JSON.stringify(e,jsonReplacer)).join('\n')+'\n','asn1radar.ndjson','application/x-ndjson');
    }
    return;
  }
  if (key==='zoom-out') { map.zoom(0.5); return; }
  if (key==='zoom-in') { map.zoom(2); return; }
  if (key==='fit') { map.fit(); return; }
  if (results.onAction(key) || inspector.onAction(key)) return;
  const f=results.active;
  if (!f) return;
  if (key==='focus') map.focus(f);
  if (key==='extract' && f.status==='complete') {
    save(await inspector.file(),[f.segment,f.start,f.end,f.decoded?.encoding].filter(x=>x!==undefined).join('-')+'.'+
      (f.der==='nonDer'||f.mode==='ber'&&f.der!=='validated'?'ber':'der'));
  }
  if (key==='copy') {
    const text=hexText(await inspector.bytes());
    try {
      await navigator.clipboard.writeText(text);
      notify(t('16進数をコピーしました','Hex copied'));
    } catch {
      modal(t('16進数をコピー','Copy hex'),'<textarea id="manual-copy" rows="8" readonly>'+text+'</textarea>');
      el<HTMLTextAreaElement>('manual-copy').select();
    }
  }
}

document.addEventListener('click',e=>{
  if (!(e.target instanceof Element)) return;
  const target=e.target.closest<HTMLElement>('[data-action],[data-hit]');
  const key=target?.dataset.action;
  if (key==='samples' || key==='export') { toggleMenu(key); return; }
  toggleMenu();
  if (key) void handle(key).catch(error=>failure(errorText(error)));
  else if (target?.dataset.hit) results?.show(target.dataset.hit);
});
file.addEventListener('change',()=>{
  const chosen=file.files?.[0];
  file.value='';
  if (chosen) void load(chosen);
});
dialog.addEventListener('cancel',()=>{ dialog.replaceChildren(); });
dialog.addEventListener('click',e=>{ if (e.target===dialog) {
  const rect=dialog.getBoundingClientRect();
  if (e.clientX<rect.left||e.clientX>rect.right||e.clientY<rect.top||e.clientY>rect.bottom) close();
}});
document.addEventListener('keydown',e=>{
  if (e.key==='Escape') {
    if (job) stop();
    else toggleMenu();
  }
  if (dialog.open) {
    if ((e.ctrlKey||e.metaKey)&&e.key==='Enter') dialog.querySelector<HTMLButtonElement>('.primary')?.click();
    return;
  }
  if (job) return;
  if ((e.ctrlKey||e.metaKey)&&e.key==='o') { e.preventDefault(); file.value=''; file.click(); }
  if (e.key==='/' && e.target!==el('query') && el('query')) { e.preventDefault(); el('query').focus(); }
});
document.addEventListener('dragover',e=>{
  if (!e.dataTransfer?.types.includes('Files')) return;
  e.preventDefault();
  if (!dialog.open&&!job) el('drop').hidden=false;
});
document.addEventListener('dragleave',e=>{ if (!e.relatedTarget) el('drop').hidden=true; });
document.addEventListener('drop',e=>{
  e.preventDefault();
  el('drop').hidden=true;
  if (dialog.open||job) return;
  const files=e.dataTransfer?.files;
  if (files?.length===1) void load(files[0]);
  else notify(t('ファイルは 1 つずつドロップしてください。','Drop one file at a time.'));
});
shell();
start(sample.data,sample.options);
