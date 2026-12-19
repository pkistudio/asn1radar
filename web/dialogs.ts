import type { InferenceResult, Source } from '../src/index.js';
import type { Preferences, ScanReport } from './protocol.js';
import { action, el, esc, icon, levels, pretty, size, t } from './ui.js';
import { explain } from './inspector.js';
import { sampleSchema } from './data.js';

declare const __VERSION__: string;
const dialog=()=>el<HTMLDialogElement>('dialog');
export function close() {
  if (dialog().open) dialog().close();
  dialog().replaceChildren();
}
export function modal(title: string, body: string, actions='', wide=false) {
  const d=dialog();
  d.className=wide?'wide':'';
  d.innerHTML='<div class="dialog-head"><h2 id="dialog-title">'+esc(title)+'</h2>'+
    action('close','close',t('閉じる','Close'))+'</div><div class="dialog-body">'+body+
    '<div id="dialog-error" role="alert" hidden></div></div>'+
    (actions?'<div class="dialog-foot">'+actions+'</div>':'');
  if (!d.open) d.showModal();
  d.querySelector<HTMLElement>('[autofocus]')?.focus();
}
const button=(key:string,label:string,primary=false)=>'<button class="btn '+(primary?'primary':'')+'" data-action="'+key+'">'+label+'</button>';
const cancel = () => button('close',t('キャンセル','Cancel'));
const checkbox=(id:string,value:boolean,title:string,sub:string)=>
  '<label class="checkline"><input type="checkbox" id="'+id+'" '+(value?'checked':'')+'><span>'+title+'<small>'+sub+'</small></span></label>';

export function paste() {
  modal(t('データを貼り付け','Paste data'),
    '<label class="field">'+t('形式','Format')+'<select id="encoding"><option value="auto">'+t('自動判別','Auto-detect')+
    '</option><option>HEX</option><option>PEM</option><option>Base64</option><option value="UTF-8">'+
      t('混在テキスト（UTF-8）','Mixed text (UTF-8)')+'</option></select></label>'+
    '<label class="field">'+t('入力データ','Input data')+
    '<textarea id="text-input" spellcheck="false" rows="8" autofocus placeholder="AA BB 30 06 02 01 01 02 01 03 FF 30 03 02 01 7F"></textarea></label>'+
    '<p class="muted">'+t('HEX・PEM・Base64 はデコードしてから探索します。ログなどに含まれる文字列を探すには「混在テキスト」を選びます。',
      'HEX, PEM and Base64 are decoded before scanning. Choose Mixed text to search for encoded fields in logs or other text.')+'</p>',
    cancel()+button('scan-text',icon('play',16)+t('スキャン','Scan'),true));
}

// Preserve file/line diagnostics until the combined text is manually edited.
const imported = new WeakMap<HTMLTextAreaElement, Source[]>();
function sourceList(area: HTMLTextAreaElement): Source[] {
  return imported.get(area) ?? (area.value.trim() ? [{name:'local.asn1',text:area.value}] : []);
}
function showSources(area: HTMLTextAreaElement, sources: Source[]) {
  area.value = sources.map(s=>s.text).join('\n\n');
  imported.set(area,sources);
}

export function settingsDialog(options: Preferences) {
  const choices = [
    ['containers','SEQUENCE + SET'],['sequence','SEQUENCE'],
    ['schema',t('定義の開始タグ','Schema start tags')],['all',t('すべてのタグ','All tags')],
  ];
  const field = (label:string,id:string,content:string) =>
    '<label class="field">'+label+'<select id="'+id+'">'+content+'</select></label>';
  modal(t('スキャン設定','Scan settings'),
    '<fieldset class="level-settings"><legend>'+t('探索レベル','Scan level')+'</legend>'+
    levels().map(([id,label,hint])=>'<label><input type="radio" name="level" value="'+id+'" '+(id===options.level?'checked':'')+'>'+
      '<b>'+label+'</b><span>'+hint+'</span></label>').join('')+'</fieldset>'+
    '<div class="field-pair">'+field(t('探索する開始タグ','Root tags'),'roots',choices.map(([k,v])=>
      '<option value="'+k+'" '+(k===options.roots?'selected':'')+'>'+v+'</option>').join(''))+
      field(t('候補ごとの最大サイズ','Max size per finding'),'limit',[65536,1048576,4194304,16777216].map(n=>
        '<option value="'+n+'" '+(n===options.maxElementBytes?'selected':'')+'>'+(n===65536?'64 KiB':n/1048576+' MiB')+'</option>').join(''))+'</div>'+
    checkbox('profile',options.profile,t('組み込みの PKI 定義','Built-in PKI definitions'),
      t('X.509 証明書、PKCS#10、SPKI、AlgorithmIdentifier、CMS ContentInfo','X.509 certificates, PKCS#10, SPKI, AlgorithmIdentifier and CMS ContentInfo'))+
    checkbox('partials',options.partials,t('部分一致を含める','Include partial findings'),
      t('完全な子要素が残っている未完の構造を表示します。','Show unfinished structures with at least one complete child.'))+
    '<div class="source-head"><label for="schema-text">'+t('ASN.1 定義を追加','Custom ASN.1 definitions')+'</label>'+
      '<div><button data-action="sample-schema" class="link">'+t('例を挿入','Insert example')+'</button>'+
      '<button data-action="load-schema" class="link">'+icon('folder',15)+t('読み込む','Import')+'</button></div></div>'+
    '<input id="schema-files" type="file" accept=".asn1,.asn,.txt" multiple hidden>'+
    '<textarea id="schema-text" rows="6" spellcheck="false" placeholder="Module DEFINITIONS ::= BEGIN&#10;  Pair ::= SEQUENCE { r INTEGER, s INTEGER }&#10;END">'+
      '</textarea>'+
    '<p class="muted">'+t('定義はこのタブのメモリだけで使用します。読み込み先のファイルは変更しません。','Definitions stay in this tab’s memory. Original files remain unchanged.')+'</p>',
    '<button data-action="defaults" class="link">'+t('初期値に戻す','Restore defaults')+'</button><span class="spacer"></span>'+
    cancel()+button('apply',t('設定を適用','Apply settings'),true),true);
  const area = el<HTMLTextAreaElement>('schema-text');
  showSources(area,options.sources);
  area.oninput=()=>imported.delete(area);
  const picker=el<HTMLInputElement>('schema-files');
  picker.onchange=async ()=>{
    const files=Array.from(picker.files??[]);
    picker.value='';
    const apply=dialog().querySelector<HTMLButtonElement>('[data-action="apply"]')!;
    apply.disabled=picker.disabled=true;
    try {
      if (files.reduce((n,f)=>n+f.size,0)>4*1048576) throw new Error('SCHEMA_TOO_LARGE');
      const sources=await Promise.all(files.map(async f=>({name:f.name,text:await f.text()})));
      if (area.isConnected) showSources(area,[...sourceList(area),...sources]);
    } catch(err) {
      if (area.isConnected) dialogError(errorText(err));
    } finally {
      apply.disabled=picker.disabled=false;
    }
  };
}
export function insertSource(s:Source=sampleSchema()) {
  const area=el<HTMLTextAreaElement>('schema-text');
  if (area) showSources(area,[...sourceList(area),s]);
}
export function readOptions(mode: Preferences['mode']): Preferences {
  const level=dialog().querySelector<HTMLInputElement>('input[name=level]:checked')!.value as Preferences['level'];
  return { mode, level, profile:el<HTMLInputElement>('profile').checked, partials:el<HTMLInputElement>('partials').checked,
    roots:el<HTMLSelectElement>('roots').value as Preferences['roots'],
    maxElementBytes:Number(el<HTMLSelectElement>('limit').value),
    sources:sourceList(el<HTMLTextAreaElement>('schema-text')) };
}

export function dialogError(message:string) {
  const target=el('dialog-error');
  if (target) { target.hidden=false; target.textContent=message; target.scrollIntoView({block:'nearest'}); }
}
export function errorText(error:unknown) {
  const message=error instanceof Error?error.message:String(error);
  const errors:Record<string,string>={
    INVALID_HEX:t('16進数を 2 桁ずつ入力してください。','Enter pairs of hexadecimal digits.'),
    INVALID_PEM:t('PEM の開始行と終了行、内容を確認してください。','Check the PEM labels and data.'),
    INVALID_BASE64:t('Base64 の文字と長さを確認してください。','Check Base64 characters and length.'),
    TEXT_TOO_LARGE:t('テキストは 16 Mi 文字以内です。','Text is limited to 16 Mi characters.'),
    SCHEMA_TOO_LARGE:t('定義ファイルが大きすぎます。','Definition files are too large.'),
    EMPTY_TEXT:t('データを入力してください。','Enter some data.'),
    NEED_SCHEMA:t('開始タグを定義で絞るには、PKI 定義を有効にするか定義を追加してください。','Enable the PKI profile or supply definitions for schema root tags.'),
  };
  return errors[message]??message;
}

export function help(report?:ScanReport) {
  const q=(title:string,text:string)=>'<h3>'+title+'</h3><p>'+text+'</p>';
  const s=report?.summary;
  const d=s?.discovery;
  const stats=s?'<div class="stats">'+[
    [t('入力バイト数','Bytes read'),pretty(s.bytesRead)],
    [t('開始候補','Starts examined'),pretty(s.metrics.examined)],
    [t('上限外のヘッダー','Filtered headers'),pretty(s.filteredHeaders)],
    [t('未完の候補','Unfinished'),pretty(s.unfinished)],
    [t('上限による脱落','Dropped'),pretty(s.dropped)],
    [t('画面での省略','Omitted from view'),pretty(report!.omitted)],
    ...(d?[
      [t('探索レベル','Scan level'),levels().find(([id])=>id===d.level)![1]],
      [t('再走査した文字列','Rescanned fields'),'HEX '+pretty(d.fields.hex)+' · Base64 '+pretty(d.fields.base64)],
      [t('デコード量','Decoded bytes'),size(d.decodedBytes)],
      [t('文字列内の検出','Findings in text'),pretty(d.hits+d.partials)],
      [t('上限で除外した文字列','Skipped fields'),pretty(d.skipped)],
    ]:[]),
  ].map(([k,v])=>'<div>'+k+'<b>'+v+'</b></div>').join('')+'</div>'+
    report!.diagnostics.map(d=>'<p>'+explain(d.code)+' · '+d.count+'</p>').join(''):'';
  modal(t('ASN.1 Radar の使い方','Using ASN.1 Radar'),
    '<div class="help privacy"><div>'+icon('shield',20)+t('ブラウザ内で処理','Local processing')+'</div><p>'+
    t('ファイル、定義、結果は外部に送信しません。選択した範囲やレポートは保存操作をしたときだけ出力します。',
      'Files, schemas and results stay in this browser. Only explicit copy and download actions export data.')+'</p></div>'+
    '<div class="help">'+q(t('1. データを開く','1. Open data'),
      t('ファイルを選ぶかドロップすると自動で走査します。16 進数、PEM、Base64 は「貼り付け」から入力できます。DER は正規形式を、BER は不定長や構成型文字列も探索します。',
        'Open or drop a binary file to start scanning. Paste hexadecimal, PEM or Base64 text. Choose BER to include indefinite lengths and constructed strings.'))+
    q(t('探索レベル','Scan levels'),levels().map(([,name,hint])=>'<b>'+name+'</b>　'+hint).join('<br>'))+
    q(t('2. 位置と構造を調べる','2. Inspect the byte map'),
      t('棒の高さは各位置のバイト値です。大きな入力では一定間隔で抜き出して表示します。色の付いた範囲を選び、ドラッグで拡大、ダブルクリックで全体表示に戻せます。位置は 0 始まりで、終端を含みません。',
        'Bar height shows the byte value at each sampled offset. Select a colored range, drag to zoom, or double-click to reset. Ranges are zero-based and exclude the end offset.'))+
    q(t('HEX・Base64 の位置','HEX and Base64 offsets'),
      t('マップと一覧の開始位置は入力上の位置です。バイト長、ツリー、16進表示、コピーと保存はデコード後の範囲を使います。単独形式の貼り付けと PEM 専用ファイルは先にデコードします。',
        'Map and list offsets refer to the input. Lengths, tree, hex view, copy and extraction use decoded bytes. Pasted encodings and PEM-only files are decoded before scanning.'))+
    q(t('3. 判定根拠を確認する','3. Review the evidence'),
      t('スコアは候補の順位用です。構造 45 点、型と制約 25 点、識別子 15 点、項目間の関係 15 点で、確率ではありません。署名や証明書の信頼性、有効性は検証しません。完全な範囲は保存して DerEditor で開けます。',
        'Scores rank candidates using structure (45), constraints (25), identifiers (15) and cross-field checks (15). They are not probabilities. No signature, trust or current validity check is performed. Save a complete range to inspect it in DerEditor.'))+
    q(t('4. 未知の形式を調べる','4. Investigate unknown types'),
      t('「定義を推測」は入力バイト列の異なる標本が 10 件以上ある場合に候補を作ります。埋め込み文字列の中身は推測の対象外です。提案は確認してから追加してください。',
        'Infer schema compares at least ten distinct binary samples. Embedded text is excluded from inference. Review the proposal before adding it.'))+
    (stats?'<h3>'+t('今回の走査','Current scan')+'</h3>'+stats:'')+
    '<details><summary>'+t('バージョンとライセンス','Version and licenses')+'</summary><p>ASN.1 Radar v'+__VERSION__+
    '</p><pre>'+esc(el<HTMLTemplateElement>('licenses').content.textContent)+'</pre></details></div>',
    button('close',t('閉じる','Close'),true),true);
}

export function inferenceDialog(proposal:InferenceResult) {
  const count=proposal.proposals.length;
  const cards=proposal.proposals.map(p=>'<div class="proposal"><strong>'+p.id+'</strong> · '+p.kind+
    '<p>'+t('異なる標本 '+p.distinct+' 件 · 提案用 '+p.training+' 件 · 検証で一致 '+p.matched+' / '+p.tested+' 件',
      p.distinct+' distinct · '+p.training+' training · '+p.matched+' / '+p.tested+' held-out matches')+'</p>'+
    '<small>'+t('負例への誤一致 ','Negative matches ')+p.falseMatches+' / '+p.negativeTests+
    (p.inputCount===1?t(' · 単一入力からの推測',' · Single input only'):'')+'</small>'+
    (p.alternatives.length?'<p>'+t('複数の別の型という解釈もできます。','Separate types are also possible.')+'</p>':'')+
    (p.tested!==p.holdout?'<p>'+t('未検証の標本があります。','Some held-out samples were not tested.')+'</p>':'')+'</div>').join('');
  modal(t('ASN.1 定義の推測','Schema inference'),
    '<p>'+t('構造グループ '+proposal.groups+' 件 · 重複 '+proposal.duplicates+' 件 · 未対応 '+proposal.unsupported+' 件',
      proposal.groups+' shape groups · '+proposal.duplicates+' duplicates · '+proposal.unsupported+' unsupported')+'</p>'+
    (proposal.coverage==='limited'?'<p class="warn">'+t('上限に達したため候補に漏れがあります。','Some samples exceeded the limits.')+'</p>':'')+
    (count?cards+'<pre class="code">'+esc(proposal.asn1)+'</pre><p>'+t('元の型名や用途は復元できません。追加する前に定義案を確認してください。','Review before use. Original names and meanings cannot be inferred.')+'</p>':
    '<div class="empty">'+icon('analyze',28)+'<strong>'+t('提案できる標本が不足しています','Insufficient samples')+'</strong><p>'+
      t('同じ形式の異なる標本が 10 件以上必要です。「繰り返し構造」のサンプルでお試しください。',
        'At least ten distinct samples of similar structure are needed. Try the repeated records sample.')+'</p></div>'),
    button('proposal-report','JSON')+(count?button('proposal-asn1','.asn1')+
      button('add-proposal',t('定義に追加して再スキャン','Add and rescan'),true):button('close',t('閉じる','Close'),true)),true);
}
