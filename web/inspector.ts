import { decodeFinding, decodeOid, OIDS, readElement, tagName, valueBytes } from '../src/index.js';
import type { Evidence, Finding, TlvNode } from '../src/index.js';
import { action, confidence, el, esc, icon, japanese, lengthOf, offset, origin, pretty, t, typeMark, typeName } from './ui.js';

const hex = (b:number) => b.toString(16).padStart(2,'0').toUpperCase();
export const hexText = (bytes:Uint8Array) => {
  const parts: string[]=[];
  for(let i=0;i<bytes.length;i+=32) parts.push([...bytes.subarray(i,i+32)].map(hex).join(' '));
  return parts.join('\n');
};

export function explain(code: string) {
  const messages: Record<string,[string,string]>={
    TLV_BOUNDARIES_OK:['TLV の境界と長さが整合','TLV boundaries and lengths agree'],
    DER_INDEFINITE:['BER の不定長形式','Indefinite BER length'],
    DER_CONSTRUCTED_STRING:['BER の構成型文字列','Constructed string in BER'],
    DER_NON_MINIMAL_LENGTH:['最短でない長さ表現','Non-minimal BER length'],
    DER_BOOLEAN_TRUE:['TRUE が FF 以外の値','Non-canonical TRUE value'],
    DER_BIT_PADDING:['未使用ビットがゼロ以外','Non-zero bit padding'],
    DER_SET_ORDER:['DER の整列順と不一致','Not in DER sort order'],
    DER_DEFAULT_PRESENT:['既定値が明示的に存在','Explicit default value'],
    DER_IMPLICIT_ENCODING:['暗黙タグの内容が BER 形式','Implicit value uses BER encoding'],
    TRUNCATED_EOF:['終端で構造が途切れています','Structure truncated at end of input'],
    COMPLETE_CHILD:['完全な子要素を含みます','Contains at least one complete child'],
    GAP_KNOWN:['途中のバイトが欠損','Gap of known length'],
    GAP_UNKNOWN:['途中の欠損長が不明','Gap of unknown length'],
    INDISTINGUISHABLE_SHAPE:['同じ構造に複数の型が一致します。用途は確定できません。','Several types fit the same structure. Its purpose is ambiguous.'],
    LIMIT_SIZE:['候補サイズの上限','Element size limit'], LIMIT_TYPES:['照合する型数の上限','Type limit'],
    LIMIT_PENDING:['同時候補数の上限','Pending candidate limit'], LIMIT_NODES:['要素数の上限','Node limit'],
    LIMIT_WORK:['処理量の上限','Work limit'], LIMIT_DEPTH:['階層の上限','Nesting limit'],
    LIMIT_TEXT_SIZE:['HEX・Base64 の文字列ごとのサイズ上限','Encoded field size limit'],
    LIMIT_TEXT_FIELDS:['デコード対象の件数上限','Encoded field count limit'],
    LIMIT_TEXT_TOTAL:['デコード総量の上限','Total decoded byte limit'],
  };
  return messages[code] ? t(...messages[code]):code;
}
function describe(item: Evidence) {
  if (!japanese) return item.detail;
  const rules: Record<string,string>={
    STRUCTURE_OK:'必須要素の順序とバイト範囲が一致',
    CONSTRAINTS_OK:'対応する型と符号化の制約を確認',
    VERSION_OK:'バージョンと省略可能な項目が整合',
    SERIAL_OK:'シリアル番号は正の整数で 20 バイト以内',
    CSR_VERSION_OK:'PKCS#10 のバージョンが 0',
    ATTRIBUTES_OK:'属性のタグと配置が一致',
    ALGORITHM_EQUAL_OK:'内側と外側の署名アルゴリズムが一致',
    VALIDITY_OK:'有効期間の日時形式と前後関係が整合',
    KEY_FORMAT_OK:'公開鍵の形式が一致 · '+item.detail,
    SIGNATURE_FORMAT_OK:'署名の BIT STRING 形式が一致',
    PARAMETERS_OK:'アルゴリズムのパラメーター規則に適合',
    CONTENT_TAG_OK:'明示タグと内容の型が一致',
    OPEN_TYPE:'オープン型の内容は未解決',
    OID_UNKNOWN:'辞書にないアルゴリズム OID',
    CONTENT_TYPE_UNKNOWN:'内容を特定できない OID',
    CONTENT_UNCHECKED:'CMS 内部の項目は未確認',
    PSS_UNCHECKED:'PSS パラメーターの詳細は未確認',
    KEY_UNCHECKED:'公開鍵形式の詳細は未確認',
    NAME_OPEN_TYPE:'名前の属性値の型は未解決',
    ATTRIBUTES_OPEN_TYPE:'属性値の型は未解決',
    CURVE_UNKNOWN:'未登録の名前付き曲線',
    EMPTY_RDN:'RDN に属性がありません',
    EMPTY_ISSUER:'発行者名がありません',
    CONTENT_MISSING:'明示的な内容がありません',
    VERSION_INVALID:'バージョンと省略可能な項目が矛盾',
    ALGORITHM_EQUAL_INVALID:'内側と外側の署名アルゴリズムが異なります',
    ALGORITHM_CONTEXT:'この文脈で使用できないアルゴリズムです',
    PARAMETERS_INVALID:'パラメーターが規則と矛盾',
    VALIDITY_INVALID:'日時形式または前後関係が不正',
    SERIAL_INVALID:'シリアル番号が規則と矛盾',
    KEY_FORMAT_INVALID:'公開鍵の形式が不一致',
    SIGNATURE_FORMAT_INVALID:'署名の BIT STRING 形式が不一致',
    CSR_VERSION_INVALID:'PKCS#10 のバージョンが不正',
    CONTENT_TAG_INVALID:'内容の型が不一致',
    BER_SET_ORDER:'BER では並び順を許容',
    BER_DEFAULT:'BER では既定値の明示を許容',
  };
  return rules[item.code] ?? item.detail;
}

function labelOf(n:TlvNode,bytes:Uint8Array) {
  if (n.constructed) return t(n.children.length+' 要素',n.children.length+(n.children.length===1?' child':' children'));
  const value=valueBytes(n,bytes);
  if (n.tagClass==='universal') {
    if (n.tagNumber===6) {
      const oid=decodeOid(value);
      if (oid) return (OIDS[oid]?.name ? OIDS[oid].name+' · ':'')+oid;
    }
    if (n.tagNumber===1) return value[0]===0?'FALSE':'TRUE';
    if (n.tagNumber===2 && value.length<=8) {
      let num=value[0]>=128?-1n:0n;
      for(const octet of value) num=num*256n+BigInt(octet);
      return num.toString();
    }
    if ([12,18,19,22,23,24,26].includes(n.tagNumber))
      return new TextDecoder().decode(value.subarray(0,80))+(value.length>80?'…':'');
  }
  return [...value.subarray(0,12)].map(hex).join(' ')+(value.length>12?' …':'');
}

function structure(n:TlvNode,bytes:Uint8Array,base:bigint,hexMode:boolean,depth=0): string {
  const title='<span class="mono node-offset">'+offset(base+BigInt(n.start),hexMode)+'</span> '+
    '<b>'+esc(tagName(n))+'</b> <span class="node-value">'+esc(labelOf(n,bytes))+'</span>';
  if (!n.constructed) return '<button data-action="byte-'+n.start+'" class="node-row" title="'+t('16進表示へ','View hex')+'">'+title+'</button>';
  return '<details class="node" '+(depth<2?'open':'')+'><summary>'+title+'</summary>'+
    n.children.map(child=>structure(child,bytes,base,hexMode,depth+1)).join('')+'</details>';
}

export class Inspector {
  private tab='evidence';
  private page=0;
  private choice=0;
  private highlight=-1;
  private revision=0;
  private active?: Finding;
  private data?: Uint8Array;
  private blob = new Blob();
  private hexMode=true;
  private byteColumns=16;
  dispose() { this.revision++; this.data=undefined; this.blob=new Blob(); this.active=undefined; }

  show(f:Finding|undefined,blob:Blob,hexMode:boolean) {
    if (this.active!==f || this.blob!==blob) {
      this.choice=0;
      this.page=0;
      this.highlight=-1;
      this.data=undefined;
    }
    this.active=f;
    this.blob=blob;
    this.hexMode=hexMode;
    this.render();
  }
  async bytes() {
    if (this.data) return this.data;
    const f=this.active!;
    const source=this.blob.slice(Number(f.start),Number(f.end));
    return decodeFinding(new Uint8Array(await source.arrayBuffer()),f);
  }
  async file() {
    const f=this.active!;
    if (!f.decoded) return this.blob.slice(Number(f.start),Number(f.end));
    return new Blob([new Uint8Array(await this.bytes())]);
  }
  private render() {
    const f=this.active;
    const pane=el('details');
    const revision=++this.revision;
    if (!f) {
      pane.innerHTML='<div class="empty">'+icon('target',32)+'<h2>'+t('詳細','Inspector')+'</h2><p>'+
        t('検出結果を選ぶと詳細を確認できます。','Choose a finding to inspect its bytes and evidence.')+'</p></div>';
      return;
    }
    const c=f.candidates[this.choice];
    const options=f.candidates.map((candidate,i)=>'<option value="'+i+'" '+(i===this.choice?'selected':'')+'>'+esc(candidate.name)+'</option>').join('');
    const title=f.candidates.length>1?'<select id="candidate" aria-label="'+t('候補の型','Candidate type')+'">'+options+'</select>':
      '<h2 title="'+esc(c?.name??typeName(f))+'">'+esc(typeName(f))+'</h2>';
    const tabs=[['evidence',t('判定根拠','Evidence')],['tree',t('構造ツリー','Structure')],['hex',t('16進表示','Hex view')]] as const;
    const range=(r:{start:bigint;end:bigint})=>'['+offset(r.start,this.hexMode)+', '+offset(r.end,this.hexMode)+')';
    const source = f.decoded ?
      '<div class="sub source-range"><b>'+origin(f)+'</b>'+t('入力','Input')+' <span class="mono">'+range(f)+'</span></div>'+
      '<div class="sub decoded-range">'+t('デコード後','Decoded')+' <span class="mono">'+range(f.decoded)+' · '+pretty(lengthOf(f))+' B</span></div>' :
      '<div class="sub mono">'+range(f)+' <span>·</span> '+pretty(lengthOf(f))+' B</div>';
    pane.innerHTML='<div class="detail-title">'+typeMark(f,true)+'<div class="detail-name"><div>'+title+
      (f.candidates.length||f.status==='partial'?confidence(f,this.choice):'')+'</div>'+source+'</div>'+
      '<div class="detail-actions">'+action('focus','target',t('マップで拡大','Zoom to finding'))+
      action('copy','copy',t('16進数をコピー','Copy hex'))+
      action('extract','download',f.status==='complete'?(f.decoded?t('デコードした範囲を保存','Save decoded bytes'):t('選択範囲を保存','Save selected bytes')):t('部分一致は抽出できません','Partial ranges cannot be extracted'),
        'icon','',f.status==='partial'?'disabled':'')+'</div></div>'+
      '<div class="tabs">'+tabs.map(([id,title])=>'<button data-action="tab-'+id+'" aria-pressed="'+(this.tab===id)+'">'+icon(id,16)+title+'</button>').join('')+
      '</div><div class="detail-body" id="detail-body" tabindex="0"></div>';
    el<HTMLSelectElement>('candidate')?.addEventListener('change',event=>{
      this.choice=Number((event.target as HTMLSelectElement).value); this.render();
      el('candidate')?.focus();
    });
    if (this.tab==='evidence') {
      this.evidence(f);
    } else if (this.data) {
      this.inspect(f,this.data);
    } else {
      el('detail-body').textContent=t('読み込み中…','Reading…');
      void this.bytes().then(bytes=>{
        if (revision!==this.revision || !el('detail-body')) return;
        this.data=bytes;
        this.inspect(f,this.data);
      }).catch(()=>{
        if (revision===this.revision && el('detail-body')) el('detail-body').textContent=t('ファイルを読み取れません。','Unable to read this file.');
      });
    }
  }
  private evidence(f:Finding) {
    const candidate=f.candidates[this.choice];
    const verdict = f.der==='nonDer' ? t('BER 固有','BER only') : f.der==='unknown' ? t('未完','Partial') :
      f.der==='validated' ? t('型の制約を確認','Constraints checked') : t('構造を確認','Structure checked');
    const rows = candidate?.evidence ?? [];
    const score = candidate ? '<b class="score" title="'+t('順位用の点数です。正解確率ではありません。','Ranking score, not a probability')+'">'+
      t('スコア ','Score ')+'<strong>'+Math.round(candidate.score*100)+'</strong> / 100</b>':'';
    const head = '<div class="verdict"><div><span class="encoding">'+(f.der==='nonDer'?'BER':f.mode.toUpperCase())+'</span> '+verdict+'</div>'+score+'</div>';
    const warnings = [...new Set([...(candidate?.ambiguities??[]),...f.reasons.filter(r=>r!=='TLV_BOUNDARIES_OK')])];
    const notes=warnings.map(w=>'<div class="warn">'+icon('info',16)+esc(explain(w))+'</div>').join('');
    const row=(detail:string,sub:string,kind:string) =>
      '<li class="'+kind+'">'+icon(kind==='pass'?'pass':kind==='fail'?'warning':'info',17)+
      '<div>'+esc(detail)+'<small class="mono">'+esc(sub)+'</small></div></li>';
    const ordered=[...rows].sort((a,b)=>{
      const order=(e:Evidence)=>e.result==='fail'?-3:e.result==='unknown'?-2:e.code==='STRUCTURE_OK'?-1:
        ['OID_KNOWN','ALGORITHM_EQUAL_OK','VALIDITY_OK','KEY_FORMAT_OK','CONTENT_TYPE'].includes(e.code)?0:1;
      return order(a)-order(b);
    });
    const items=ordered.map(e=>row(describe(e),e.path==='$' ? candidate.name : e.path,e.result??'pass')).join('');
    const expected=(f.decoded ?? f).expectedEnd;
    el('detail-body').innerHTML=head+notes+'<ul class="evidence">'+(items ||
      (f.status==='complete'?row(explain('TLV_BOUNDARIES_OK'),'$','pass'):'')+
      row(t('一致する型を特定できません','No type has been identified'),t('スキャン設定で定義を追加できます','Add definitions in scan settings'),'unknown'))+
      '</ul>'+(expected!==undefined?'<p>'+t('想定終端','Expected end')+' '+offset(expected,this.hexMode)+'</p>':'');
  }
  private inspect(f: Finding,bytes:Uint8Array) {
    const body=el('detail-body');
    const base=(f.decoded ?? f).start;
    if (this.tab==='tree') {
      const parsed=readElement(bytes,{mode:f.mode,limits:{maxElementBytes:Math.max(bytes.length,2)}});
      body.innerHTML=parsed.status==='complete'?'<div class="nodes">'+structure(parsed.node,bytes,base,this.hexMode)+'</div>':
        '<p>'+t('構造が未完です。16進表示で受信範囲を確認してください。','Incomplete structure. Use the hex view for the observed bytes.')+'</p>';
      return;
    }
    this.byteColumns = body.clientWidth>=510 ? 16 : body.clientWidth>=355 ? 12 : 8;
    const cols=this.byteColumns, pageBytes=cols*32;
    if (this.highlight>=0) this.page=Math.floor(this.highlight/pageBytes);
    this.page=Math.min(this.page,Math.max(0,Math.ceil(bytes.length/pageBytes)-1));
    const start=this.page*pageBytes, end=Math.min(bytes.length,start+pageBytes);
    const rows: string[]=[];
    for(let i=start;i<end;i+=cols) {
      const row=bytes.subarray(i,i+cols);
      const values=[...row].map((b,j)=>this.highlight===i+j?'<mark>'+hex(b)+'</mark>':hex(b));
      const ascii=[...row].map(b=>b>=32&&b<=126?String.fromCharCode(b):'·').join('');
      rows.push('<div><span>'+offset(base+BigInt(i),this.hexMode)+'</span> '+values.join(' ')+
        '   '.repeat(cols-row.length)+'  <i>'+esc(ascii)+'</i></div>');
    }
    body.innerHTML=(bytes.length>pageBytes?'<div class="hex-pages">'+
      action('hex-prev','left',t('前のページ','Previous page'),'icon','',start?'':'disabled')+
      (start+1)+'–'+end+' / '+pretty(bytes.length)+' B'+
      action('hex-next','right',t('次のページ','Next page'),'icon','',end<bytes.length?'':'disabled')+'</div>':'')+
      '<div class="hexdump mono">'+rows.join('')+'</div>';
    const current=body.querySelector('mark');
    if (current) current.scrollIntoView({block:'nearest'});
  }
  onAction(key:string) {
    if (key.startsWith('tab-')) { this.tab=key.slice(4); this.page=0; this.highlight=-1; }
    else if (key.startsWith('byte-')) { this.tab='hex'; this.highlight=Number(key.slice(5)); }
    else if (key==='hex-prev'||key==='hex-next') { this.page+=key==='hex-prev'?-1:1; this.highlight=-1; }
    else return false;
    this.render();
    if (key.startsWith('tab-')) document.querySelector<HTMLButtonElement>('[data-action="'+key+'"]')?.focus();
    return true;
  }
}
