import type { Finding } from '../src/index.js';
import type { ScanReport } from './protocol.js';
import { action, confidence, el, esc, icon, lengthOf, offset, origin, pretty, signedData, t, typeMark, typeName } from './ui.js';

const perPage = 120;
type Filter = 'all'|'typed'|'unknown'|'high'|'partial'|'hex'|'base64';
const confidenceValue = {high:3,medium:2,low:1};

export class Results {
  readonly byId = new Map<string,Finding>();
  private parents = new Map<string,string>();
  private children = new Map<string,Finding[]>();
  private expanded = new Set<string>();
  private filter: Filter = 'all';
  private query='';
  private sort='offset';
  private direction=1;
  private page=0;
  private rows: {f:Finding;depth:number}[] = [];
  readonly roots: Finding[];
  active?: Finding;
  private get flat() { return !!this.query || this.filter!=='all' || this.sort!=='offset' || this.direction!==1; }

  constructor(readonly report: ScanReport, public hex: boolean, private select:(f:Finding|undefined)=>void) {
    for (const f of report.findings) this.byId.set(f.id,f);
    for (const rel of report.relations) {
      const parent = this.byId.get(rel.parentId), prev = this.byId.get(this.parents.get(rel.childId)??'');
      if (parent && (!prev || parent.end-parent.start<prev.end-prev.start)) this.parents.set(rel.childId,parent.id);
    }
    this.roots = report.findings.filter(f=>!this.parents.has(f.id));
    for (const f of report.findings) {
      const parent=this.parents.get(f.id);
      if (!parent) continue;
      if (!this.children.has(parent)) this.children.set(parent,[]);
      this.children.get(parent)!.push(f);
    }
    this.active = report.findings.find(f=>f.decoded && signedData(f)) ??
      report.findings.find(f=>f.candidates[0]?.confidence==='high') ??
      report.findings.find(f=>f.candidates.length) ?? this.roots[0];
    if (this.active) this.reveal(this.active);
  }
  private reveal(f: Finding) {
    for (let p=this.parents.get(f.id); p; p=this.parents.get(p)) this.expanded.add(p);
  }
  show(id: string) {
    const f = this.byId.get(id);
    if (!f) return;
    this.active=f;
    this.reveal(f);
    if (!this.rows.some(row=>row.f===f) && this.flat) {
      this.query='';
      this.filter='all';
      this.mount();
    }
    this.draw(true);
    this.select(f);
  }
  mount() {
    const {findings} = this.report;
    const total = findings.length;
    const typed = findings.filter(f=>f.candidates.length).length;
    const partial = findings.filter(f=>f.status==='partial').length;
    const filters: [Filter,string,number][] = [
      ['all',t('すべて','All'),total],['typed',t('型を識別','Identified'),typed],
      ['unknown',t('構造のみ','Structure only'),total-typed-partial],
      ['high',t('確信度・高','High confidence'),findings.filter(f=>f.candidates[0]?.confidence==='high').length],
    ];
    if(partial) filters.push(['partial',t('部分一致','Partial'),partial]);
    for (const encoding of ['hex','base64'] as const) {
      const count=findings.filter(f=>f.decoded?.encoding===encoding).length;
      if (count) filters.push([encoding,encoding==='hex'?'HEX':'Base64',count]);
    }
    el('results').innerHTML =
      '<div class="panel-heading"><h2>'+t('検出結果','Findings')+' <span class="count">'+pretty(total)+'</span></h2>'+
      '<div class="result-tools"><label class="search">'+icon('search',16)+'<input id="query" type="search" maxlength="200" placeholder="'+
      t('型・位置を検索','Find type or offset')+'" aria-label="'+t('型・位置を検索','Find type or offset')+'" value="'+esc(this.query)+'"></label>'+
      '<label class="filter">'+icon('filter',15)+'<select id="filter" aria-label="'+t('検出結果の絞り込み','Filter findings')+'">'+
      filters.map(([k,label,num])=>'<option value="'+k+'" '+(k===this.filter?'selected':'')+'>'+label+(k==='all'?'':' ('+num+')')+'</option>').join('')+
      '</select>'+icon('down',14)+'</label></div></div>'+
      '<div class="table-wrap" id="table-wrap"><table><thead id="head"></thead><tbody id="rows"></tbody></table><div id="nothing"></div></div><div class="table-foot" id="table-foot"></div>';
    el<HTMLInputElement>('query').addEventListener('input',e=>{
      this.query=(e.target as HTMLInputElement).value.toLowerCase().trim();
      this.page=0; this.draw(false,true);
    });
    el<HTMLSelectElement>('filter').addEventListener('change',e=>{
      this.filter=(e.target as HTMLSelectElement).value as Filter;
      this.page=0; this.draw(false,true);
    });
    this.draw(true);
  }
  private matches(f: Finding) {
    if (this.filter==='typed'&&!f.candidates.length ||
      this.filter==='unknown'&&(f.candidates.length || f.status==='partial') ||
      this.filter==='high'&&f.candidates[0]?.confidence!=='high' ||
      this.filter==='partial'&&f.status!=='partial' ||
      (this.filter==='hex'||this.filter==='base64')&&f.decoded?.encoding!==this.filter) return false;
    if (!this.query) return true;
    return [typeName(f),origin(f),f.start.toString(),offset(f.start,true),...f.candidates.map(c=>c.name),
      ...f.candidates.flatMap(c=>c.evidence.filter(e=>e.code==='CONTENT_TYPE').map(e=>'CMS '+e.detail))]
      .some(s=>s.toLowerCase().includes(this.query));
  }
  private list() {
    this.rows=[];
    if (this.flat) {
      const score=(f:Finding)=>f.candidates.length ? confidenceValue[f.candidates[0].confidence]:0;
      const entries=this.report.findings.filter(f=>this.matches(f));
      if (this.sort!=='offset' || this.direction===-1) entries.sort((a,b)=>{
        const value = this.sort==='confidence' ? score(a)-score(b) :
          this.sort==='type' ? typeName(a).localeCompare(typeName(b)) :
          this.sort==='size' ? Number(lengthOf(a)-lengthOf(b)) : Number(a.start-b.start);
        return this.direction*value;
      });
      this.rows=entries.map(f=>({f,depth:0}));
    } else {
      const add=(f:Finding,depth:number)=>{
        this.rows.push({f,depth});
        if (this.expanded.has(f.id))
          for (const child of this.children.get(f.id)??[]) add(child,depth+1);
      };
      for (const f of this.roots) add(f,0);
    }
  }
  onAction(key: string) {
    if (key.startsWith('expand-')) {
      const id=key.slice(7);
      if (this.expanded.has(id)) this.expanded.delete(id); else this.expanded.add(id);
    } else if (key==='expandAll') {
      this.expanded = this.expanded.size ? new Set() : new Set(this.children.keys());
    } else if (key.startsWith('sort-')) {
      const column=key.slice(5);
      this.direction=this.sort===column?-this.direction:1;
      this.sort=column;
      this.page=0;
    } else if (key==='prev') this.page--;
    else if (key==='next') this.page++;
    else if (key==='reset-filter') {
      this.query='';
      this.filter='all';
      this.sort='offset';
      this.direction=1;
      this.mount();
    } else return false;
    this.draw(false,true);
    return true;
  }
  private draw(focus=false,sync=false) {
    this.list();
    const position = this.rows.findIndex(r=>r.f===this.active);
    if (focus && position>=0) this.page=Math.floor(position/perPage);
    this.page=Math.max(0,Math.min(this.page,Math.ceil(this.rows.length/perPage)-1));
    const start=this.page*perPage;
    const page=this.rows.slice(start,start+perPage);
    if (sync && (position<start || position>=start+page.length)) {
      this.active=page[0]?.f;
      this.select(this.active);
    }
    const columns = [['type',t('型 / 構造','Type / structure')],['offset',t('開始位置','Offset')],
      ['size',t('バイト長','Length')],['confidence',t('確信度','Confidence')]];
    el('head').innerHTML='<tr>'+columns.map(([key,title])=>{
      const selected=key===this.sort;
      return '<th scope="col" '+(selected?'aria-sort="'+(this.direction===1?'ascending':'descending')+'"':'')+
        '><button data-action="sort-'+key+'">'+title+(selected?icon(this.direction===1?'sortUp':'sort',14):'')+'</button></th>';
    }).join('')+'</tr>';
    el('rows').innerHTML=page.map(({f,depth})=>{
      const selected=f===this.active;
      const name=typeName(f), hasChildren=!this.flat && this.children.has(f.id);
      const expanded=this.expanded.has(f.id);
      const title=esc((f.candidates.map(c=>c.name).join(' / ')||name)+(f.decoded?' · '+origin(f):''));
      const tag=f.decoded?'<small class="field-tag">'+origin(f)+'</small>':'';
      const subtype=signedData(f)?'<span class="subtype">signedData</span>':'';
      const extra=f.candidates.length>1 ? '<small>+'+(f.candidates.length-1)+'</small>' : '';
      return '<tr data-hit="'+f.id+'" '+(selected?'class="active" aria-selected="true"':'')+'>'+
        '<td><div class="row-type" style="--depth:'+Math.min(4,depth)+'">'+
        (hasChildren?action('expand-'+f.id,expanded?'down':'right',expanded?t('折りたたむ','Collapse'):t('展開','Expand'),'twisty','',
          'aria-expanded="'+expanded+'"'):'<span class="twisty"></span>')+
        '<button class="hit-title" title="'+title+'" data-hit="'+f.id+'" '+(selected?'aria-current="true"':'')+'>'+
        typeMark(f)+'<span class="typename">'+esc(name)+subtype+'</span>'+extra+tag+'</button></div></td>'+
        '<td class="mono">'+offset(f.start,this.hex)+'</td><td class="mono">'+pretty(lengthOf(f))+' <span>B</span></td>'+
        '<td>'+confidence(f)+'</td></tr>';
    }).join('');
    el('nothing').innerHTML=page.length ? '' : '<div class="empty">'+icon('search',26)+'<strong>'+
        (this.report.findings.length?t('一致する結果はありません','No matching results'):t('構造が見つかりませんでした','No structures found'))+
        '</strong><button class="link" data-action="'+(this.report.findings.length?'reset-filter':'settings')+'">'+
        (this.report.findings.length?t('絞り込みを解除','Clear filters'):t('スキャン設定を変更','Adjust scan settings'))+'</button></div>';
    const more=this.rows.length>perPage;
    el('table-foot').innerHTML=
      (this.flat?'<button data-action="reset-filter" class="link">'+icon('reset',15)+t('階層表示に戻る','Reset view')+'</button>':
        this.children.size?'<button class="link" data-action="expandAll">'+icon('layers',16)+
          (this.expanded.size?t('すべて折りたたむ','Collapse all'):t('すべて展開','Expand all'))+'</button>':'<span></span>')+
      '<span class="pager">'+(more?action('prev','left',t('前へ','Previous'),'icon','',this.page===0?'disabled':''):'')+
      (more?(start+1)+'–'+(start+page.length)+' / '+this.rows.length:t(this.rows.length+' 件を表示',this.rows.length+' shown'))+
      (more?action('next','right',t('次へ','Next'),'icon','',start+perPage>=this.rows.length?'disabled':''):'')+'</span>'+
      '<button class="link infer-button" data-action="infer">'+icon('analyze',16)+t('定義を推測','Infer schema')+'</button>';
    if (focus) {
      const wrap=el('table-wrap'), current=wrap.querySelector<HTMLElement>('.active');
      if (current && (current.offsetTop<wrap.scrollTop+36 || current.offsetTop+current.offsetHeight>wrap.scrollTop+wrap.clientHeight))
        wrap.scrollTop=Math.max(0,current.offsetTop-wrap.clientHeight/2);
    }
  }
}
