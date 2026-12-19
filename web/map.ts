import type { Finding } from '../src/index.js';
import { action, el, esc, icon, kind, offset, origin, signedData, t, typeName } from './ui.js';
import type { Kind } from './ui.js';

const colors: Record<Kind,string> = {
  certificate:'#34e4c4', key:'#55b6ff', request:'#b79aff', content:'#ffbb5c',
  structure:'#aab8ca', algorithm:'#7bdae9', schema:'#77dc97',
};
const shortName = (f: Finding) => kind(f)==='key' ? 'SPKI' : kind(f)==='request' ? 'CSR' : typeName(f);
const span = (f: Finding) => Number(f.end-f.start);

export function mapShell() {
  return '<div class="map-canvas" id="map" role="group" aria-label="'+t('バイトマップ','Byte map')+'">'+
    '<canvas id="signal"></canvas><div id="ranges"></div><div id="axis"></div>'+
    '<div id="locator" hidden><span></span></div><div class="drag-range" id="drag-range" hidden></div></div>';
}
export function zoomTools() {
  return '<div class="zoom">'+action('zoom-out','minus',t('縮小','Zoom out'))+
    '<span id="zoom-value">1×</span>'+action('zoom-in','plus',t('拡大','Zoom in'))+
    '<i></i>'+action('fit','fit',t('全体表示','Fit to view'))+'</div>';
}

/** The map shows actual byte values at regularly spaced offsets in the visible range. */
export class ByteMap {
  private first=0;
  private last=0;
  private top: Finding[] = [];
  private selected?: Finding;
  private data = new Uint8Array(0) as Uint8Array;
  private blob = new Blob();
  private hex = true;
  private startX?: number;
  private paintId = 0;
  private readonly element = el('map');
  private readonly observer = new ResizeObserver(()=>this.paint());
  constructor(private select: (id: string)=>void) {
    this.observer.observe(this.element);
    this.element.addEventListener('pointermove', e=>this.move(e));
    this.element.addEventListener('pointerdown', e=>{
      if (e.button || !this.last || (e.target as Element).closest('button')) return;
      this.startX = this.x(e);
      this.element.setPointerCapture(e.pointerId);
    });
    this.element.addEventListener('pointerup', e=>{
      if (this.startX===undefined) return;
      const x=this.x(e), start=this.startX;
      this.hide();
      if (Math.abs(x-start)>8) {
        const a=this.position(Math.min(x,start)), b=this.position(Math.max(x,start));
        this.range(a,Math.max(2,b-a));
      } else {
        const pos=this.position(x);
        const match=this.top.find(f=>Number(f.start)<=pos && pos<Number(f.end));
        if (match) this.select(match.id);
      }
    });
    this.element.addEventListener('pointercancel',()=>this.hide());
    this.element.addEventListener('pointerleave',()=>{ if (this.startX===undefined) this.hide(); });
    this.element.addEventListener('dblclick',()=>this.fit());
  }
  dispose() { this.observer.disconnect(); this.paintId++; }
  update(blob: Blob, samples: Uint8Array, roots: Finding[], active: Finding|undefined, hex: boolean) {
    if (this.blob!==blob) { this.first=0; this.last=blob.size; this.blob=blob; }
    this.top=roots;
    this.selected=active;
    this.hex=hex;
    this.data=samples;
    if (active && (Number(active.start)>=this.last || Number(active.end)<=this.first)) {
      this.first=0; this.last=blob.size;
    }
    this.paint();
  }
  private x(e: PointerEvent) {
    const bounds = this.element.getBoundingClientRect();
    return Math.min(bounds.width, Math.max(0,e.clientX-bounds.left));
  }
  private position(x: number) {
    return Math.min(this.last - 1,this.first + Math.floor(x / this.element.clientWidth * (this.last-this.first)));
  }
  private move(e: PointerEvent) {
    if (!this.last) return;
    const x=this.x(e);
    const pointer=el('locator'), box=pointer.firstElementChild as HTMLElement;
    pointer.hidden=false;
    pointer.style.left=x+'px';
    box.style.transform = x>this.element.clientWidth-108 ? 'translateX(-105%)':'translateX(6px)';
    box.textContent=offset(this.position(x),this.hex);
    if (this.startX!==undefined) {
      const range = el('drag-range');
      range.hidden=false;
      range.style.left=Math.min(x,this.startX)+'px';
      range.style.width=Math.abs(x-this.startX)+'px';
    }
  }
  private hide() {
    el('drag-range').hidden=true;
    el('locator').hidden=true;
    this.startX=undefined;
  }
  private range(start: number, length: number) {
    length = Math.min(this.blob.size,Math.max(2,Math.round(length)));
    this.first=Math.min(this.blob.size-length,Math.max(0,Math.round(start)));
    this.last=this.first+length;
    this.paint();
  }
  zoom(factor: number) {
    const len=(this.last-this.first)/factor;
    let center=(this.first+this.last)/2;
    if (this.selected) {
      const selectedCenter=Number(this.selected.start+this.selected.end)/2;
      if (this.first<=selectedCenter && selectedCenter<this.last) center=selectedCenter;
    }
    this.range(center-len/2,len);
  }
  fit() { this.range(0,this.blob.size); }
  focus(f: Finding) { this.range(Number(f.start)-span(f)*0.15,span(f)*1.3); }

  private paint() {
    const width=this.element.clientWidth, length=this.last-this.first, size=this.blob.size;
    if (!width) return;
    const canvas=el<HTMLCanvasElement>('signal');
    const dpr=Math.min(window.devicePixelRatio || 1,3);
    const height=this.element.clientHeight-24;
    canvas.width=Math.round(width*dpr);
    canvas.height=Math.round(height*dpr);
    const c=canvas.getContext('2d')!;
    c.scale(dpr,dpr);
    const ratio=length ? size/length : 1;
    el('zoom-value').textContent=+(ratio.toFixed(1))+'×';
    for (const id of ['zoom-in','zoom-out','fit']) {
      const button=document.querySelector<HTMLButtonElement>('[data-action="'+id+'"]')!;
      button.disabled=id==='zoom-in'?length<=2:length===size;
    }
    const revision=++this.paintId;
    el('ranges').replaceChildren();
    el('axis').replaceChildren();
    if (!length) return;
    const digits=Math.max(4,this.last.toString(16).length);
    const steps=Math.min(width<550?3:width<900?5:8,length);
    const y0=28, floor=height-5, amp=floor-y0-4;
    let axis='';
    for (let i=0;i<=steps;i++) {
      const x=Math.round(i*width/steps);
      c.fillStyle='#314259';
      c.fillRect(x,y0,1,height-y0);
      const label=offset(this.first+Math.round(length*i/steps),this.hex,digits);
      axis+='<span style="left:'+i*100/steps+'%">'+label+'</span>';
    }
    el('axis').innerHTML=axis;
    for (let i=0;i<4;i++) {
      c.fillStyle=i===3?'#50617a':'#253850';
      c.fillRect(0,Math.round(y0+(floor-y0)*i/3),width,1);
    }
    const px = (n: bigint) => Number(n-BigInt(this.first))*width/length;
    const crop = (n: bigint) => Math.max(0,Math.min(width,px(n)));
    const ranges = this.top.filter(f=>px(f.end)>0 && px(f.start)<width);
    const selected=this.selected;
    if (selected && !ranges.includes(selected) && px(selected.end)>0 && px(selected.start)<width) ranges.push(selected);
    const colorsAt = new Array<string>(width).fill('#536b86');
    const sorted=ranges.sort((a,b)=>span(b)-span(a));
    if (selected && sorted.includes(selected)) sorted.push(...sorted.splice(sorted.indexOf(selected),1));
    for (const f of sorted) {
      const x=crop(f.start), right=crop(f.end), color=colors[kind(f)], w=Math.max(2,right-x);
      colorsAt.fill(color,Math.floor(x),Math.ceil(x+w));
      c.fillStyle=color+(f===selected?'23':'0c');
      c.fillRect(x,y0,w,floor-y0);
      c.fillStyle=color+'aa';
      c.fillRect(x,floor,w,2);
      if (f===selected) {
        c.strokeStyle=color;
        c.lineWidth=1;
        c.strokeRect(Math.floor(x)+0.5,y0+0.5,Math.max(2,Math.floor(w)-1),floor-y0);
      }
    }
    const plot = (data: Uint8Array, origin: number, extent: number) => {
      if (revision!==this.paintId || !data.length) return;
      const bars = Math.max(1,Math.min(length,Math.floor(width/2.8)));
      const step=width/bars;
      for(let i=0;i<bars;i++) {
        const x=Math.floor(i*step);
        const pos=this.first+Math.floor(i*length/bars);
        const octet=data[Math.min(data.length-1,Math.floor((pos-origin)*data.length/extent))];
        const h=Math.max(2,Math.round(amp*octet/255));
        c.fillStyle=colorsAt[x];
        c.fillRect(x,floor-h,Math.max(1,Math.floor((i+1)*step)-x-1),h);
      }
    };
    if (this.data.length<size && length<=65536) {
      const start=this.first;
      void this.blob.slice(start,this.last).arrayBuffer().then(b=>plot(new Uint8Array(b),start,length)).catch(()=>{});
    } else plot(this.data,0,size);
    const occupied: [number,number][]=[];
    const labels: string[]=[];
    c.font='600 '+(width<400?10:12)+'px Radar, sans-serif';
    for (const f of sorted.reverse()) {
      const important=f===selected;
      if ((!f.candidates.length || kind(f)==='algorithm') && !important && sorted.some(g=>g.candidates.length)) continue;
      if (labels.length>=12) break;
      const label=signedData(f) ? 'CMS signedData' : width<540 && kind(f)==='content' ? 'CMS' :
        width<320 && kind(f)==='certificate' ? 'Cert' : shortName(f).slice(0,32);
      const labelWidth=c.measureText(label).width+16;
      const anchor=Math.max(0,Math.min(width-labelWidth,crop(f.start)));
      if (occupied.some(([start,end])=>anchor<end+6 && anchor+labelWidth+6>start)) continue;
      occupied.push([anchor,anchor+labelWidth]);
      const title=(f.decoded?origin(f)+' · ':'')+typeName(f)+' ['+f.start+', '+f.end+')';
      labels.push('<button class="range-label" data-hit="'+f.id+'" title="'+esc(title)+'" style="left:'+anchor+'px;color:'+colors[kind(f)]+'"><i></i>'+esc(label)+'</button>');
    }
    el('ranges').innerHTML=labels.join('');
  }
}
