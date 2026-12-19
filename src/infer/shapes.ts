import { UNIVERSAL } from '../types.js';
import type { TlvNode } from '../tlv/reader.js';

export interface Shape {
  tag: number;
  key: string;
  children: Shape[];
}
export function shapeOf(root: TlvNode): Shape | undefined {
  let left = 256;
  function visit(n: TlvNode, depth: number): Shape | undefined {
    if (--left < 0 || depth > 16 || n.children.length > 64 || n.tagClass !== 'universal') return;
    if (!UNIVERSAL[n.tagNumber] || [8,9,11,14,29].includes(n.tagNumber)) return;
    if (n.constructed !== (n.tagNumber === 16 || n.tagNumber === 17)) return;
    const children: Shape[] = [];
    for (const child of n.children) {
      const shape = visit(child,depth+1);
      if (!shape) return;
      children.push(shape);
    }
    return {tag:n.tagNumber, key:n.tagNumber + (children.length ? '(' + children.map(c=>c.key).join(',') + ')' : ''), children};
  }
  return visit(root,1);
}

function homogeneous(shape: Shape) {
  return shape.children.length >= 2 && shape.children.every(c=>c.key === shape.children[0].key);
}
export type Variation =
  | { kind:'fixed' | 'repeated' }
  | { kind:'optional' | 'choice'; index:number };
export function variation(a: Shape, b: Shape): Variation | undefined {
  if (a.tag !== b.tag) return;
  if (a.key === b.key) return {kind:'fixed'};
  if (homogeneous(a) && homogeneous(b) && a.children[0].key === b.children[0].key) return {kind:'repeated'};
  const [long,short] = a.children.length >= b.children.length ? [a.children,b.children] : [b.children,a.children];
  if (long.length > short.length+1 || short.length < 2) return;
  let i = 0;
  while (i < short.length && long[i].key === short[i].key) i++;
  if (long.length === short.length+1 && short.slice(i).every((c,j)=>c.key === long[i+j+1].key))
    return {kind:'optional',index:i};
  if (long.length === short.length && long[i].tag !== short[i].tag &&
      short.slice(i+1).every((c,j)=>c.key === long[i+j+1].key)) return {kind:'choice',index:i};
}

function fixed(shape: Shape, depth: number): string {
  if (shape.tag !== 16 && shape.tag !== 17) return UNIVERSAL[shape.tag];
  return render(shape,undefined,{kind:'fixed'},depth);
}
function render(a: Shape, b: Shape | undefined, edit: Variation, depth: number): string {
  const type = UNIVERSAL[a.tag];
  const indent = '  '.repeat(depth);
  if (edit.kind === 'repeated') return type + ' OF ' + fixed(a.children[0],depth);
  const fields = a.children.map((child,i)=>{
    let declaration = fixed(child,depth+1);
    if (edit.kind === 'optional' && edit.index === i) declaration += ' OPTIONAL';
    if (edit.kind === 'choice' && edit.index === i && b)
      declaration = 'CHOICE { alternative1 ' + declaration + ', alternative2 ' + fixed(b.children[i],depth+1) + ' }';
    return indent + '  field' + (i+1) + ' ' + declaration;
  });
  return type + ' {\n' + fields.join(',\n') + '\n' + indent + '}';
}

export function hypothesize(samples: Shape[]) {
  const [a,b] = [...new Map(samples.map(s=>[s.key,s])).values()].sort((x,y)=>y.children.length-x.children.length);
  const edit = b ? variation(a,b) : {kind:'fixed'} as const;
  if (!edit) return;
  return { kind:edit.kind, body:render(a,b,edit,1) };
}
