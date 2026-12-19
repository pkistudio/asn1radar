export function examples() {
  return Array.from({length:12},(_,i)=>Buffer.from(
    [48,6+(i%2)*3,2,1,i+1,4,1,65+i%2,...(i%2 ? [1,1,255] : [])]));
}
