export const FILE = 'LM_WMI_4624_4688_TargetHost.evtx';
export const PAGE = `https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES/blob/master/Lateral%20Movement/${FILE}`;
const RAW = `https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/Lateral%20Movement/${FILE}`;
export const SHA256 = '3ff3fcdb55c08ec0eaa39b25c1e02a205314f367bcedc662586bd063185ca41d';

export async function download() {
  const res = await fetch(RAW);
  if (!res.ok) throw new Error(`GitHub returned HTTP ${res.status}`);
  const data = await res.arrayBuffer();
  const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', data))].map(b => b.toString(16).padStart(2, '0')).join('');
  if (hash !== SHA256) throw new Error(`Hash mismatch, file not saved. Received ${hash}`);
  const url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }));
  Object.assign(document.createElement('a'), { href: url, download: FILE }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return { hash, size: data.byteLength };
}
