import type { Task } from './scenario';
export function run(input: string, task: Task, windows: boolean): { ok: boolean; out: string } {
  const c = input.trim().replace(/\s+/g, ' ');
  const ok = typeof task.match === 'function' ? task.match(c) : task.match.test(c);
  if (ok) return { ok, out: task.out };
  const name = c.split(' ')[0];
  if (/^(ip|ping|nmap|impacket-wmiexec|hostname|whoami|ipconfig)$/i.test(name))
    return { ok, out: `${name}: not the expected command or arguments for this task` };
  return { ok, out: windows ? `'${name}' is not recognized as an internal or external command.` : `bash: ${name}: command not found` };
}
