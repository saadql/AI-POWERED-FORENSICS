const T = '192.168.56.110';
export interface Task { stage: number; title: string; brief: string; expect: string; hint: string; explain: string; out: string; match: RegExp | ((c: string) => boolean) }

export const STAGES = ['Network reconnaissance', 'Service discovery', 'WMI utility', 'Authentication', 'Remote host discovery', 'Completion'];

export const TASKS: Task[] = [
 { stage: 0, title: 'Find your address', brief: 'You are operating from Kali Linux. Identify your network interfaces and local IP address.', expect: 'ip (interface listing)', hint: 'The ip tool, with the short form of "address".', match: /^ip (a|addr|address)$/,
   explain: 'ip a lists local interfaces and their addresses.',
   out: '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n    inet 192.168.56.101/24 brd 192.168.56.255 scope global eth0' },
 { stage: 0, title: 'Check reachability', brief: 'Check whether the Windows target is reachable with four echo requests.', expect: 'ping', hint: `ping -c <count> ${T}`, match: /^ping -c ?4 192\.168\.56\.110$/,
   explain: 'ping checks basic connectivity. A reply does not say which services are running.',
   out: `PING ${T} (${T}) 56(84) bytes of data.\n` + [1,2,3,4].map(i => `64 bytes from ${T}: icmp_seq=${i} ttl=128 time=0.${40+i*3} ms`).join('\n') + '\n4 packets transmitted, 4 received, 0% packet loss' },
 { stage: 1, title: 'Discover services', brief: 'Identify the remote-management services exposed by the target (TCP 135 and 445).', expect: 'nmap port scan', hint: 'Skip host discovery with -Pn and select ports with -p.',
   match: c => { const a = c.split(' '); return a[0] === 'nmap' && a.length === 5 && a.includes('-Pn') && a.includes(T) && /-p (135,445|445,135)( |$)/.test(c); },
   explain: 'Port 135 is Microsoft RPC and 445 is SMB. Both may matter for remote administration, but open ports alone prove neither WMI availability nor a vulnerability.',
   out: `Starting Nmap Scan\n\nNmap scan report for ${T}\n\nPORT    STATE SERVICE\n135/tcp open  msrpc\n445/tcp open  microsoft-ds\n\nScan completed.` },
 { stage: 2, title: 'Identify the WMI tool', brief: 'Display the help of the Impacket utility used for remote Windows management through WMI.', expect: 'Impacket tool help', hint: 'The name is impacket- followed by "wmi" and "exec". Ask for -h.', match: /^impacket-wmiexec (-h|--help)$/,
   explain: 'Impacket is a collection of Python tools for Windows network protocols.',
   out: 'WMIEXEC (simulated help)\nRemote Windows management through WMI.\nRequires valid credentials with administrative rights on the target.\n\nusage: impacket-wmiexec [domain/]username[:password]@target [command]' },
 { stage: 3, title: 'Open the session', brief: `Authorized classroom credentials: domain LAB, username analyst, password LabPassword123!, target ${T}. Build the WMIEXEC command.`, expect: 'impacket-wmiexec with target specification', hint: 'domain/username:password@target', match: c => c === `impacket-wmiexec LAB/analyst:LabPassword123!@${T}`,
   explain: 'The single argument carries domain, user, password and target. No real authentication occurs.',
   out: `[*] Connecting to ${T}\n[*] Authentication successful\n[*] WMI session established` },
 { stage: 4, title: 'Name the host', brief: 'You are in the simulated remote Windows environment. Identify the machine.', expect: 'hostname', hint: 'One word: the name of the host.', match: /^hostname$/i, explain: 'hostname shows the computer name.', out: 'WIN-FORENSIC01' },
 { stage: 4, title: 'Check the account', brief: 'Identify the current account context.', expect: 'whoami', hint: 'Ask "who am I?" as one word.', match: /^whoami$/i, explain: 'whoami shows the domain and user running your commands.', out: 'lab\\analyst' },
 { stage: 4, title: 'Read the network setup', brief: 'Display the network configuration of the Windows machine.', expect: 'Windows IP configuration', hint: 'The Windows cousin of ifconfig.', match: /^ipconfig$/i, explain: 'ipconfig confirms the address and gateway of the host.',
   out: `Windows IP Configuration\n\nEthernet adapter Ethernet:\n\n   IPv4 Address: ${T}\n   Subnet Mask: 255.255.255.0\n   Default Gateway: 192.168.56.1` },
];
