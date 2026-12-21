// L1 Red Team: Recon and enumeration against a simulated lab host.
// All output below is simulated. Log lines are representative of the format each
// sensor writes, not captures from a real run.
import { tokenize } from '../js/engine.js';

const TARGET = '10.10.10.5';
const ATTACKER = '10.10.20.4';
const WORDLISTS = ['/usr/share/wordlists/dirb/common.txt', '/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt'];

const has = (t, ...flags) => flags.some((f) => t.includes(f));
const arg = (t, flag) => { const i = t.indexOf(flag); return i >= 0 ? t[i + 1] : undefined; };
const positional = (t) => t.slice(1).filter((x) => !x.startsWith('-'));

export default {
  id: 'l1-recon-basics',
  level: 1,
  team: 'red',
  title: 'Recon and enumeration: find the way in',
  intro:
    `You are on an authorised engagement. Attacker box: ${ATTACKER}. Rules of engagement: only 10.10.10.0/24 is in scope. ` +
    'Goal: map the live hosts, identify services, and enumerate the web app. After each correct step you will see what the SOC sees.',
  scope: '10.10.10.0/24',
  scopePrefix: '10.10.10.',
  scopeExplain:
    'Out-of-scope scanning is the fastest way to end an engagement and create a legal problem. Always confirm every target against the signed scope before you touch it.',
  tools: ['nmap', 'ping', 'curl', 'gobuster', 'ffuf'],
  prompt: `zeph@kali:~$ `,
  steps: [
    {
      id: 'host-discovery',
      title: 'Find live hosts',
      objective: 'You only know the subnet. Sweep 10.10.10.0/24 for live hosts without port scanning yet.',
      hint: 'nmap has a "ping scan" mode that skips port scanning: -sn. Target the whole /24.',
      check(t) {
        if (t[0] === 'ping') {
          return { ok: false, why: 'ping tests one host at a time. You do not know which of 254 addresses are alive, so use a tool that sweeps a range.' };
        }
        if (t[0] !== 'nmap') return { ok: false, why: 'This step is about sweeping a range. nmap is the right tool here.' };
        if (!has(t, '-sn', '-sP')) {
          return {
            ok: false,
            why: 'Without -sn nmap also port-scans every live host in the range. That is slower and much louder before you even know what is alive. Discover first, then go deep on specific hosts.',
          };
        }
        const target = positional(t).find((x) => /\//.test(x) || /-\d+$/.test(x));
        if (!target) {
          return { ok: false, why: 'Scan a range, not one IP. Use CIDR notation, e.g. 10.10.10.0/24.' };
        }
        return { ok: true };
      },
      output: () => [
        'Starting Nmap 7.94 ( https://nmap.org )',
        'Nmap scan report for 10.10.10.1',
        'Host is up (0.0021s latency).',
        `Nmap scan report for ${TARGET}`,
        'Host is up (0.0034s latency).',
        'Nmap scan report for 10.10.10.20',
        'Host is up (0.0028s latency).',
        'Nmap done: 256 IP addresses (3 hosts up) scanned in 2.71 seconds',
      ],
      why: 'Host discovery before port scanning keeps your footprint small and your target list honest. Three hosts are up; 10.10.10.5 looks like the interesting one.',
      blue: {
        summary: 'A single source touches every address in a /24 in seconds with ICMP echo plus TCP probes to 80 and 443. That fan-out is the signature.',
        logs: [
          {
            source: 'Zeek conn.log (abridged, TSV fields)',
            lines: [
              `ts=1766331205.114  id.orig_h=${ATTACKER}  id.resp_h=10.10.10.5   proto=icmp  id.orig_p=8  id.resp_p=0   conn_state=OTH`,
              `ts=1766331205.116  id.orig_h=${ATTACKER}  id.resp_h=10.10.10.5   proto=tcp   id.resp_p=443  conn_state=REJ`,
              `ts=1766331205.116  id.orig_h=${ATTACKER}  id.resp_h=10.10.10.5   proto=tcp   id.resp_p=80   conn_state=OTH`,
              `ts=1766331205.118  id.orig_h=${ATTACKER}  id.resp_h=10.10.10.77  proto=icmp  id.orig_p=8  id.resp_p=0   conn_state=S0   # dead host: no reply`,
              '... x254 destinations within ~3 seconds',
            ],
          },
        ],
        detection:
          `Logic: one source, many distinct destination IPs, few bytes each, short window. Zeek's policy/misc/scan.zeek (Scan::Address_Scan notice) and most NDR tools alert on exactly this.\n` +
          `SPL sketch: index=zeek sourcetype=zeek_conn | bin _time span=1m | stats dc(id.resp_h) as hosts by _time, id.orig_h | where hosts > 50`,
        remediation: 'You cannot stop a sweep reaching the wire. Segment networks so hosts are not reachable from arbitrary segments, and alert on the fan-out.',
      },
    },
    {
      id: 'service-enum',
      title: 'Identify services on the target',
      objective: 'Focus on 10.10.10.5. Find which ports are open and the service versions behind them.',
      hint: 'nmap -sV probes open ports to fingerprint the service and version. Add -p to choose ports, e.g. -p 22,80,445.',
      check(t) {
        if (t[0] !== 'nmap') return { ok: false, why: 'Service and version detection is nmap territory for this lab.' };
        if (has(t, '-sn')) return { ok: false, why: 'You already did host discovery. -sn never looks at ports, so it cannot tell you what is running.' };
        if (has(t, '-A')) {
          return { ok: false, why: '-A turns on OS detection, default scripts and traceroute all at once. It works, but you collect noise you cannot justify and light up every IDS rule. Ask only for what you need: -sV.' };
        }
        if (!has(t, '-sV')) {
          return { ok: false, why: 'A port scan alone says "port 80 is open", not what is listening. You need version detection (-sV) to map services to known vulnerabilities.' };
        }
        if (!t.includes(TARGET)) {
          return { ok: false, why: `Target the one host you chose, ${TARGET}. Scanning everything again repeats the noise you avoided in step 1.` };
        }
        return { ok: true };
      },
      output: () => [
        `Nmap scan report for ${TARGET}`,
        'PORT    STATE SERVICE     VERSION',
        '22/tcp  open  ssh         OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 (Ubuntu Linux; protocol 2.0)',
        '80/tcp  open  http        Apache httpd 2.4.41 ((Ubuntu))',
        '445/tcp open  netbios-ssn Samba smbd 4.6.2',
        'Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel',
        'Nmap done: 1 IP address (1 host up) scanned in 11.40 seconds',
      ],
      why: 'Versions turn "open port" into "researchable software". Apache 2.4.41 on Ubuntu is a lead worth pulling on, and port 80 is the cheapest to enumerate quietly.',
      blue: {
        summary: 'A port scan shows as one source opening many short connections to many ports on one host, most of them rejected. -sV then adds protocol-level probes that look nothing like real clients.',
        logs: [
          {
            source: 'Zeek conn.log (abridged)',
            lines: [
              `id.orig_h=${ATTACKER}  id.resp_h=${TARGET}  id.resp_p=22   conn_state=SF   duration=0.4`,
              `id.orig_h=${ATTACKER}  id.resp_h=${TARGET}  id.resp_p=23   conn_state=REJ`,
              `id.orig_h=${ATTACKER}  id.resp_h=${TARGET}  id.resp_p=25   conn_state=REJ`,
              `id.orig_h=${ATTACKER}  id.resp_h=${TARGET}  id.resp_p=80   conn_state=SF   duration=3.1`,
              '... ~1000 destination ports in a few seconds, from one source port range',
            ],
          },
          {
            source: 'Apache access.log (nmap -sV HTTP probes, no User-Agent)',
            lines: [
              `${ATTACKER} - - [21/Dec/2026:15:40:12 +0000] "GET / HTTP/1.0" 200 10918 "-" "-"`,
              `${ATTACKER} - - [21/Dec/2026:15:40:12 +0000] "OPTIONS / HTTP/1.1" 200 183 "-" "-"`,
              `${ATTACKER} - - [21/Dec/2026:15:40:13 +0000] "GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0" 404 437 "-" "-"`,
            ],
          },
        ],
        detection:
          'Logic: high count of distinct dest ports from one source within a short window, with a high share of REJ/S0 states. The odd URL "/nice ports,/Trinity.txt.bak" is a well-known nmap -sV probe and a high-fidelity indicator in web logs.\n' +
          'SPL sketch: index=zeek sourcetype=zeek_conn | bin _time span=1m | stats dc(id.resp_p) as ports by _time, id.orig_h, id.resp_h | where ports > 100',
        remediation: 'Expose only what must be exposed (host firewall default deny). Keep versions patched, and suppress version banners where the service allows it (e.g. ServerTokens Prod), knowing that is obscurity, not a fix.',
      },
    },
    {
      id: 'banner-grab',
      title: 'Grab the web server headers',
      objective: 'Port 80 is open. Fetch only the HTTP response headers from the web server.',
      hint: 'curl -I sends a HEAD request, which returns headers without the body.',
      check(t) {
        if (t[0] !== 'curl') return { ok: false, why: 'Use curl for a quick, low-noise HTTP request.' };
        if (!has(t, '-I', '--head', '-i', '-v')) {
          return { ok: false, why: 'Without -I (or -i/-v) you download the whole page body and cannot see the headers where Server and X-Powered-By leak. -I asks for headers only, which is smaller and quieter.' };
        }
        if (!t.some((x) => x.includes(TARGET))) return { ok: false, why: `Point curl at the target: http://${TARGET}` };
        return { ok: true };
      },
      output: () => [
        'HTTP/1.1 200 OK',
        'Date: Mon, 21 Dec 2026 15:41:07 GMT',
        'Server: Apache/2.4.41 (Ubuntu)',
        'X-Powered-By: PHP/7.4.3',
        'Content-Type: text/html; charset=UTF-8',
      ],
      why: 'The headers confirm Apache 2.4.41 and reveal PHP 7.4.3, so the app is PHP. That guides which paths and file extensions you try next.',
      blue: {
        summary: 'A single HEAD request is almost invisible. The value for a defender is the User-Agent, which most scripted tooling leaves at its default.',
        logs: [
          {
            source: 'Apache access.log',
            lines: [`${ATTACKER} - - [21/Dec/2026:15:41:07 +0000] "HEAD / HTTP/1.1" 200 255 "-" "curl/8.5.0"`],
          },
        ],
        detection:
          'Logic: one HEAD request means nothing alone. Its value is as context: the same source IP and a curl User-Agent immediately after a port scan. Correlate across sources by IP, do not alert on this line by itself.',
        remediation: 'Remove version and framework disclosure (ServerTokens Prod, ServerSignature Off, expose_php = Off).',
      },
    },
    {
      id: 'dir-brute',
      title: 'Enumerate hidden web paths',
      objective: `Brute-force directories on http://${TARGET} using a wordlist.`,
      hint: 'gobuster dir -u http://10.10.10.5 -w /usr/share/wordlists/dirb/common.txt',
      check(t) {
        if (!['gobuster', 'ffuf'].includes(t[0])) return { ok: false, why: 'Use a content-discovery tool: gobuster or ffuf.' };
        if (t[0] === 'gobuster') {
          if (t[1] !== 'dir') return { ok: false, why: 'gobuster needs a mode as its first argument. For directory brute-forcing that is "dir".' };
          if (!has(t, '-u', '--url')) return { ok: false, why: `Missing target. Pass -u http://${TARGET}` };
          if (!t.some((x) => x.includes(TARGET))) return { ok: false, why: `The URL must point at ${TARGET}.` };
        } else {
          if (!has(t, '-u')) return { ok: false, why: `Missing target. Pass -u http://${TARGET}/FUZZ` };
          if (!t.some((x) => x.includes(TARGET))) return { ok: false, why: `The URL must point at ${TARGET}.` };
          if (!t.some((x) => x.includes('FUZZ'))) return { ok: false, why: 'ffuf only substitutes where it sees the FUZZ keyword, so the URL needs it, e.g. http://10.10.10.5/FUZZ' };
        }
        const wl = arg(t, '-w') ?? arg(t, '--wordlist');
        if (!wl) return { ok: false, why: 'A brute-force needs a wordlist: -w /usr/share/wordlists/dirb/common.txt' };
        const path = wl.split(':')[0];
        if (!WORDLISTS.includes(path)) {
          return { ok: false, output: [`Error: unable to open wordlist ${path}: no such file or directory`], why: `That wordlist does not exist on this box. Try one of: ${WORDLISTS.join(', ')}` };
        }
        return { ok: true };
      },
      output: () => [
        '/admin                (Status: 301) [Size: 312] [--> http://10.10.10.5/admin/]',
        '/backup               (Status: 301) [Size: 313] [--> http://10.10.10.5/backup/]',
        '/index.php            (Status: 200) [Size: 10918]',
        '/robots.txt           (Status: 200) [Size: 48]',
        'Finished: 4614 requests, 4 found',
      ],
      why: '/backup is the interesting find: backup directories in the web root are a classic source of source code, configs, and credentials.',
      blue: {
        summary: 'This is the loudest step so far. Thousands of requests in seconds, nearly all 404, from one IP with a tool-default User-Agent.',
        logs: [
          {
            source: 'Apache access.log',
            lines: [
              `${ATTACKER} - - [21/Dec/2026:15:43:02 +0000] "GET /admin HTTP/1.1" 301 312 "-" "gobuster/3.6"`,
              `${ATTACKER} - - [21/Dec/2026:15:43:02 +0000] "GET /0 HTTP/1.1" 404 437 "-" "gobuster/3.6"`,
              `${ATTACKER} - - [21/Dec/2026:15:43:02 +0000] "GET /00 HTTP/1.1" 404 437 "-" "gobuster/3.6"`,
              `${ATTACKER} - - [21/Dec/2026:15:43:03 +0000] "GET /backup HTTP/1.1" 301 313 "-" "gobuster/3.6"`,
              '... ~4,600 requests in a few seconds',
            ],
          },
          {
            source: 'Apache error.log',
            lines: ['[Mon Dec 21 15:43:02.411 2026] [core:info] [client 10.10.20.4:51234] AH00128: File does not exist: /var/www/html/0'],
          },
        ],
        detection:
          'Logic: request count per source per minute, number of distinct URIs, and the 404 ratio. A real user never produces 4,600 distinct 404s in seconds. A User-Agent match on gobuster/ffuf is trivial to evade (-a flag), so use volume and ratio as the primary signal.\n' +
          'SPL: index=web sourcetype=apache:access | bin _time span=1m | stats count, dc(uri_path) as uniq, count(eval(status=404)) as n404 by _time, clientip | where count>300 AND n404/count>0.9',
        remediation: 'Rate-limit per source at the WAF or reverse proxy (e.g. fail2ban on repeated 404s). Rate limiting slows enumeration but does not stop a patient attacker, so the real fix is not exposing things that should not be in the web root.',
      },
    },
    {
      id: 'follow-lead',
      title: 'Inspect the lead',
      objective: 'gobuster found /backup/. Request it and see what is exposed.',
      hint: 'curl http://10.10.10.5/backup/',
      check(t) {
        if (t[0] !== 'curl') return { ok: false, why: 'A single curl request is enough to inspect one path.' };
        if (!t.some((x) => /10\.10\.10\.5\/backup\/?$/.test(x))) {
          return { ok: false, why: `Request the path you discovered: http://${TARGET}/backup/` };
        }
        if (has(t, '-I', '--head')) return { ok: false, why: 'HEAD returns headers only. You want the body to see whether directory listing is on.' };
        return { ok: true };
      },
      output: () => [
        '<html><head><title>Index of /backup</title></head><body>',
        '<h1>Index of /backup</h1>',
        'Name                 Last modified        Size',
        'config.php.old       2026-11-30 09:12     1.2K',
        'db_dump.sql.bak      2026-11-30 09:14     48M',
      ],
      why: 'Directory listing is enabled and exposes a config backup and a database dump. This is the finding: report it, do not download data beyond what the rules of engagement allow.',
      blue: {
        summary: 'One quiet 200 on a sensitive path, from the same IP that just produced thousands of 404s. Correlating the two is what turns a noisy scan into a real detection.',
        logs: [
          {
            source: 'Apache access.log',
            lines: [`${ATTACKER} - - [21/Dec/2026:15:44:20 +0000] "GET /backup/ HTTP/1.1" 200 612 "-" "curl/8.5.0"`],
          },
        ],
        detection:
          'Logic: a 200 on a path in a sensitive list (/backup, /.git, /admin) by a source that earlier generated a 404 storm = escalate. Keep the source IP as a pivot: that is the thread a SOC analyst pulls for the whole timeline.',
        remediation: 'Remove backups from the web root, set Options -Indexes, and restrict /admin by network or authentication. Rotate any credentials that were in config.php.old.',
      },
    },
  ],
  debrief: [
    'Attacker timeline: sweep, port/service scan, header grab, content brute-force, follow-up on one finding.',
    'Defender view: the sweep and 404 storm were each detectable by volume alone. Correlating one source IP across Zeek and web logs rebuilds the whole chain.',
    'Next: think about how you would slow this down to blend in, and what that costs you in time. That trade-off is the core of stealth recon.',
  ],
};
