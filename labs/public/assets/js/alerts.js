// To add an alert: exactly one line is `key: true`, and `why` covers all three verdicts.
// IPs are RFC 5737 / RFC 1918, hosts and users are invented.
export const VERDICTS = { tp: 'true positive', btp: 'benign true positive', fp: 'false positive' };

export const ALERTS = [
  {
    id: 'office-powershell', title: 'Encoded PowerShell execution', source: 'Sysmon Event ID 1', attack: 'T1059.001, T1566.001', verdict: 'tp',
    lines: [
      { k: 'Image', v: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', note: 'PowerShell runs all day on most networks. The binary alone decides nothing.' },
      { k: 'CommandLine', v: 'powershell -nop -w hidden -enc SQBFAFgA...[truncated]', note: 'Suspicious, and it decodes to IEX, but management tools also use -enc. You need to know who launched it.' },
      { k: 'ParentImage', v: 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE', key: true, note: 'Word has almost no legitimate reason to start a hidden, encoded PowerShell. The parent process decides this one.' },
      { k: 'User', v: 'CORP\\a.mehta (Finance)', note: 'Useful for scoping and containment, but it does not tell you whether this is malicious.' },
    ],
    why: {
      tp: 'A document spawned a hidden, encoded PowerShell in a finance user session: the classic macro delivery chain. Escalate, isolate the host, then find the document and who else received it.',
      btp: 'Who would have authorised this? There is no change ticket and no management tool, just Word launching a hidden shell.',
      fp: 'The rule claims encoded PowerShell ran, and it did. Look at which process started it.',
    },
  },
  {
    id: 'sccm-powershell', title: 'Encoded PowerShell execution', source: 'Sysmon Event ID 1', attack: 'T1059.001', verdict: 'btp',
    lines: [
      { k: 'CommandLine', v: 'powershell -NoProfile -enc RwBlAHQALQ...[truncated]', note: 'The same trigger as the previous alert. Identical command style, so look for what is different.' },
      { k: 'ParentImage', v: 'C:\\Windows\\CCM\\CcmExec.exe (signed, Microsoft)', note: 'The SCCM client. A strong sign, but attackers with SCCM access deploy through it too. Something must confirm this job was expected.' },
      { k: 'User', v: 'NT AUTHORITY\\SYSTEM', note: 'Normal for SCCM, and equally normal for an attacker after privilege escalation.' },
      { k: 'Change record', v: 'CHG-20418: inventory script, same script hash, 412 hosts, window 02:00 to 04:00, alert at 02:14', key: true, note: 'Matching hash, scope and time window. This is what turns "probably fine" into "authorised".' },
    ],
    why: {
      tp: 'The behaviour is the same, but the hash, scope and time window all match an approved change. Escalating this costs the L2 team time.',
      btp: 'Encoded PowerShell really did run, and it was approved. Close it. If you add an exception, scope it to this parent and script hash, never to all encoded PowerShell.',
      fp: 'Close, but the rule was right: encoded PowerShell did run. It is the authorisation that makes it benign, not a rule error. The difference matters because the rule logic does not need fixing.',
    },
  },
  {
    id: 'rdp-bruteforce', title: 'Multiple failed logons', source: 'Windows Security 4625 / 4624', attack: 'T1110.001, T1078', verdict: 'tp',
    lines: [
      { k: '4625 count', v: '143 failures in 6 minutes, account "svc_backup"', note: 'Volume tells you to look. Broken scripts also produce volume.' },
      { k: '4625 SubStatus', v: '0xC000006A', note: 'The user exists but the password is wrong. It fits guessing, and also a mistyped stored password.' },
      { k: 'Source address', v: '198.51.100.23 (external, first seen today)', note: 'External and new is bad, but internet-facing hosts get failed logons constantly. Did any of it work?' },
      { k: '4624', v: 'Success for "svc_backup" from 198.51.100.23, LogonType 10, 40 seconds after the last failure', key: true, note: 'Success after the failures, same source, over RDP. This changes the alert from noise to an intrusion.' },
    ],
    why: {
      tp: 'The guessing worked. A service account now has an interactive RDP session from an external address. Escalate as a compromise, not as a brute force attempt: disable the account, isolate the host, review everything after the 4624.',
      btp: 'No one authorises an unknown external address to guess a service account password and then open an RDP session.',
      fp: 'The failures are real, and one line shows that they ended in something worse.',
    },
  },
  {
    id: 'stale-service', title: 'Brute force attack detected', source: 'Windows Security 4625', attack: 'rule maps to T1110', verdict: 'fp',
    lines: [
      { k: '4625 count', v: '60 failures in 5 hours, account "svc_report"', note: 'This is what tripped the threshold. One every five minutes is very slow for guessing, but slow attacks exist.' },
      { k: 'Computer', v: 'APP-07 (internal), only host affected', note: 'Internal does not mean safe. Lateral movement is internal too.' },
      { k: '4625 detail', v: 'LogonType 5, SubStatus 0xC0000071, exactly every 300 s', key: true, note: 'Logon type 5 is a service starting, 0xC0000071 means the password has expired, and the interval is a restart timer. Nobody is guessing.' },
      { k: '4624', v: 'No successful logon for this account today', note: 'Good to check, but the absence of a success only means that an attack has not worked yet.' },
    ],
    why: {
      tp: 'There is no attacker here. Decode the logon type and the sub status before deciding.',
      btp: 'Close, but the rule claims a brute force attack, and no one tried any passwords. The activity it describes never happened, so it is a rule problem.',
      fp: 'A service with an expired password, retrying on a timer. Close it, tell the application owner, and tune the rule to exclude logon type 5 with 0xC0000071.',
    },
  },
  {
    id: 'waf-apostrophe', title: 'SQL injection attempt', source: 'WAF', attack: 'rule maps to T1190', verdict: 'fp',
    lines: [
      { k: 'Request', v: "GET /search?q=o%27brien (decoded: o'brien)", key: true, note: 'One apostrophe inside a surname. No keyword, no comment, no attempt to close or extend a query.' },
      { k: 'Matched rule', v: "single quote in query parameter", note: 'This explains why it fired, and hints that the rule is weak. The request itself shows whether it was right.' },
      { k: 'Response', v: '200, 14 KB, normal search page', note: 'A 200 does not clear a request. Successful injections return 200 as well.' },
      { k: 'Client', v: 'Logged-in customer, 11 pages viewed, normal browser', note: 'Reassuring context, but accounts are stolen and user agents are trivial to fake.' },
    ],
    why: {
      tp: 'Decode the parameter and read it. What would this payload do to a query?',
      btp: 'Close, but nobody attempted SQL injection here, authorised or not. The rule described something that did not happen.',
      fp: 'A customer searched for a surname. Tune the rule so that a lone quote needs SQL syntax next to it. Also check that the search handles the quote safely, because the SQLi lab shows what happens when it does not.',
    },
  },
  {
    id: 'lsass-access', title: 'LSASS process access', source: 'Sysmon Event ID 10', attack: 'T1003.001', verdict: 'tp',
    lines: [
      { k: 'TargetImage', v: 'C:\\Windows\\System32\\lsass.exe', note: 'LSASS holds credentials, so it is a target. Antivirus and EDR open it legitimately all day.' },
      { k: 'GrantedAccess', v: '0x1010', note: 'Includes PROCESS_VM_READ (0x0010), so memory can be read. Common in credential dumping, and some legitimate tools request it too.' },
      { k: 'SourceImage', v: 'C:\\Users\\Public\\dbgsvc.exe (unsigned, first seen 3 minutes ago)', key: true, note: 'An unsigned, brand new binary in a world-writable folder is reading LSASS. Security products are signed and do not run from there.' },
      { k: 'Host', v: 'HR-LT-12, user is a local administrator', note: 'Explains how it was possible, and raises the impact. It does not show intent.' },
    ],
    why: {
      tp: 'Treat it as credential dumping. Escalate at once, isolate the host, and assume that every account logged on there is compromised until it has been reset.',
      btp: 'An authorised tool would be signed, installed in a proper path and known to your team. Check where this one runs from.',
      fp: 'The access did happen, with memory read rights. The question is which process asked for it.',
    },
  },
];

export function grade(alert, verdict, line) {
  const okVerdict = alert.verdict === verdict;
  const okLine = Boolean(alert.lines[line].key);
  return { solved: okVerdict && okLine, okVerdict, okLine };
}
