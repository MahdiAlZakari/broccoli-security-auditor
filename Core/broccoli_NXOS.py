#!/usr/bin/env python3
"""
[*] BROCCOLI - NXOS Security Auditor
All 35 rules + Working patterns + Excel output
"""
import re, sys
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass
from typing import List, Dict, Tuple

try:
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
except ImportError:
    print("[X] pip install openpyxl")
    sys.exit(1)

@dataclass
class Block:
    kind: str
    name: str
    lines: List[Tuple[int, str]]

def parse_config(cfg_text: str) -> Dict[str, List[Block]]:
    """Parse config - handles indentation properly"""
    lines = cfg_text.splitlines()
    blocks = {
        'global': [],
        'interface': [],
        'router_bgp': [],
        'router_ospf': [],
        'router_eigrp': [],
        'router_isis': [],
        'line': [],
        'control_plane': []
    }
    global_lines, current, current_lines = [], None, []

    for num, line in enumerate(lines, 1):
        if not line.strip():
            continue

        is_indented = line.startswith(' ') or line.startswith('\t')

        if current and not is_indented and not line.startswith('!'):
            if not any(line.startswith(x) for x in [
                'interface ', 'router bgp', 'router ospf',
                'router eigrp', 'router isis', 'line ', 'control-plane'
            ]):
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
                current, current_lines = None, []

        if line.startswith('interface '):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
            current = ('interface', line.split()[1] if len(line.split()) > 1 else "unknown")
            current_lines = [(num, line)]

        elif line.startswith('router bgp'):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
            current = ('router_bgp', line.split()[2] if len(line.split()) > 2 else "unknown")
            current_lines = [(num, line)]

        elif line.startswith('router ospf'):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
            current = ('router_ospf', line.split()[2] if len(line.split()) > 2 else "unknown")
            current_lines = [(num, line)]

        elif line.startswith('router eigrp'):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
            current = ('router_eigrp', line.split()[2] if len(line.split()) > 2 else "unknown")
            current_lines = [(num, line)]

        elif line.startswith('router isis'):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
            tag = line.split()[2] if len(line.split()) > 2 else "unknown"
            current = ('router_isis', tag)
            current_lines = [(num, line)]

        elif line.startswith('line '):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
            current = ('line', ' '.join(line.split()[1:]))
            current_lines = [(num, line)]

        elif line.startswith('control-plane'):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
            current = ('control_plane', 'control_plane')
            current_lines = [(num, line)]

        elif line.startswith('!'):
            if current:
                blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
                current, current_lines = None, []

        else:
            if current:
                current_lines.append((num, line))
            else:
                global_lines.append((num, line))

    if current:
        blocks[current[0]].append(Block(current[0], current[1], current_lines[:]))
    if global_lines:
        blocks['global'].append(Block('global', 'global', global_lines))
    return blocks

@dataclass
class RuleResult:
    rule_id: str
    description: str
    weight: str
    status: str
    score: int
    note: str
    evidence: List[str]
    line_numbers: List[int]
    blocks: List[str]
    recommendation: str

def grep(blocks, pattern):
    results = []
    rx = re.compile(pattern, re.IGNORECASE)
    for block in blocks:
        for ln, txt in block.lines:
            if rx.search(txt):
                results.append((ln, txt.strip(), f"{block.kind}:{block.name}"))
    return results

def make_result(rid, desc, weight, status, note, evidence, rec=""):
    points = {'Critical': 3, 'Major': 2, 'Minor': 1}
    score = points.get(weight, 0) if status == 'Yes' else 0
    line_nums = sorted(set(ln for ln, _, _ in evidence))
    blocks = sorted(set(blk for _, _, blk in evidence))
    ev_text = [f"L{ln}: {txt}" for ln, txt, _ in evidence[:50]]
    detail = f" Investigated {len(line_nums)} matching line(s) across {len(blocks)} block(s)." if evidence else " Investigated 0 matching line(s) across 0 block(s)."
    if 'Investigated ' not in note:
        note = f"{note.rstrip('.')}.{detail}" if note else detail.strip()
    return RuleResult(rid, desc, weight, status, score, note, ev_text, line_nums, blocks, rec)

def unique_evidence(items):
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out

def non_negated(items):
    return [x for x in items if not x[1].strip().lower().startswith('no ')]

# ALL 35 RULES
def r01(b):
    g = b.get('global', [])
    users = grep(g, r'username')
    if not users:
        return make_result('R01', 'For non-reversable password (local accounts) use Types 8 or 9 pw hashing', 'Critical', 'No', 'No users', [])
    
    # MUST NOT SEE: Check for default usernames first
    default_users = grep(g, r'username\s+(admin|root|cisco)\b')
    if default_users:
        return make_result('R01', 'For non-reversable password (local accounts) use Types 8 or 9 pw hashing', 'Critical', 'No', 'Default usernames found (admin/root/cisco)', default_users)
    
    pws = grep(g, r'username.*\b(password|secret)\s+\d+')
    if not pws:
        return make_result('R01', 'For non-reversable password (local accounts) use Types 8 or 9 pw hashing', 'Critical', 'No', 'No passwords', users[:10])
    
    # MUST NOT SEE: Check for weak encryption (0,5,6,7)
    bad = [x for x in pws if not re.search(r'\b(password|secret)\s+[89]', x[1])]
    if bad:
        return make_result('R01', 'For non-reversable password (local accounts) use Types 8 or 9 pw hashing', 'Critical', 'No', f'{len(bad)} weak encryption (not 8/9)', bad)
    
    # MUST SEE: All passwords use strong encryption
    return make_result('R01', 'For non-reversable password (local accounts) use Types 8 or 9 pw hashing', 'Critical', 'Yes', f'{len(pws)} using 8/9', pws)

def r02(b):
    g = b.get('global', [])
    keys = grep(g, r'(tacacs-server|radius-server).*key')
    if not keys:
        return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'Not Applicable', 'No keys', [])
    
    # MUST NOT SEE: Check for weak encryption (0, 7) first
    weak = [x for x in keys if re.search(r'key\s+[07]\s+', x[1])]
    if weak:
        return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'No', f'{len(weak)} weak encryption (type 0/7)', weak)
    
    # Check for non-type-6
    bad = [x for x in keys if not re.search(r'key\s+6', x[1])]
    if bad:
        return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'No', f'{len(bad)} not type 6', bad)
    
    return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'Yes', f'{len(keys)} type 6', keys)

def r03(b):
    g = b.get('global', [])
    disabled = grep(g, r'no\s+password\s+strength-check')
    if disabled:
        return make_result('R03', 'Use password strength checking (on by default)', 'Minor', 'No', 'Disabled', disabled)
    return make_result('R03', 'Use password strength checking (on by default)', 'Minor', 'Yes', 'Enabled', [])

def r04(b):
    lines = b.get('line', [])
    if not lines:
        return make_result('R04', 'Set VTY and Console EXEC timeout', 'Critical', 'No', 'No line config', [])
    disabled = grep(lines, r'exec-timeout\s+0')
    if disabled:
        return make_result('R04', 'Set VTY and Console EXEC timeout', 'Critical', 'No', 'Timeout disabled', disabled)
    configured = grep(lines, r'exec-timeout\s+[1-9]')
    if configured:
        return make_result('R04', 'Set VTY and Console EXEC timeout', 'Critical', 'Yes', 'Timeout set', configured)
    return make_result('R04', 'Set VTY and Console EXEC timeout', 'Critical', 'No', 'No timeout', [])

def r05(b):
    """R05: Secure Protocols"""
    desc = 'Enable SSH, SCP/SFTP (Where applicable), or HTTPS (Where applicable) protocols (Disable unencrypted protocols Telnet/FTP/HTTP)'
    g = b.get('global', [])
    lines = b.get('line', [])

    insecure = []

    telnet = non_negated(grep(g, r'\bfeature\s+telnet\b'))
    telnet_transport = grep(lines, r'\btransport\s+input\s+.*\btelnet\b')
    telnet_transport += grep(lines, r'\btransport\s+input\s+all\b')
    insecure += unique_evidence(telnet + telnet_transport)

    ftp = non_negated(grep(g, r'\bfeature\s+ftp-server\b'))
    insecure += ftp

    http_plain = non_negated(grep(g, r'^\s*http\s+server\b(?!\s+ssl)'))
    insecure += http_plain

    insecure = unique_evidence(insecure)
    if insecure:
        return make_result('R05', desc, 'Critical', 'No', 'One or more insecure management protocols are enabled or usable in the configuration', insecure)

    secure = []
    ssh_feature = non_negated(grep(g, r'\bfeature\s+ssh\b'))
    ssh_transport = non_negated(grep(lines, r'\btransport\s+input\s+ssh\b'))
    if ssh_feature:
        secure += ssh_feature
    if ssh_transport:
        secure += ssh_transport

    scp = non_negated(grep(g, r'\bfeature\s+scp-server\b'))
    https = non_negated(grep(g, r'^\s*http\s+server\s+ssl\b'))
    secure += scp + https
    secure = unique_evidence(secure)

    if secure:
        note_parts = []
        if ssh_feature:
            note_parts.append('SSH feature is enabled')
        if ssh_transport:
            note_parts.append('VTY input is restricted to SSH in reviewed line contexts')
        if scp:
            note_parts.append('SCP server is enabled')
        if https:
            note_parts.append('HTTPS is enabled without plaintext HTTP server evidence')
        return make_result('R05', desc, 'Critical', 'Yes', '; '.join(note_parts), secure)

    return make_result('R05', desc, 'Critical', 'No', 'No secure management protocol configuration was validated', [])

def r06(b):
    """R06: Control Plane Policing"""
    desc = 'Enable Control Plane Policing (CoPP)'

    g = b.get('global', [])
    cp = b.get('control_plane', [])

    # NX-OS CoPP can appear either as a global profile
    # or as a service-policy under control-plane
    copp_profile = grep(g, r'^\s*copp\s+profile\s+\S+\b')

    service_policy = []
    service_policy += grep(cp, r'^\s*service-policy\s+input\s+\S+\b')
    service_policy += grep(cp, r'^\s*service-policy\s+\S+\b')

    evidence = unique_evidence(copp_profile + service_policy)

    if evidence:
        note_parts = []
        if copp_profile:
            note_parts.append(f'CoPP profile is configured globally ({len(copp_profile)} line(s))')
        if service_policy:
            note_parts.append(f'control-plane service-policy is applied ({len(service_policy)} line(s))')
        return make_result(
            'R06',
            desc,
            'Critical',
            'Yes',
            '; '.join(note_parts),
            evidence
        )

    control_plane_only = grep(cp, r'^\s*control-plane\b')
    if control_plane_only:
        return make_result(
            'R06',
            desc,
            'Critical',
            'No',
            'A control-plane stanza was found, but no CoPP service-policy or CoPP profile was validated',
            control_plane_only
        )

    return make_result(
        'R06',
        desc,
        'Critical',
        'No',
        'No CoPP profile or control-plane service-policy was found in the configuration',
        []
    )

def r07(b):
    """R07: Remote AAA (detects aaa group server tacacs+/radius)"""
    g = b.get('global', [])
    remote = []
    
    # Pattern 1: aaa authentication with group tacacs/radius
    remote += grep(g, r'aaa\s+authentication\s+login.*group\s+(tacacs|radius)')
    
    # Pattern 2: aaa group server tacacs+ 
    remote += grep(g, r'aaa\s+group\s+server\s+tacacs\+')
    
    # Pattern 3: aaa group server radius 
    remote += grep(g, r'aaa\s+group\s+server\s+radius')
    
    # Pattern 4: tacacs+ server host
    remote += grep(g, r'tacacs-server\s+host')
    
    # Pattern 5: radius-server host
    remote += grep(g, r'radius-server\s+host')
    
    # Remove duplicates
    remote = list(set(remote))
    
    if remote:
        return make_result('R07', 'Deploy remote AAA server (TACACS and/or Radius)', 'Critical', 'Yes', f'Remote AAA ({len(remote)} configs)', remote)
    return make_result('R07', 'Deploy remote AAA server (TACACS and/or Radius)', 'Critical', 'No', 'No remote AAA', [])

def r08(b):
    g = b.get('global', [])
    
    # MUST NOT SEE: Check for SNMPv2c/v1 communities first
    comm = grep(g, r'snmp-server\s+community')
    if comm:
        return make_result('R08', 'Use SNMPv3, avoid using SNMPv2c or SNMPv1', 'Critical', 'No', 'SNMPv2c/v1 communities found', comm)
    
    # MUST SEE: Check for SNMPv3 (users and groups)
    v3_users = grep(g, r'snmp-server\s+user')
    v3_groups = grep(g, r'snmp-server\s+group\s+\S+\s+v3')
    v3 = v3_users + v3_groups
    
    if v3:
        return make_result('R08', 'Use SNMPv3, avoid using SNMPv2c or SNMPv1', 'Critical', 'Yes', f'SNMPv3 only ({len(v3)} configs)', v3)
    
    return make_result('R08', 'Use SNMPv3, avoid using SNMPv2c or SNMPv1', 'Critical', 'No', 'No SNMPv3 configured', [])

def r09(b):
    g = b.get('global', [])
    acct = grep(g, r'aaa\s+accounting')
    if acct:
        return make_result('R09', 'Use AAA Accounting', 'Critical', 'Yes', 'Accounting configured', acct)
    return make_result('R09', 'Use AAA Accounting', 'Critical', 'No', 'No accounting', [])

def r10(b):
    g = b.get('global', [])
    servers = grep(g, r'logging\s+server')
    servers += grep(g, r'logging\s+host')
    if servers:
        return make_result('R10', 'Use remote syslog server for log collection/corelation', 'Major', 'Yes', f'{len(servers)} servers', servers)
    return make_result('R10', 'Use remote syslog server for log collection/corelation', 'Major', 'No', 'No syslog', [])

def r11(b):
    g = b.get('global', [])
    secure = grep(g, r'logging.*use-vrf\s+management')
    secure += grep(g, r'logging\s+source-interface')
    if secure:
        return make_result('R11', 'Use Secure logging', 'Major', 'Yes', 'Secure logging', secure)
    return make_result('R11', 'Use Secure logging', 'Major', 'No', 'Not secure', [])

def r12(b):
    g = b.get('global', [])
    info = grep(g, r'logging.*\s6(\s|$)')
    info += grep(g, r'logging.*informational')
    if info:
        return make_result('R12', 'Use logging level "informational"', 'Major', 'Yes', f'{len(info)} info', info)
    return make_result('R12', 'Use logging level "informational"', 'Major', 'No', 'Not configured', [])

def r13(b):
    g = b.get('global', [])
    source = grep(g, r'logging\s+source-interface')
    if source:
        return make_result('R13', 'Configure logging source interface', 'Major', 'Yes', 'Source configured', source)
    return make_result('R13', 'Configure logging source interface', 'Major', 'No', 'No source', [])

def r14(b):
    g = b.get('global', [])
    ts = grep(g, r'logging\s+timestamp')
    ts += grep(g, r'service\s+timestamps\s+log')
    if ts:
        return make_result('R14', 'Configure logging timestamps log datetime localtime msec', 'Major', 'Yes', 'Timestamps set', ts)
    return make_result('R14', 'Configure logging timestamps log datetime localtime msec', 'Major', 'No', 'No timestamps', [])

def r15(b):
    g = b.get('global', [])

    # MUST NOT SEE: NX-OS web server enabled (plaintext or SSL)
    # NX-OS uses: "feature http-server" (enables web server feature)
    # And/or: "http server" (plaintext), "http server ssl" (encrypted)
    feature_http = grep(g, r'feature\s+http-server')
    http_plain = grep(g, r'^\s*http\s+server\s*$')
    http_plain += grep(g, r'^\s*http\s+server\s+(?!ssl)')  # HTTP server but not SSL
    http_ssl = grep(g, r'http\s+server\s+ssl')

    bad = feature_http + http_plain + http_ssl
    bad = [x for x in bad if not x[1].lstrip().startswith('no ')]
    bad = list(set(bad))

    if bad:
        return make_result('R15', 'Avoid using HTTP/HTTPS web server feature', 'Major', 'No', 'HTTP/HTTPS web server enabled', bad)

    # Explicitly disabled is a plus, but "not configured" is also OK
    disabled_http = grep(g, r'no\s+feature\s+http-server')
    if disabled_http:
        return make_result('R15', 'Avoid using HTTP/HTTPS web server feature', 'Major', 'Yes', 'HTTP/HTTPS explicitly disabled', disabled_http)

    return make_result('R15', 'Avoid using HTTP/HTTPS web server feature', 'Major', 'Yes', 'HTTP/HTTPS not configured (disabled by default)', [])

def r16(b):

    g = b.get('global', [])
    ntp = grep(g, r'ntp\s+(server|peer)')
    if not ntp:
        return make_result('R16', 'Use NTP authentication', 'Major', 'Not Applicable', 'No NTP', [])
    
    # MUST NOT SEE: NTP servers without authentication key
    ntp_no_key = [x for x in ntp if not re.search(r'\skey\s+\d+', x[1])]
    if ntp_no_key:
        return make_result('R16', 'Use NTP authentication', 'Major', 'No', f'{len(ntp_no_key)} NTP server(s) without key', ntp_no_key)
    
    # MUST SEE: NTP authentication must be enabled with keys
    auth = grep(g, r'ntp\s+authenticate')
    keys = grep(g, r'ntp\s+authentication-key')
    trusted = grep(g, r'ntp\s+trusted-key')
    
    if auth and keys and trusted:
        return make_result('R16', 'Use NTP authentication', 'Major', 'Yes', 'NTP fully authenticated', auth + keys + trusted)
    
    return make_result('R16', 'Use NTP authentication', 'Major', 'No', 'NTP auth incomplete (need authenticate, keys, and trusted-key)', [])

def r17(b):
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R17', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'Not Applicable', 'No BGP', [])
    ttl = grep(bgp, r'ttl-security')
    if ttl:
        return make_result('R17', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'Yes', 'TTL set', ttl)
    return make_result('R17', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'No', 'No TTL', [])

def r18(b):
    """R18: BGP TCP-AO (checks for TCP-AO presence, not just MD5 absence)"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R18', 'Authenticate BGP peer sessions with TCP AO (not MD5)', 'Minor', 'Not Applicable', 'No BGP', [])
    
    # MUST NOT SEE: MD5 password authentication (legacy)
    md5 = grep(bgp, r'\bneighbor\b.*\bpassword\b')
    md5 += grep(bgp, r'\bpassword\s+encrypted\b')
    if md5:
        return make_result('R18', 'Authenticate BGP peer sessions with TCP AO (not MD5)', 'Minor', 'No', 'Using MD5 password (not TCP-AO)', md5)
    
    # MUST SEE: TCP-AO explicit evidence (NX-OS: ao command under neighbor)
    # Note: NX-OS TCP-AO syntax may be: "neighbor X.X.X.X tcp-ao keychain NAME"
    tcp_ao = grep(bgp, r'tcp-ao')
    tcp_ao += grep(bgp, r'ao\s+keychain')  # Alternative syntax
    
    if tcp_ao:
        return make_result('R18', 'Authenticate BGP peer sessions with TCP AO (not MD5)', 'Minor', 'Yes', f'TCP-AO configured ({len(tcp_ao)} configs)', tcp_ao)
    
    # Neither MD5 nor TCP-AO found = no authentication (FAIL)
    return make_result('R18', 'Authenticate BGP peer sessions with TCP AO (not MD5)', 'Minor', 'No', 'No BGP authentication (neither MD5 nor TCP-AO)', [])

def r19(b):
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R19', 'Set BGP maximum prefixes for IPv4', 'Major', 'Not Applicable', 'No BGP', [])
    mp = grep(bgp, r'maximum-prefix')
    if mp:
        return make_result('R19', 'Set BGP maximum prefixes for IPv4', 'Major', 'Yes', f'{len(mp)} set', mp)
    return make_result('R19', 'Set BGP maximum prefixes for IPv4', 'Major', 'No', 'Not set', [])

def r20(b):
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R20', 'Set BGP maximum prefixes for IPv6', 'Major', 'Not Applicable', 'No BGP', [])
    mp = grep(bgp, r'maximum-prefix\s+ipv6')
    if mp:
        return make_result('R20', 'Set BGP maximum prefixes for IPv6', 'Major', 'Yes', f'{len(mp)} set', mp)
    return make_result('R20', 'Set BGP maximum prefixes for IPv6', 'Major', 'No', 'Not set', [])


def r21(b):
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R21', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Not Applicable', 'No BGP', [])
    flt = grep(bgp, r'(route-map|prefix-list)')
    if flt:
        return make_result('R21', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Yes', f'{len(flt)} filters', flt)
    return make_result('R21', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'No', 'No filters', [])

def r22(b):
    """R22: BGP prefix filtering (self-contained, same as R21)"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R22', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Not Applicable', 'No BGP', [])
    flt = grep(bgp, r'(route-map|prefix-list)')
    if flt:
        return make_result('R22', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Yes', f'{len(flt)} filters', flt)
    return make_result('R22', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'No', 'No filters', [])

def r23(b):
    """R23: IGP Authentication (checks for specific MD5 evidence, not just "authentication")"""
    ospf = b.get('router_ospf', [])
    eigrp = b.get('router_eigrp', [])
    isis = b.get('router_isis', [])  
    interfaces = b.get('interface', [])
    
    if not (ospf or eigrp or isis):
        return make_result('R23', 'Authenticate IGP peer sessions with MD5', 'Minor', 'Not Applicable', 'No IGP', [])
    
    # Check for SPECIFIC MD5 authentication evidence, not just "authentication"
    auth = []
    
    # OSPF MD5 authentication
    auth += grep(ospf, r'authentication\s+message-digest')
    auth += grep(ospf, r'message-digest-key')
    auth += grep(interfaces, r'ip\s+ospf\s+authentication\s+message-digest')
    auth += grep(interfaces, r'ip\s+ospf\s+message-digest-key')
    
    # EIGRP authentication (key-chain based)
    auth += grep(eigrp, r'authentication\s+mode\s+md5')
    auth += grep(eigrp, r'authentication\s+key-chain')
    auth += grep(interfaces, r'ip\s+authentication\s+mode\s+eigrp.*md5')
    auth += grep(interfaces, r'ip\s+authentication\s+key-chain\s+eigrp')
    
    # ISIS MD5 authentication 
    auth += grep(isis, r'authentication\s+mode\s+md5')
    auth += grep(isis, r'authentication-type\s+md5')
    auth += grep(isis, r'authentication.*key-chain')
    auth += grep(interfaces, r'isis\s+authentication\s+mode\s+md5')
    auth += grep(interfaces, r'isis\s+authentication-type\s+md5')
    auth += grep(interfaces, r'isis\s+authentication\s+key-chain')
    
    # Remove duplicates
    auth = list(set(auth))
    
    if auth:
        return make_result('R23', 'Authenticate IGP peer sessions with MD5', 'Minor', 'Yes', f'MD5 auth set ({len(auth)} configs)', auth)
    return make_result('R23', 'Authenticate IGP peer sessions with MD5', 'Minor', 'No', 'No MD5 authentication', [])

def r24(b):
    """R24: Passive Interface """
    ospf = b.get('router_ospf', [])
    eigrp = b.get('router_eigrp', [])
    isis = b.get('router_isis', [])  
    interfaces = b.get('interface', [])
    
    if not (ospf or eigrp or isis):
        return make_result('R24', 'Use Passive Interface on interfaces where no protocol adjacency is needed', 'Minor', 'Not Applicable', 'No IGP', [])
    
    # Check passive-interface in routing protocol configs
    passive = grep(ospf + eigrp + isis, r'passive-interface')
    
    # Also check interface-level passive configs
    passive += grep(interfaces, r'ip\s+router\s+isis.*passive')
    passive += grep(interfaces, r'ip\s+ospf.*passive')
    
    # Remove duplicates
    passive = list(set(passive))
    
    if passive:
        return make_result('R24', 'Use Passive Interface on interfaces where no protocol adjacency is needed', 'Minor', 'Yes', f'{len(passive)} set', passive)
    return make_result('R24', 'Use Passive Interface on interfaces where no protocol adjacency is needed', 'Minor', 'No', 'No passive', [])

def r25(b):
    """R25: Disable IP features"""
    desc = 'Disable IP source routing, IP directed broadcast, ICMP redirects, and proxy ARP (some are off by default)'
    g = b.get('global', [])
    intfs = b.get('interface', [])

    enabled = []
    enabled += non_negated(grep(g, r'^\s*ip\s+source-route\b'))
    enabled += non_negated(grep(intfs, r'^\s*ip\s+redirects\b'))
    enabled += non_negated(grep(intfs, r'^\s*ip\s+directed-broadcast\b'))
    enabled += non_negated(grep(intfs, r'^\s*ip\s+proxy-arp\b'))

    disabled = []
    disabled += grep(g, r'^\s*no\s+ip\s+source-route\b')
    disabled += grep(intfs, r'^\s*no\s+ip\s+redirects\b')
    disabled += grep(intfs, r'^\s*no\s+ip\s+directed-broadcast\b')
    disabled += grep(intfs, r'^\s*no\s+ip\s+proxy-arp\b')

    enabled = unique_evidence(enabled)
    disabled = unique_evidence(disabled)

    if enabled:
        return make_result('R25', desc, 'Minor', 'No', 'One or more IP features that should be disabled are explicitly enabled in the configuration', enabled)

    if disabled:
        return make_result('R25', desc, 'Minor', 'Yes', 'Relevant IP hardening controls are explicitly disabled in the configuration', disabled)

    return make_result('R25', desc, 'Minor', 'Yes', 'No explicit enablement of IP source routing, directed broadcast, ICMP redirects, or proxy ARP was found; some NX-OS defaults may already be secure, but explicit disablement is preferred for strict hardening', [])

def r26(b):
    desc = 'Use Access Control List for SNMP'
    g = b.get('global', [])

    snmp = grep(g, r'\bsnmp-server\b')
    if not snmp:
        return make_result(
            'R26',
            desc,
            'Critical',
            'Not Applicable',
            'No SNMP configuration was found',
            []
        )

    acl_bindings = []
    acl_bindings += grep(g, r'\bsnmp-server\b.*\buse-ipv4acl\b')
    acl_bindings += grep(g, r'\bsnmp-server\b.*\buse-ipv6acl\b')
    acl_bindings = unique_evidence(acl_bindings)

    if acl_bindings:
        return make_result(
            'R26',
            desc,
            'Critical',
            'Yes',
            f'SNMP access is restricted with {len(acl_bindings)} ACL binding(s)',
            acl_bindings
        )

    # optional: distinguish group/role from real source filtering
    group_only = grep(g, r'\bsnmp-server\s+community\b.*\bgroup\b')
    if group_only:
        return make_result(
            'R26',
            desc,
            'Critical',
            'No',
            'SNMP communities are mapped to groups/roles, but no SNMP ACL binding was validated',
            group_only[:20]
        )

    return make_result(
        'R26',
        desc,
        'Critical',
        'No',
        'SNMP configuration was found, but no SNMP ACL binding was validated',
        snmp[:20]
    )

def r27(b):
    """R27: VTY source filters"""
    desc = 'Use Access Control List for VTY'
    lines = b.get('line', [])
    if not lines:
        return make_result('R27', desc, 'Critical', 'No', 'No line configuration was found, so VTY ACL protection could not be validated', [])
    vty = [blk for blk in lines if 'vty' in blk.name.lower() or 'tty' in blk.name.lower()]
    if not vty:
        return make_result('R27', desc, 'Critical', 'No', 'No VTY/TTY line configuration was found, so remote access ACL protection could not be validated', [])
    acls = grep(vty, r'\baccess-class\b')
    if acls:
        return make_result('R27', desc, 'Critical', 'Yes', 'VTY/TTY access is restricted with one or more access-class statements', acls)
    return make_result('R27', desc, 'Critical', 'No', 'VTY/TTY configuration was found, but no access-class restriction was validated', grep(vty, r'^line\s+') or grep(vty, r'.+'))

def r28(b):
    """R28: Disable outbound SSH Transport for vty and tty Lines"""
    desc = 'Disable outbound SSH Transport for vty and tty Lines'
    g = b.get('global', [])
    ssh = non_negated(grep(g, r'\bfeature\s+ssh\b'))
    if not ssh:
        return make_result('R28', desc, 'Major', 'Not Applicable', 'SSH feature is not enabled', [])
    lines = b.get('line', [])
    vty = [blk for blk in lines if 'vty' in blk.name.lower() or 'tty' in blk.name.lower()]
    if not vty:
        return make_result('R28', desc, 'Major', 'Yes', 'No VTY/TTY line configuration was found, so no outbound SSH transport setting was exposed there', [])

    bad = grep(vty, r'\btransport\s+output\s+(?!none\b).+')
    if bad:
        return make_result('R28', desc, 'Major', 'No', 'Outbound transport is configured on one or more VTY/TTY contexts', bad)

    good = grep(vty, r'\btransport\s+output\s+none\b')
    if good:
        return make_result('R28', desc, 'Major', 'Yes', 'Outbound transport is explicitly disabled on reviewed VTY/TTY contexts', good)

    return make_result('R28', desc, 'Major', 'Yes', 'No outbound transport configuration was found on reviewed VTY/TTY contexts', [])

def r29(b):
    """R29: Disable outbound SSH Transport for console"""
    desc = 'Disable outbound SSH Transport for console'
    g = b.get('global', [])
    ssh = non_negated(grep(g, r'\bfeature\s+ssh\b'))
    if not ssh:
        return make_result('R29', desc, 'Minor', 'Not Applicable', 'SSH feature is not enabled', [])
    lines = b.get('line', [])
    console = [blk for blk in lines if 'console' in blk.name.lower()]
    if not console:
        return make_result('R29', desc, 'Minor', 'Yes', 'No console line configuration was found, so no outbound SSH transport setting was exposed there', [])

    bad = grep(console, r'\btransport\s+output\s+(?!none\b).+')
    if bad:
        return make_result('R29', desc, 'Minor', 'No', 'Outbound transport is configured on the console context', bad)

    good = grep(console, r'\btransport\s+output\s+none\b')
    if good:
        return make_result('R29', desc, 'Minor', 'Yes', 'Outbound transport is explicitly disabled on the console context', good)

    return make_result('R29', desc, 'Minor', 'Yes', 'No outbound transport configuration was found on the console context', [])

def r30(b):
    g = b.get('global', [])
    snmp = grep(g, r'snmp-server')
    if not snmp:
        return make_result('R30', 'Avoid SNMP v2 read-write community strings', 'Critical', 'Not Applicable', 'No SNMP', [])
    rw = grep(g, r'snmp-server\s+community.*[Rr][Ww]')
    if rw:
        return make_result('R30', 'Avoid SNMP v2 read-write community strings', 'Critical', 'No', 'RW communities', rw)
    return make_result('R30', 'Avoid SNMP v2 read-write community strings', 'Critical', 'Yes', 'No RW', [])

def r31(b):
    """R31: Guestshell (pass if not enabled, disabled by default)"""
    g = b.get('global', [])
    
    # Check if guestshell is explicitly enabled
    enabled = grep(g, r'feature\s+guestshell')
    # Filter out "no feature guestshell"
    enabled = [(ln, txt, blk) for ln, txt, blk in enabled if not txt.strip().startswith('no ')]
    
    if enabled:
        # Guestshell explicitly enabled - should be disabled!
        return make_result('R31', 'Disable Guestshell if not in legitimate use', 'Critical', 'No', 'Guestshell enabled (disable if not needed)', enabled)
    
    # If not explicitly enabled, it's disabled by default (GOOD!)
    # Check if explicitly disabled (even better)
    disabled = grep(g, r'no\s+feature\s+guestshell')
    if disabled:
        return make_result('R31', 'Disable Guestshell if not in legitimate use', 'Critical', 'Yes', 'Explicitly disabled', disabled)
    
    # Not enabled = disabled by default (PASS!)
    return make_result('R31', 'Disable Guestshell if not in legitimate use', 'Critical', 'Yes', 'Not enabled (disabled by default)', [])

def r32(b):
    g = b.get('global', [])
    ntp = grep(g, r'ntp\s+(server|peer)')
    if not ntp:
        return make_result('R32', 'Use Access Control List for NTP', 'Minor', 'Not Applicable', 'No NTP', [])
    acls = grep(g, r'ntp\s+access-group')
    if acls:
        return make_result('R32', 'Use Access Control List for NTP', 'Minor', 'Yes', 'NTP ACLs', acls)
    return make_result('R32', 'Use Access Control List for NTP', 'Minor', 'No', 'No NTP ACLs', [])

def r33(b):
    """R33: Use Access Control List for VTY"""
    desc = 'Use Access Control List for VTY'
    lines = b.get('line', [])
    if not lines:
        return make_result('R33', desc, 'Critical', 'No', 'No line configuration was found, so VTY ACL protection could not be validated', [])
    vty = [blk for blk in lines if 'vty' in blk.name.lower() or 'tty' in blk.name.lower()]
    if not vty:
        return make_result('R33', desc, 'Critical', 'No', 'No VTY/TTY line configuration was found, so remote access ACL protection could not be validated', [])
    acls = grep(vty, r'\baccess-class\b')
    if acls:
        return make_result('R33', desc, 'Critical', 'Yes', 'VTY/TTY access is restricted with one or more access-class statements', acls)
    return make_result('R33', desc, 'Critical', 'No', 'VTY/TTY configuration was found, but no access-class restriction was validated', grep(vty, r'^line\s+') or grep(vty, r'.+'))

def r34(b):
    """R34: Use Access Control List for SNMP"""
    desc = 'Use Access Control List for SNMP'
    g = b.get('global', [])
    snmp = grep(g, r'\bsnmp-server\b')
    if not snmp:
        return make_result('R34', desc, 'Critical', 'Not Applicable', 'No SNMP configuration was found', [])
    acls = grep(g, r'\bsnmp-server.*\buse-ipv[46]acl\b')
    if acls:
        return make_result('R34', desc, 'Critical', 'Yes', 'SNMP access is restricted with one or more IPv4/IPv6 ACL bindings', acls)
    return make_result('R34', desc, 'Critical', 'No', 'SNMP configuration was found, but no SNMP ACL binding was validated', snmp[:20])

def r35(b):
    g = b.get('global', [])
    bash = grep(g, r'feature\s+bash-shell')
    if bash:
        return make_result('R35', "Only enable 'feature bash shell' as needed, then remove - Not enabled by default", 'Critical', 'No', 'Bash enabled', bash)
    return make_result('R35', "Only enable 'feature bash shell' as needed, then remove - Not enabled by default", 'Critical', 'Yes', 'Bash not enabled', [])

ALL_RULES = [r01, r02, r03, r04, r05, r06, r07, r08, r09, r10, r11, r12, r13, r14, r15,
             r16, r17, r18, r19, r20, r21, r22, r23, r24, r25, r26, r27, r28, r29, r30,
             r31, r32, r33, r34, r35]

def extract_hostname(config_text: str) -> str:
    """Extract hostname from NX-OS config"""
    # Try various hostname patterns
    patterns = [
        r'^hostname\s+(\S+)',  # Standard: hostname ROUTER-NAME
        r'^switchname\s+(\S+)',  # NX-OS specific
    ]
    
    for pattern in patterns:
        match = re.search(pattern, config_text, re.MULTILINE | re.IGNORECASE)
        if match:
            hostname = match.group(1)
            # Clean hostname (remove quotes, special chars)
            hostname = re.sub(r'[^\w\-]', '', hostname)
            return hostname
    
    # Fallback to config filename or "unknown"
    return "unknown"


def create_excel(results, device_name, output_file):
    wb = Workbook()
    ws = wb.active
    ws.title = "Audit Results"
    header_font = Font(bold=True, color="FFFFFF", size=12)
    header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
    pass_fill = PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid")
    fail_fill = PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid")
    na_fill = PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid")
    border = Border(left=Side(style='thin'), right=Side(style='thin'), top=Side(style='thin'), bottom=Side(style='thin'))
    
    headers = ['Rule ID', 'Description', 'Weight', 'Status', 'Score', 'Note', 'Evidence', 'Blocks', 'Recommendation']
    for col, header in enumerate(headers, 1):
        cell = ws.cell(1, col)
        cell.value = header
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal='center', vertical='center')
        cell.border = border
    
    ws.column_dimensions['A'].width = 10
    ws.column_dimensions['B'].width = 50
    ws.column_dimensions['C'].width = 12
    ws.column_dimensions['D'].width = 15
    ws.column_dimensions['E'].width = 8
    ws.column_dimensions['F'].width = 40
    ws.column_dimensions['G'].width = 15
    ws.column_dimensions['H'].width = 20
    ws.column_dimensions['I'].width = 50
    
    for row, r in enumerate(results, 2):
        ws.cell(row, 1, r.rule_id).border = border
        cell = ws.cell(row, 2, r.description)
        cell.border = border
        cell.alignment = Alignment(wrap_text=True, vertical='top')
        ws.cell(row, 3, r.weight).border = border
        status_cell = ws.cell(row, 4, r.status)
        status_cell.border = border
        if r.status == 'Yes':
            status_cell.fill = pass_fill
        elif r.status == 'No':
            status_cell.fill = fail_fill
        elif r.status == 'Not Applicable':
            status_cell.fill = na_fill
        ws.cell(row, 5, r.score).border = border
        cell = ws.cell(row, 6, r.note)
        cell.border = border
        cell.alignment = Alignment(wrap_text=True, vertical='top')
        
        # NEW FORMAT: Show evidence (already formatted as "L#: text" strings)
        if r.evidence:
            evidence_text = '\n'.join(r.evidence)
        else:
            # Fallback to line numbers if no evidence
            evidence_text = ', '.join(map(str, r.line_numbers[:20]))
            if len(r.line_numbers) > 20:
                evidence_text += f" ... ({len(r.line_numbers)} total)"
        
        cell = ws.cell(row, 7, evidence_text)
        cell.border = border
        cell.alignment = Alignment(wrap_text=True, vertical='top')
        blks = ', '.join(r.blocks[:5])
        if len(r.blocks) > 5:
            blks += f" ... ({len(r.blocks)} total)"
        cell = ws.cell(row, 8, blks)
        cell.border = border
        cell = ws.cell(row, 9, r.recommendation)
        cell.border = border
        cell.alignment = Alignment(wrap_text=True, vertical='top')
    
    summary = wb.create_sheet("Summary")
    summary.column_dimensions['A'].width = 25
    summary.column_dimensions['B'].width = 20
    
    passed = sum(1 for r in results if r.status == 'Yes')
    failed = sum(1 for r in results if r.status == 'No')
    na = sum(1 for r in results if r.status == 'Not Applicable')
    total_score = sum(r.score for r in results)
    max_score = sum({'Critical': 3, 'Major': 2, 'Minor': 1}.get(r.weight, 0) for r in results if r.status != 'Not Applicable')
    compliance = (total_score / max_score * 100) if max_score > 0 else 0
    grade = 'A' if compliance >= 90 else 'B' if compliance >= 80 else 'C' if compliance >= 70 else 'F'
    
    for row, (label, value) in enumerate([
        ['Device', device_name],
        ['Audit Date', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
        ['', ''],
        ['Passed', passed],
        ['Failed', failed],
        ['Not Applicable', na],
        ['', ''],
        ['Score', f'{total_score}/{max_score}'],
        ['Compliance %', f'{compliance:.1f}%'],
        ['Grade', grade],
    ], 1):
        summary.cell(row, 1, label).font = Font(bold=True)
        summary.cell(row, 2, value)
    
    wb.save(output_file)
    print(f"   [OK] Saved: {output_file}")

def main():
    print("""
+==============================================================+
|  [*] BROCCOLI COMPLETE FINAL                                 |
|  All 35 rules - Tested & Working!                          |
+==============================================================+
""")
    
    if len(sys.argv) < 2:
        print("Usage: python broccoli_COMPLETE_FINAL.py <config>")
        sys.exit(1)
    
    cfg_file = sys.argv[1]
    if not Path(cfg_file).exists():
        print(f"[X] Not found: {cfg_file}")
        sys.exit(1)
    
    print(f"[F] Reading: {cfg_file}")
    with open(cfg_file, 'r', encoding='utf-8', errors='ignore') as f:
        cfg_text = f.read()
    print(f"   {len(cfg_text.splitlines())} lines\n")
    
    print("??  Parsing...")
    blocks = parse_config(cfg_text)
    print(f"   [OK] Parsed\n")
    
    print(f"[?] Running {len(ALL_RULES)} rules...")
    results = [rule(blocks) for rule in ALL_RULES]
    print(f"   [OK] Completed\n")
    
    passed = sum(1 for r in results if r.status == 'Yes')
    failed = sum(1 for r in results if r.status == 'No')
    na = sum(1 for r in results if r.status == 'Not Applicable')
    total_score = sum(r.score for r in results)
    max_score = sum({'Critical': 3, 'Major': 2, 'Minor': 1}.get(r.weight, 0) for r in results if r.status != 'Not Applicable')
    compliance = (total_score / max_score * 100) if max_score > 0 else 0
    
    print("=" * 70)
    print("[#] RESULTS")
    print("=" * 70)
    print(f"\n[OK] Passed:         {passed}")
    print(f"[X] Failed:         {failed}")
    print(f"? Not Applicable: {na}")
    print(f"\n? Score:          {total_score}/{max_score}")
    print(f"[#] Compliance:     {compliance:.1f}%")
    
    # Extract hostname from config
    try:
        hostname = extract_hostname(cfg_text)
    except Exception as e:
        print(f"[!]  Warning: Could not extract hostname: {e}")
        hostname = "UNKNOWN"
    
    date_str = datetime.now().strftime('%Y%m%d')
    
    # Create reports directory
    try:
        reports_dir = Path(__file__).resolve().parent.parent / 'reports'
        reports_dir.mkdir(parents=True, exist_ok=True)
    except Exception as e:
        print(f"[!]  Warning: Could not create reports folder: {e}")
        print(f"   Saving to current directory instead...")
        reports_dir = Path(".")
    
    # New filename format: hostname_NXOS_date_report.xlsx
    output_file = reports_dir / f"{hostname}_NXOS_{date_str}_report.xlsx"
    print(f"\n[>] Creating Excel...")
    
    try:
        create_excel(results, hostname, str(output_file))
    except Exception as e:
        print(f"[X] Error creating Excel: {e}")
        # Try saving to current directory as fallback
        fallback_file = f"{hostname}_NXOS_{date_str}_report.xlsx"
        print(f"   Trying fallback location: {fallback_file}")
        create_excel(results, hostname, fallback_file)
        output_file = Path(fallback_file)
    
    print("\n" + "=" * 70)
    print("[!] SUCCESS!")
    print("=" * 70)
    print(f"\n[F] Excel: {output_file.name}")
    print(f"[D] Location: {output_file.parent.absolute()}")
    print(f"[#] Compliance: {compliance:.1f}%")
    print("\n[OK] All done!")

if __name__ == '__main__':
    main()
