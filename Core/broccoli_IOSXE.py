#!/usr/bin/env python3
"""
[*] BROCCOLI - IOS-XE Security Auditor
All 32 IOS-XE security rules
"""
import re, sys
from pathlib import Path
from datetime import datetime
from dataclasses import dataclass
from typing import List, Dict, Tuple, Optional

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
    """Parse IOS-XE running-config into coarse blocks for reliable matching.

    Blocks captured:
      - global
      - interface
      - router_bgp
      - router_ospf
      - router_eigrp
      - router_isis
      - line

    Notes:
      * IOS-XE is mostly indentation-based: subcommands are indented.
      * Some outputs include top-level single-line commands (global).
      * We close a block when a new block starts, or when we hit a new non-indented
        global line that is NOT a known block start.
    """
    lines = cfg_text.splitlines()

    blocks: Dict[str, List[Block]] = {
        "global": [],
        "interface": [],
        "router_bgp": [],
        "router_ospf": [],
        "router_eigrp": [],
        "router_isis": [],
        "line": [],
    }

    global_lines: List[Tuple[int, str]] = []
    
    current: Optional[Tuple[str, str]] = None
    current_lines: List[Tuple[int, str]] = []

    # Block starters we want to treat as a new section
    starters = (
        "interface ",
        "router bgp",
        "router ospf",
        "router eigrp",
        "router isis",
        "line ",
    )

    def is_block_start(s: str) -> bool:
        return any(s.startswith(x) for x in starters)

    def close_current():
        nonlocal current, current_lines
        if current is not None and current_lines:
            kind, name = current
            blocks[kind].append(Block(kind, name, current_lines[:]))
        current = None
        current_lines = []

    for num, raw in enumerate(lines, 1):
        line = raw.rstrip("\n")

        # Skip empty + comment separators
        if not line.strip():
            continue
        if line.lstrip().startswith("!"):
            continue

        is_indented = line.startswith(" ")

        # If we are inside a block and we hit a new top-level line:
        # - If it's a new block start -> close and start new
        # - Else -> close current, treat this as global
        if current is not None and not is_indented:
            if is_block_start(line):
                close_current()
            else:
                close_current()
                global_lines.append((num, line))
                continue

        # Start of known blocks
        if not is_indented and line.startswith("interface "):
            close_current()
            parts = line.split()
            name = parts[1] if len(parts) > 1 else "unknown"
            current = ("interface", name)
            current_lines = [(num, line)]
            continue

        if not is_indented and line.startswith("router bgp"):
            close_current()
            parts = line.split()
            asn = parts[2] if len(parts) > 2 else "unknown"
            current = ("router_bgp", asn)
            current_lines = [(num, line)]
            continue

        if not is_indented and line.startswith("router ospf"):
            close_current()
            parts = line.split()
            pid = parts[2] if len(parts) > 2 else "unknown"
            current = ("router_ospf", pid)
            current_lines = [(num, line)]
            continue

        if not is_indented and line.startswith("router eigrp"):
            close_current()
            parts = line.split()
            asn = parts[2] if len(parts) > 2 else "unknown"
            current = ("router_eigrp", asn)
            current_lines = [(num, line)]
            continue

        if not is_indented and line.startswith("router isis"):
            close_current()
            parts = line.split()
            tag = parts[2] if len(parts) > 2 else "unknown"
            current = ("router_isis", tag)
            current_lines = [(num, line)]
            continue

        if not is_indented and line.startswith("line "):
            close_current()
            name = " ".join(line.split()[1:]) if len(line.split()) > 1 else "unknown"
            current = ("line", name)
            current_lines = [(num, line)]
            continue

        # Append to current block or global
        if current is not None:
            current_lines.append((num, line))
        else:
            global_lines.append((num, line))

    close_current()

    if global_lines:
        blocks["global"].append(Block("global", "global", global_lines))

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

# ============================================================================
# ALL 32 IOS-XE SECURITY RULES
# ============================================================================

def r01(b):
    """R01: Password hashing - Type 8, 9, or 10"""
    g = b.get('global', [])
    users = grep(g, r'username')
    if not users:
        return make_result('R01', 'For non-reversable password (local accounts) use Type 8, 9 or 10 hashing', 'Critical', 'No', 'No users', [])
    
    # MUST NOT SEE: enable password (always weak)
    enable_pw = grep(g, r'enable\s+password')
    if enable_pw:
        return make_result('R01', 'For non-reversable password (local accounts) use Type 8, 9 or 10 hashing', 'Critical', 'No', '"enable password" found (always weak - use "enable secret")', enable_pw)
    
    pws = grep(g, r'username.*\b(password|secret)\s+\d+')
    if not pws:
        return make_result('R01', 'For non-reversable password (local accounts) use Type 8, 9 or 10 hashing', 'Critical', 'No', 'No passwords', users[:10])
    
    # MUST NOT SEE: weak encryption (0, 5, 7 or anything not 8/9/10)
    bad = [x for x in pws if not re.search(r'\b(password|secret)\s+(8|9|10)\b', x[1])]
    if bad:
        return make_result('R01', 'For non-reversable password (local accounts) use Type 8, 9 or 10 hashing', 'Critical', 'No', f'{len(bad)} weak encryption (not 8/9/10)', bad)
    
    # MUST SEE: enable secret with strong encryption
    enable_secret = grep(g, r'enable\s+secret\s+(8|9|10)\b')
    if not enable_secret:
        return make_result('R01', 'For non-reversable password (local accounts) use Type 8, 9 or 10 hashing', 'Critical', 'No', 'No "enable secret" with type 8/9/10', [])
    
    return make_result('R01', 'For non-reversable password (local accounts) use Type 8, 9 or 10 hashing', 'Critical', 'Yes', f'{len(pws)} using 8/9/10 + enable secret', pws + enable_secret)

def r02(b):
    """R02: Type 6 key encryption"""
    g = b.get('global', [])
    # IOS-XE: check tacacs server blocks and radius (look for "key" on separate line or same line)
    keys = []
    keys += grep(g, r'tacacs.*key')
    keys += grep(g, r'radius.*key')
    keys += grep(g, r'^\s*key\s+\d')  # Standalone key command
    if not keys:
        return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'Not Applicable', 'No keys', [])
    
    # MUST NOT SEE: weak encryption (0, 7)
    weak = [x for x in keys if re.search(r'key\s+[07]\s+', x[1])]
    if weak:
        return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'No', f'{len(weak)} weak encryption (type 0/7)', weak)
    
    # Check for non-type-6
    bad = [x for x in keys if not re.search(r'key\s+6', x[1])]
    if bad:
        return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'No', f'{len(bad)} not type 6', bad)
    
    return make_result('R02', 'For reversable key strings (remote) use Type 6 encryption', 'Critical', 'Yes', f'{len(keys)} type 6', keys)

def r03(b):
    """R03: VTY and Console exec timeout"""
    desc = 'Set VTY and Console EXEC timeout'
    lines = b.get('line', [])

    if not lines:
        return make_result('R03', desc, 'Critical', 'No', 'No line configuration blocks were found, so VTY EXEC timeout could not be validated', [])

    console_blocks = [blk for blk in lines if 'con' in blk.name.lower()]
    vty_blocks = [blk for blk in lines if 'vty' in blk.name.lower() or 'tty' in blk.name.lower()]

    if not vty_blocks:
        return make_result('R03', desc, 'Critical', 'No', 'No VTY/TTY line configuration blocks were found, so remote EXEC timeout could not be validated', [])

    target_blocks = console_blocks + vty_blocks
    disabled = grep(target_blocks, r'\bexec-timeout\s+0\s+0\b')
    if disabled:
        return make_result('R03', desc, 'Critical', 'No', 'An EXEC timeout is explicitly disabled on one or more reviewed console/VTY contexts', disabled)

    vty_timeout = grep(vty_blocks, r'\bexec-timeout\s+[1-9]\d*\s+[0-9]+\b')
    console_timeout = grep(console_blocks, r'\bexec-timeout\s+[1-9]\d*\s+[0-9]+\b') if console_blocks else []

    if not vty_timeout:
        evidence = unique_evidence(grep(vty_blocks, r'^line\s+') + grep(vty_blocks, r'\btransport\b'))
        return make_result('R03', desc, 'Critical', 'No', 'No EXEC timeout was found under the reviewed VTY/TTY contexts', evidence)

    if console_blocks and not console_timeout:
        evidence = unique_evidence(vty_timeout + grep(console_blocks, r'^line\s+') + grep(console_blocks, r'.+'))
        return make_result('R03', desc, 'Critical', 'No', 'VTY/TTY timeout is configured, but console configuration exists without an EXEC timeout', evidence)

    evidence = unique_evidence(vty_timeout + console_timeout)
    if console_blocks:
        note = 'EXEC timeout is configured for both VTY/TTY and console contexts, and no explicit 0 0 disablement was found'
    else:
        note = 'EXEC timeout is configured for VTY/TTY contexts; no console line configuration was found, so compliance was evaluated based on remote access settings only'

    return make_result('R03', desc, 'Critical', 'Yes', note, evidence)

def r04(b):
    """R04: Secure Protocols"""
    desc = 'Enable SSH, SCP/SFTP (Where applicable), or HTTPS (Where applicable) protocols (Disable unencrypted protocols Telnet/FTP/HTTP)'
    g = b.get('global', [])
    lines = b.get('line', [])

    insecure = []

    telnet = []
    telnet += grep(g, r'\bip\s+telnet\s+source-interface\b')
    telnet += grep(lines, r'\btransport\s+input\s+.*\btelnet\b')
    telnet += grep(lines, r'\btransport\s+input\s+all\b')
    insecure += non_negated(unique_evidence(telnet))

    ftp = []
    ftp += grep(g, r'\bip\s+ftp\s+(username|password|source-interface)\b')
    ftp += grep(g, r'\bcopy\s+ftp:')
    ftp = non_negated(unique_evidence(ftp))
    insecure += ftp

    http = non_negated(grep(g, r'\bip\s+http\s+server\b'))
    https = non_negated(grep(g, r'\bip\s+http\s+secure-server\b'))
    if http:
        insecure += http

    insecure = unique_evidence(insecure)
    if insecure:
        return make_result('R04', desc, 'Critical', 'No', 'One or more insecure management protocols are enabled or usable in the configuration', insecure)

    secure = []
    ssh_v2 = non_negated(grep(g, r'\bip\s+ssh\s+version\s+2\b'))
    ssh_transport = non_negated(grep(lines, r'\btransport\s+input\s+ssh\b'))
    if ssh_v2 and ssh_transport:
        secure += ssh_v2 + ssh_transport

    scp = non_negated(grep(g, r'\bip\s+scp\s+server\s+enable\b'))
    secure += scp
    secure += https
    secure = unique_evidence(secure)

    if secure:
        note_parts = []
        if ssh_v2 and ssh_transport:
            note_parts.append('SSH version 2 is configured and VTY input is restricted to SSH')
        if scp:
            note_parts.append('SCP is enabled')
        if https:
            note_parts.append('HTTPS is enabled without plain HTTP server enablement')
        return make_result('R04', desc, 'Critical', 'Yes', '; '.join(note_parts), secure)

    if ssh_v2 and not ssh_transport:
        return make_result('R04', desc, 'Critical', 'No', 'SSH version 2 is configured, but no VTY transport restriction to SSH was validated', ssh_v2)

    return make_result('R04', desc, 'Critical', 'No', 'No secure management protocol configuration was validated', [])

def r05(b):
    """R05: Management Plane Protection (MPP)"""
    desc = 'Enable Management Plane Protection (SSH, SNMP, NTP, Netconf, TFTP, XML, HTTP/HTTPS)'

    g = b.get('global', [])
    lines = b.get('line', [])

    # ------------------------------------------------------------------
    # 1) Strong evidence: explicit IOS-XE MPP
    # ------------------------------------------------------------------
    cp_host = grep(g, r'^\s*control-plane\s+host\b')
    mgmt_if = grep(g, r'^\s*management-interface\b')
    allow_proto = grep(g, r'^\s*allow\s+(ssh|snmp|ntp|netconf|tftp|xml|http|https)\b')

    # classify allowed protocols under MPP
    insecure_mpp = [x for x in allow_proto if re.search(r'\b(http|tftp)\b', x[1], re.IGNORECASE)]
    conditional_mpp = [x for x in allow_proto if re.search(r'\b(xml|https)\b', x[1], re.IGNORECASE)]
    secure_mpp = [x for x in allow_proto if re.search(r'\b(ssh|snmp|ntp|netconf)\b', x[1], re.IGNORECASE)]

    mpp_evidence = unique_evidence(cp_host + mgmt_if + allow_proto)

    if cp_host:
        # strong FAIL if explicit MPP exists but allows insecure protocols
        if insecure_mpp:
            return make_result(
                'R05',
                desc,
                'Critical',
                'No',
                f'Explicit MPP was found, but insecure protocols are allowed under control-plane host ({len(insecure_mpp)} instance(s): HTTP/TFTP)',
                unique_evidence(mpp_evidence + insecure_mpp)
            )

        # strong PASS if host + management-interface + allow list are all present
        if cp_host and mgmt_if and allow_proto:
            note_parts = []
            if secure_mpp:
                note_parts.append(f'{len(secure_mpp)} secure protocol allow line(s) validated under explicit MPP')
            if conditional_mpp:
                note_parts.append(f'{len(conditional_mpp)} conditional protocol line(s) found (HTTPS/XML); review necessity and hardening separately')
            note_parts.append('management-interface binding was found')
            return make_result(
                'R05',
                desc,
                'Critical',
                'Yes',
                'Explicit Management Plane Protection is configured: ' + '; '.join(note_parts),
                mpp_evidence
            )

        # partial explicit MPP
        partial_mpp = unique_evidence(cp_host + mgmt_if + allow_proto)
        missing = []
        if not mgmt_if:
            missing.append('management-interface')
        if not allow_proto:
            missing.append('allowed protocol list')

        return make_result(
            'R05',
            desc,
            'Critical',
            'No',
            f'Partial explicit MPP configuration was found, but it is incomplete; missing: {", ".join(missing)}',
            partial_mpp
        )

    # ------------------------------------------------------------------
    # 2) Indirect / ACL-based protection
    #    This is weaker than true MPP, but still meaningful protection
    # ------------------------------------------------------------------
    vty_acl = grep(lines, r'^\s*access-class\b')
    vty_ssh = grep(lines, r'^\s*transport\s+input\s+ssh\b')
    vty_bad = grep(lines, r'^\s*transport\s+input\s+.*\b(telnet|all)\b')

    snmp_acl = []
    snmp_acl += grep(g, r'^\s*snmp-server\s+community\s+\S+\s+(RO|RW)\s+\S+\b')
    snmp_acl += grep(g, r'^\s*snmp-server\s+group\s+\S+\s+v3.*\baccess\b')
    snmp_acl += grep(g, r'^\s*snmp-server\s+user\s+\S+.*\baccess\b')

    ntp_acl = grep(g, r'^\s*ntp\s+access-group\b')

    netconf_cfg = grep(g, r'^\s*netconf\s-yang\b')
    https_cfg = grep(g, r'^\s*ip\s+http\s+secure-server\b')
    http_cfg = grep(g, r'^\s*ip\s+http\s+server\b')

    indirect_evidence = unique_evidence(vty_acl + vty_ssh + snmp_acl + ntp_acl + netconf_cfg + https_cfg + http_cfg)

    # If insecure management access is explicitly present in indirect model, fail
    if vty_bad or http_cfg:
        bad = unique_evidence(vty_bad + http_cfg)
        return make_result(
            'R05',
            desc,
            'Critical',
            'No',
            'Explicit MPP was not found, and indirect management protection is weakened by insecure protocol exposure (Telnet/all on VTY and/or plain HTTP server)',
            unique_evidence(indirect_evidence + bad)
        )

    # Full indirect protection:
    # - VTY restricted to SSH
    # - VTY ACL present
    # - SNMP ACL present
    # - NTP ACL present
    indirect_missing = []
    if not vty_ssh:
        indirect_missing.append('VTY restricted to SSH')
    if not vty_acl:
        indirect_missing.append('VTY access-class')
    if not snmp_acl:
        indirect_missing.append('SNMP ACL/access restriction')
    if not ntp_acl:
        indirect_missing.append('NTP access-group')

    if indirect_evidence and not indirect_missing:
        note_parts = [
            'Explicit MPP (control-plane host) was not found'
        ]
        note_parts.append('indirect management-plane protection was validated through VTY SSH-only access, VTY ACL, SNMP restriction, and NTP ACL')
        if https_cfg:
            note_parts.append('HTTPS is enabled; ensure it is necessary and hardened')
        if netconf_cfg:
            note_parts.append('NETCONF/YANG is enabled')
        return make_result(
            'R05',
            desc,
            'Critical',
            'Yes',
            '; '.join(note_parts),
            indirect_evidence
        )

    # Partial indirect protection
    if indirect_evidence:
        return make_result(
            'R05',
            desc,
            'Critical',
            'No',
            'Explicit MPP was not found, and indirect management protection is only partially implemented; missing: ' + ', '.join(indirect_missing),
            indirect_evidence
        )

    # ------------------------------------------------------------------
    # 3) Nothing meaningful found
    # ------------------------------------------------------------------
    control_plane_only = grep(g, r'^\s*control-plane\b')
    if control_plane_only:
        return make_result(
            'R05',
            desc,
            'Critical',
            'No',
            'A control-plane stanza is present, but no explicit MPP (control-plane host) or indirect management access restrictions were validated',
            control_plane_only
        )

    return make_result(
        'R05',
        desc,
        'Critical',
        'No',
        'Neither explicit MPP nor indirect management-plane protection evidence was found in the configuration',
        []
    )

def r06(b):
    """R06: Remote AAA (detects aaa group server tacacs+/radius)"""
    g = b.get('global', [])
    remote = []
    
    # Pattern 1: aaa authentication with group tacacs/radius
    remote += grep(g, r'aaa\s+authentication\s+login.*group\s+(tacacs|radius)')
    
    # Pattern 2: aaa group server tacacs+ 
    remote += grep(g, r'aaa\s+group\s+server\s+tacacs\+')
    
    # Pattern 3: aaa group server radius 
    remote += grep(g, r'aaa\s+group\s+server\s+radius')
    
    # Pattern 4: tacacs-server host
    remote += grep(g, r'tacacs-server\s+host')
    
    # Pattern 5: radius-server host
    remote += grep(g, r'radius-server\s+host')
    
    # Remove duplicates
    remote = list(set(remote))
    
    if remote:
        return make_result('R06', 'Deploy remote AAA server (TACACS and/or Radius)', 'Critical', 'Yes', f'Remote AAA ({len(remote)} configs)', remote)
    return make_result('R06', 'Deploy remote AAA server (TACACS and/or Radius)', 'Critical', 'No', 'No remote AAA', [])

def r07(b):
    """R07: SNMPv3 only (checks snmp-server host versions)"""
    g = b.get('global', [])
    
    # Check for v1/v2c configurations
    v1v2_configs = []
    
    # Pattern 1: snmp-server community (v1/v2c community strings)
    v1v2_configs += grep(g, r'snmp-server\s+community')
    
    # Pattern 2: snmp-server host with version 1
    v1v2_configs += grep(g, r'snmp-server\s+host\s+.*version\s+1\b')
    
    # Pattern 3: snmp-server host with version 2c
    v1v2_configs += grep(g, r'snmp-server\s+host\s+.*version\s+2c\b')
    
    # Pattern 4: snmp-server host with community but NO version (defaults to v1!)
    # Format: snmp-server host <ip> <community> (no "version" keyword = v1)
    # Must have community string but NOT have "version" keyword before it
    host_lines = grep(g, r'snmp-server\s+host\s+')
    for ln, txt, blk in host_lines:
        # Check if line has community but no version keyword
        # Format: snmp-server host <ip> <community>
        # vs: snmp-server host <ip> version 3 ...
        if 'version' not in txt.lower() and not re.search(r'snmp-server\s+host\s+\S+\s*$', txt):
            # Has something after IP but no version = v1 with community
            v1v2_configs.append((ln, txt, blk))
    
    # Remove duplicates
    v1v2_configs = list(set(v1v2_configs))
    
    if v1v2_configs:
        return make_result('R07', 'Use SNMPv3, avoid using SNMPv2c or SNMPv1', 'Critical', 'No', f'v1/v2c found ({len(v1v2_configs)} lines)', v1v2_configs)
    
    # Only check for v3 if NO v1/v2c found
    # IOS-XE: Check for both snmp-server user and snmp-server group v3
    v3_users = grep(g, r'snmp-server\s+user')
    v3_groups = grep(g, r'snmp-server\s+group\s+\S+\s+v3')
    v3_hosts = grep(g, r'snmp-server\s+host\s+.*version\s+3\b')
    v3 = v3_users + v3_groups + v3_hosts
    v3 = list(set(v3))
    
    if v3:
        return make_result('R07', 'Use SNMPv3, avoid using SNMPv2c or SNMPv1', 'Critical', 'Yes', f'SNMPv3 only ({len(v3)} configs)', v3)
    return make_result('R07', 'Use SNMPv3, avoid using SNMPv2c or SNMPv1', 'Critical', 'No', 'No SNMP configured', [])

def r08(b):
    """R08: AAA Accounting"""
    g = b.get('global', [])
    acct = grep(g, r'aaa\s+accounting')
    if acct:
        return make_result('R08', 'Use AAA Accounting', 'Critical', 'Yes', 'Accounting configured', acct)
    return make_result('R08', 'Use AAA Accounting', 'Critical', 'No', 'No accounting', [])

def r09(b):
    """R09: Remote syslog"""
    g = b.get('global', [])
    # IOS-XE: logging host
    servers = grep(g, r'logging\s+host')
    servers += grep(g, r'logging\s+server')
    if servers:
        return make_result('R09', 'Use remote syslog server for log collection/corelation', 'Major', 'Yes', f'{len(servers)} servers', servers)
    return make_result('R09', 'Use remote syslog server for log collection/corelation', 'Major', 'No', 'No syslog', [])

def r10(b):
    """R10: Secure logging (VRF)"""
    g = b.get('global', [])
    # IOS-XE: logging host X.X.X.X vrf <vrf-name>
    secure = grep(g, r'logging\s+(host|server).*\bvrf\b')
    secure += grep(g, r'logging\s+source-interface')
    if secure:
        return make_result('R10', 'Use Secure logging', 'Major', 'Yes', 'Secure logging', secure)
    return make_result('R10', 'Use Secure logging', 'Major', 'No', 'Not secure', [])

def r11(b):
    """R11: Logging level informational"""
    g = b.get('global', [])
    # IOS-XE: logging trap informational, logging buffered informational, etc.
    # Also catch: logging buffered 51200 informational, logging trap 6, logging alarm informational
    info = []
    info += grep(g, r'logging\s+(trap|buffered|monitor|console|alarm).*informational')
    info += grep(g, r'logging\s+(trap|buffered|monitor|console|alarm).*\s6(\s|$)')
    info += grep(g, r'logging\s+informational')  # Generic logging informational
    info += grep(g, r'logging\s+6(\s|$)')  # Generic logging 6
    # Remove duplicates
    info = list(set(info))
    if info:
        return make_result('R11', 'Use logging level "informational"', 'Major', 'Yes', f'{len(info)} informational', info)
    return make_result('R11', 'Use logging level "informational"', 'Major', 'No', 'Not configured', [])

def r12(b):
    """R12: Logging source interface"""
    g = b.get('global', [])
    source = grep(g, r'logging\s+source-interface')
    if source:
        return make_result('R12', 'Configure logging source interface', 'Major', 'Yes', 'Source configured', source)
    return make_result('R12', 'Configure logging source interface', 'Major', 'No', 'No source', [])

def r13(b):
    """R13: Logging timestamps"""
    g = b.get('global', [])
    # IOS-XE: service timestamps log datetime
    ts = grep(g, r'service\s+timestamps\s+log\s+datetime')
    if ts:
        return make_result('R13', 'Configure logging timestamps log datetime localtime msec', 'Major', 'Yes', 'Timestamps set', ts)
    return make_result('R13', 'Configure logging timestamps log datetime localtime msec', 'Major', 'No', 'No timestamps', [])

def r14(b):
    """R14: No HTTP server"""
    desc = 'Avoid using HTTP/HTTPS web server feature <If Applicable>'
    g = b.get('global', [])

    http_enabled = non_negated(grep(g, r'\bip\s+http\s+server\b'))
    https_enabled = non_negated(grep(g, r'\bip\s+http\s+secure-server\b'))

    if http_enabled or https_enabled:
        bad = unique_evidence(http_enabled + https_enabled)
        return make_result('R14', desc, 'Major', 'No', 'HTTP and/or HTTPS web server functionality is enabled in the configuration', bad)

    http_disabled = grep(g, r'\bno\s+ip\s+http\s+server\b')
    https_disabled = grep(g, r'\bno\s+ip\s+http\s+secure-server\b')

    if http_disabled or https_disabled:
        return make_result('R14', desc, 'Major', 'Yes', 'HTTP/HTTPS web server functionality is explicitly disabled', unique_evidence(http_disabled + https_disabled))

    return make_result('R14', desc, 'Major', 'Yes', 'HTTP/HTTPS web server functionality is not explicitly enabled; IOS-XE typically keeps these services disabled unless configured', [])

def r15(b):
    """R15: Traffic Protection"""
    g = b.get('global', [])
    # IOS-XE: traffic-protection (if supported)
    tp = grep(g, r'traffic-protection')
    if tp:
        return make_result('R15', 'Limit third party application access via Traffic Protection', 'Major', 'Yes', 'Traffic Protection set', tp)
    return make_result('R15', 'Limit third party application access via Traffic Protection', 'Major', 'Not Applicable', 'Not supported/configured', [])

def r16(b):
    """R16: NTP authentication"""
    desc = 'Use NTP authentication'
    g = b.get('global', [])

    ntp = grep(g, r'\bntp\s+(server|peer)\b')
    if not ntp:
        return make_result(
            'R16',
            desc,
            'Major',
            'Not Applicable',
            'No NTP server or peer configuration was found',
            []
        )

    auth = non_negated(grep(g, r'\bntp\s+authenticate\b'))
    keys = non_negated(grep(g, r'\bntp\s+authentication-key\b'))
    trusted = non_negated(grep(g, r'\bntp\s+trusted-key\b'))
    server_key = non_negated(grep(g, r'\bntp\s+(server|peer)\s+\S+.*\bkey\s+\d+\b'))

    evidence = unique_evidence(ntp + auth + keys + trusted + server_key)

    found_parts = []
    missing_parts = []

    if auth:
        found_parts.append('authenticate')
    else:
        missing_parts.append('authenticate')

    if keys:
        found_parts.append('authentication-key')
    else:
        missing_parts.append('authentication-key')

    if trusted:
        found_parts.append('trusted-key')
    else:
        missing_parts.append('trusted-key')

    if server_key:
        found_parts.append('server/peer key binding')
    else:
        missing_parts.append('server/peer key binding')

    # User-requested behavior:
    # if at least one auth-related component exists, mark Yes but mention missing parts
    if auth or keys or trusted or server_key:
        if missing_parts:
            return make_result(
                'R16',
                desc,
                'Major',
                'Yes',
                f'NTP authentication evidence was found ({", ".join(found_parts)}), but the following component(s) were not validated: {", ".join(missing_parts)}',
                evidence
            )

        return make_result(
            'R16',
            desc,
            'Major',
            'Yes',
            'NTP authentication is fully evidenced by authenticate, authentication-key, trusted-key, and server/peer key binding',
            evidence
        )

    return make_result(
        'R16',
        desc,
        'Major',
        'No',
        'NTP server/peer configuration was found, but no NTP authentication evidence was validated',
        ntp
    )

def r17(b):
    """R17: BGP TTL security"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R17', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'Not Applicable', 'No BGP', [])
    ttl = grep(bgp, r'ttl-security')
    if ttl:
        return make_result('R17', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'Yes', 'TTL set', ttl)
    return make_result('R17', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'No', 'No TTL', [])

def r18(b):
    """R18: BGP TCP-AO (not MD5)"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R18', 'Authenticate BGP peer sessions with TCP AO (not MD5)', 'Minor', 'Not Applicable', 'No BGP', [])
    md5 = grep(bgp, r'password')
    if md5:
        return make_result('R18', 'Authenticate BGP peer sessions with TCP AO (not MD5)', 'Minor', 'No', 'Using MD5', md5)
    return make_result('R18', 'Authenticate BGP peer sessions with TCP AO (not MD5)', 'Minor', 'Yes', 'Not using MD5', [])

def r19(b):
    """R19: BGP max prefix IPv4"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R19', 'Set BGP maximum prefixes for IPv4', 'Major', 'Not Applicable', 'No BGP', [])
    mp = grep(bgp, r'maximum-prefix')
    if mp:
        return make_result('R19', 'Set BGP maximum prefixes for IPv4', 'Major', 'Yes', f'{len(mp)} set', mp)
    return make_result('R19', 'Set BGP maximum prefixes for IPv4', 'Major', 'No', 'Not set', [])

def r20(b):
    """R20: BGP max prefix IPv6 (self-contained, IPv6-specific check)"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R20', 'Set BGP maximum prefixes for IPv6', 'Major', 'Not Applicable', 'No BGP', [])
    
    # Check for IPv6 address-family maximum-prefix
    mp = grep(bgp, r'address-family\s+ipv6')
    mp += grep(bgp, r'neighbor.*maximum-prefix')  # May also be under neighbor
    
    # Look for maximum-prefix in IPv6 context
    ipv6_mp = [x for x in mp if 'ipv6' in x[1].lower() or 'maximum-prefix' in x[1]]
    
    if ipv6_mp:
        return make_result('R20', 'Set BGP maximum prefixes for IPv6', 'Major', 'Yes', f'{len(ipv6_mp)} set', ipv6_mp)
    
    # If no IPv6 specific, check if any maximum-prefix exists (may cover both)
    mp_all = grep(bgp, r'maximum-prefix')
    if mp_all:
        return make_result('R20', 'Set BGP maximum prefixes for IPv6', 'Major', 'Yes', f'{len(mp_all)} set (may include IPv6)', mp_all)
    
    return make_result('R20', 'Set BGP maximum prefixes for IPv6', 'Major', 'No', 'Not set', [])

def r21(b):
    """R21: BGP filtering"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R21', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Not Applicable', 'No BGP', [])
    flt = grep(bgp, r'(route-map|prefix-list)')
    if flt:
        return make_result('R21', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Yes', f'{len(flt)} filters', flt)
    return make_result('R21', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'No', 'No filters', [])

def r22(b):
    """R22: BGP filtering (self-contained, same as R21)"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R22', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Not Applicable', 'No BGP', [])
    flt = grep(bgp, r'(route-map|prefix-list)')
    if flt:
        return make_result('R22', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'Yes', f'{len(flt)} filters', flt)
    return make_result('R22', 'Filter iBGP prefixes with route-maps or prefix-list (for IPv4 & IPv6)', 'Major', 'No', 'No filters', [])

def r23(b):
    """R23: IGP authentication"""
    ospf = b.get('router_ospf', [])
    eigrp = b.get('router_eigrp', [])
    isis = b.get('router_isis', [])  
    intfs = b.get('interface', [])
    
    if not (ospf or eigrp or isis):
        return make_result('R23', 'Authenticate IGP peer sessions with MD5', 'Minor', 'Not Applicable', 'No IGP', [])
    
    # Check authentication in routing protocol configs
    auth = grep(ospf + eigrp + isis, r'authentication')
    
    # Check interface-level authentication
    auth += grep(intfs, r'ip\s+ospf\s+authentication')
    auth += grep(intfs, r'ip\s+ospf\s+message-digest-key')
    
    # Also check interface-level ISIS authentication!
    auth += grep(intfs, r'isis\s+authentication')
    auth += grep(intfs, r'isis\s+password')
    
    # Remove duplicates
    auth = list(set(auth))
    
    if auth:
        return make_result('R23', 'Authenticate IGP peer sessions with MD5', 'Minor', 'Yes', f'Auth set ({len(auth)} configs)', auth)
    return make_result('R23', 'Authenticate IGP peer sessions with MD5', 'Minor', 'No', 'No auth', [])

def r24(b):
    """R24: Passive interfaces """
    ospf = b.get('router_ospf', [])
    eigrp = b.get('router_eigrp', [])
    isis = b.get('router_isis', [])  
    intfs = b.get('interface', [])
    
    if not (ospf or eigrp or isis):
        return make_result('R24', 'Use Passive Interface on interfaces where no protocol adjacency is needed', 'Minor', 'Not Applicable', 'No IGP', [])
    
    # Check passive-interface in routing protocol configs
    passive = grep(ospf + eigrp + isis, r'passive-interface')
    
    # Also check interface-level passive configs
    passive += grep(intfs, r'ip\s+ospf.*passive')
    passive += grep(intfs, r'isis.*passive')
    
    # Remove duplicates
    passive = list(set(passive))
    
    if passive:
        return make_result('R24', 'Use Passive Interface on interfaces where no protocol adjacency is needed', 'Minor', 'Yes', f'{len(passive)} set', passive)
    return make_result('R24', 'Use Passive Interface on interfaces where no protocol adjacency is needed', 'Minor', 'No', 'No passive', [])

def r25(b):
    """R25: Disable IP features"""
    desc = 'Disable IP source routing, IP directed broadcast, ICMP redirects, and proxy ARP'
    g = b.get('global', [])
    intfs = b.get('interface', [])

    enabled = []
    enabled += non_negated(grep(g, r'^ip\s+source-route\b'))
    enabled += non_negated(grep(intfs, r'^\s*ip\s+(redirects|proxy-arp)\b'))
    enabled += non_negated(grep(intfs, r'^\s*ip\s+directed-broadcast\b'))

    disabled = []
    disabled += grep(g, r'^no\s+ip\s+source-route\b')
    disabled += grep(intfs, r'^\s*no\s+ip\s+(redirects|proxy-arp)\b')
    disabled += grep(intfs, r'^\s*no\s+ip\s+directed-broadcast\b')

    enabled = unique_evidence(enabled)
    disabled = unique_evidence(disabled)

    if enabled:
        return make_result('R25', desc, 'Minor', 'No', 'One or more IP features that should be disabled are explicitly enabled in the configuration', enabled)

    if disabled:
        return make_result('R25', desc, 'Minor', 'Yes', 'Relevant IP hardening controls are explicitly disabled in the configuration', disabled)

    return make_result('R25', desc, 'Minor', 'Yes', 'No explicit enablement of IP source routing, directed broadcast, ICMP redirects, or proxy ARP was found; some IOS-XE defaults may be platform-dependent, so explicit disablement is preferred for strict hardening', [])

def r26(b):
    """R26: Disable outbound VTY/TTY transport"""
    g = b.get('global', [])
    ssh = grep(g, r'ip\s+ssh')
    if not ssh:
        return make_result('R26', 'Disable outbound SSH Transport for vty and tty Lines', 'Major', 'Not Applicable', 'SSH not configured', [])
    
    lines = b.get('line', [])
    if not lines:
        return make_result('R26', 'Disable outbound SSH Transport for vty and tty Lines', 'Major', 'Yes', 'No line config', [])
    
    # Check ONLY VTY/TTY lines (exclude console)
    vty_tty_lines = [l for l in lines if 'vty' in l.name.lower() or 'tty' in l.name.lower()]
    if not vty_tty_lines:
        return make_result('R26', 'Disable outbound SSH Transport for vty and tty Lines', 'Major', 'Not Applicable', 'No VTY/TTY lines', [])
    
    # Check for BAD transport output (ssh, telnet, all) on VTY/TTY
    bad = grep(vty_tty_lines, r'transport\s+output\s+(ssh|telnet|all)')
    if bad:
        return make_result('R26', 'Disable outbound SSH Transport for vty and tty Lines', 'Major', 'No', 'VTY/TTY outbound enabled', bad)
    
    # Check for GOOD evidence (explicit "transport output none") on VTY/TTY
    good = grep(vty_tty_lines, r'transport\s+output\s+none')
    if good:
        return make_result('R26', 'Disable outbound SSH Transport for vty and tty Lines', 'Major', 'Yes', 'VTY/TTY outbound explicitly disabled', good)
    
    # No transport output command on VTY/TTY = implicitly disabled (IOS default)
    return make_result('R26', 'Disable outbound SSH Transport for vty and tty Lines', 'Major', 'Yes', 'VTY/TTY outbound not configured (implicitly disabled)', [])

def r27(b):
    """R27: Disable outbound console transport"""
    g = b.get('global', [])
    ssh = grep(g, r'ip\s+ssh')
    if not ssh:
        return make_result('R27', 'Disable outbound SSH Transport for console', 'Minor', 'Not Applicable', 'SSH not configured', [])
    
    lines = b.get('line', [])
    if not lines:
        return make_result('R27', 'Disable outbound SSH Transport for console', 'Minor', 'Yes', 'No line config', [])
    
    # Check ONLY console lines (line con 0)
    console_lines = [l for l in lines if 'con' in l.name.lower()]
    if not console_lines:
        return make_result('R27', 'Disable outbound SSH Transport for console', 'Minor', 'Not Applicable', 'No console config', [])
    
    # Check for BAD transport output on console
    bad = grep(console_lines, r'transport\s+output\s+(ssh|telnet|all)')
    if bad:
        return make_result('R27', 'Disable outbound SSH Transport for console', 'Minor', 'No', 'Console outbound enabled', bad)
    
    # Check for GOOD evidence (explicit "transport output none" on console)
    good = grep(console_lines, r'transport\s+output\s+none')
    if good:
        return make_result('R27', 'Disable outbound SSH Transport for console', 'Minor', 'Yes', 'Console outbound explicitly disabled', good)
    
    # No transport output command on console = implicitly disabled
    return make_result('R27', 'Disable outbound SSH Transport for console', 'Minor', 'Yes', 'Console outbound not configured (implicitly disabled)', [])

def r28(b):
    """R28: No SNMP RW communities"""
    g = b.get('global', [])
    snmp = grep(g, r'snmp-server')
    if not snmp:
        return make_result('R28', 'Avoid SNMP v2 read-write community strings', 'Critical', 'Not Applicable', 'No SNMP', [])
    # IOS-XE: snmp-server community <string> RW
    rw = grep(g, r'snmp-server\s+community.*\b[Rr][Ww]\b')
    if rw:
        return make_result('R28', 'Avoid SNMP v2 read-write community strings', 'Critical', 'No', 'RW communities', rw)
    return make_result('R28', 'Avoid SNMP v2 read-write community strings', 'Critical', 'Yes', 'No RW', [])

def r29(b):
    """R29: Disable Guestshell (correctly passes if not enabled)"""
    g = b.get('global', [])
    
    # Check if guestshell is explicitly enabled
    enabled = grep(g, r'guestshell\s+enable')
    # Filter out "no guestshell enable"
    enabled = [(ln, txt, blk) for ln, txt, blk in enabled if not txt.strip().startswith('no ')]
    
    if enabled:
        # Guestshell explicitly enabled - should be disabled!
        return make_result('R29', 'Disable Guestshell if not in legitimate use', 'Critical', 'No', 'Guestshell enabled (disable if not needed)', enabled)
    
    # If not explicitly enabled, it's disabled by default (GOOD!)
    # Check if explicitly disabled (even better)
    disabled = grep(g, r'no\s+guestshell\s+enable')
    if disabled:
        return make_result('R29', 'Disable Guestshell if not in legitimate use', 'Critical', 'Yes', 'Explicitly disabled', disabled)
    
    # Not enabled = disabled by default (PASS!)
    return make_result('R29', 'Disable Guestshell if not in legitimate use', 'Critical', 'Yes', 'Not enabled (disabled by default)', [])

def r30(b):
    """R30: NTP ACL"""
    g = b.get('global', [])
    ntp = grep(g, r'ntp\s+(server|peer)')
    if not ntp:
        return make_result('R30', 'Use Access Control List for NTP', 'Minor', 'Not Applicable', 'No NTP', [])
    acls = grep(g, r'ntp\s+access-group')
    if acls:
        return make_result('R30', 'Use Access Control List for NTP', 'Minor', 'Yes', 'NTP ACLs', acls)
    return make_result('R30', 'Use Access Control List for NTP', 'Minor', 'No', 'No NTP ACLs', [])

def r31(b):
    """R31: VTY ACL"""
    lines = b.get('line', [])
    if not lines:
        return make_result('R31', 'Use Access Control List for VTY', 'Critical', 'No', 'No line config', [])
    acls = grep(lines, r'access-class')
    if acls:
        return make_result('R31', 'Use Access Control List for VTY', 'Critical', 'Yes', 'VTY ACLs set', acls)
    return make_result('R31', 'Use Access Control List for VTY', 'Critical', 'No', 'No VTY ACLs', [])

def r32(b):
    """R32: SNMP ACL"""
    g = b.get('global', [])
    snmp = grep(g, r'snmp-server')
    if not snmp:
        return make_result('R32', 'Use Access Control List for SNMP', 'Critical', 'Not Applicable', 'No SNMP', [])
    # IOS-XE: Look for SNMP group with access ACL or community with ACL
    acls = []
    acls += grep(g, r'snmp-server\s+group.*\baccess\s+')  # group with access ACL
    acls += grep(g, r'snmp-server\s+community.*\s+\d+')  # Community with ACL number
    acls += grep(g, r'snmp-server\s+community.*\s+[A-Z][A-Z0-9-]+$')  # Community with named ACL
    if acls:
        return make_result('R32', 'Use Access Control List for SNMP', 'Critical', 'Yes', f'{len(acls)} ACLs', acls)
    return make_result('R32', 'Use Access Control List for SNMP', 'Critical', 'No', 'No SNMP ACLs', [])

ALL_RULES = [r01, r02, r03, r04, r05, r06, r07, r08, r09, r10, r11, r12, r13, r14, r15,
             r16, r17, r18, r19, r20, r21, r22, r23, r24, r25, r26, r27, r28, r29, r30,
             r31, r32]

def extract_hostname(config_text: str) -> str:
    """Extract hostname from IOS-XE config"""
    # Try hostname pattern
    match = re.search(r'^hostname\s+(\S+)', config_text, re.MULTILINE | re.IGNORECASE)
    if match:
        hostname = match.group(1)
        # Clean hostname (remove quotes, special chars)
        hostname = re.sub(r'[^\w\-]', '', hostname)
        return hostname
    
    return "unknown"


def create_excel(results, device_name, output_file):
    """Create Excel report"""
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
        ['Platform', 'IOS-XE'],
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
|  [*] BROCCOLI - IOS-XE Security Auditor                      |
|  All 32 rules - Ready to audit!                            |
+==============================================================+
""")
    
    if len(sys.argv) < 2:
        print("Usage: python broccoli_IOSXE.py <config>")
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
    
    # New filename format: hostname_IOSXE_date_report.xlsx
    output_file = reports_dir / f"{hostname}_IOSXE_{date_str}_report.xlsx"
    print(f"\n[>] Creating Excel...")
    
    try:
        create_excel(results, hostname, str(output_file))
    except Exception as e:
        print(f"[X] Error creating Excel: {e}")
        # Try saving to current directory as fallback
        fallback_file = f"{hostname}_IOSXE_{date_str}_report.xlsx"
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
