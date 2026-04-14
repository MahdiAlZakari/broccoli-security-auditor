#!/usr/bin/env python3
"""
[*] BROCCOLI - IOS-XR Security Auditor
All 31 IOS-XR security rules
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
    parent: str = ""

def parse_config(cfg_text: str) -> Dict[str, List[Block]]:
    """
    Parse IOS-XR config - HIERARCHICAL structure!
    IOS-XR uses indentation to show hierarchy
    Blocks end with "!" at same indent level
    """
    lines = cfg_text.splitlines()
    blocks = {
        'global': [],
        'interface': [],
        'router_bgp': [],
        'router_ospf': [],
        'router_eigrp': [],
        'router_isis': [],
        'line': [],
        'ssh_server': [],
        'aaa': [],
        'snmp_server': [],
        'control_plane': [],
        'tpa': [],
        'tacacs': [],
        'ntp': [],
        'username': []  # ADDED: For local user accounts
    }
    
    global_lines = []
    stack = []  # Stack to track nested contexts
    
    for num, line in enumerate(lines, 1):
        if not line.strip():
            continue
        
        # Calculate indentation level
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        
        # Skip IOS-XR comments (!! is comment, ! alone ends blocks)
        if stripped.startswith('!!'):
            continue
        
        # Handle end of block
        if stripped == '!':
            if stack:
                # Pop contexts back to matching indent
                while stack and stack[-1][2] >= indent:
                    ctx = stack.pop()
                    if ctx[3]:  # Has lines
                        block_type, block_name, _, block_lines, parent = ctx
                        blocks[block_type].append(Block(block_type, block_name, block_lines, parent))
            continue
        
        # Detect new block starts
        new_context = None
        parent_name = stack[-1][1] if stack else ""
        
        # Do not create real interface blocks when "interface ..." appears inside other hierarchies
        in_igp = any(ctx[0] in ['router_ospf', 'router_eigrp', 'router_isis'] for ctx in stack)
        in_control_plane = any(ctx[0] == 'control_plane' for ctx in stack)
        in_tpa = any(ctx[0] == 'tpa' for ctx in stack)

        if stripped.startswith('interface ') and not in_igp and not in_control_plane and not in_tpa:
            intf_name = stripped.split()[1] if len(stripped.split()) > 1 else "unknown"
            new_context = ('interface', intf_name, indent, [(num, line)], parent_name)
        
        elif stripped.startswith('router bgp '):
            asn = stripped.split()[2] if len(stripped.split()) > 2 else "unknown"
            new_context = ('router_bgp', asn, indent, [(num, line)], parent_name)
        
        elif stripped.startswith('router ospf '):
            pid = stripped.split()[2] if len(stripped.split()) > 2 else "unknown"
            new_context = ('router_ospf', pid, indent, [(num, line)], parent_name)
        
        elif stripped.startswith('router eigrp '):
            asn = stripped.split()[2] if len(stripped.split()) > 2 else "unknown"
            new_context = ('router_eigrp', asn, indent, [(num, line)], parent_name)
        
        elif stripped.startswith('router isis '):
            tag = stripped.split()[2] if len(stripped.split()) > 2 else "unknown"
            new_context = ('router_isis', tag, indent, [(num, line)], parent_name)
        
        elif stripped.startswith('line '):
            line_type = ' '.join(stripped.split()[1:])
            new_context = ('line', line_type, indent, [(num, line)], parent_name)
        
        elif stripped.startswith('ssh server'):
            new_context = ('ssh_server', 'ssh_server', indent, [(num, line)], parent_name)
        
        elif stripped.startswith('aaa'):
            new_context = ('aaa', 'aaa', indent, [(num, line)], parent_name)
        
        elif stripped.startswith('snmp-server'):
            new_context = ('snmp_server', 'snmp_server', indent, [(num, line)], parent_name)
        
        elif stripped.startswith('control-plane'):
            new_context = ('control_plane', 'control_plane', indent, [(num, line)], parent_name)
        
        elif stripped.startswith('tpa'):
            new_context = ('tpa', 'tpa', indent, [(num, line)], parent_name)
        
        elif stripped.startswith('tacacs-server') or stripped.startswith('tacacs '):
            new_context = ('tacacs', 'tacacs', indent, [(num, line)], parent_name)
        
        elif stripped.startswith('ntp'):
            new_context = ('ntp', 'ntp', indent, [(num, line)], parent_name)
        
        elif stripped.startswith('username '):
            # ADDED: Parse username blocks properly
            username = stripped.split()[1] if len(stripped.split()) > 1 else "unknown"
            new_context = ('username', username, indent, [(num, line)], parent_name)
        
        if new_context:
            # Close any contexts at same or higher indent
            while stack and stack[-1][2] >= indent:
                ctx = stack.pop()
                if ctx[3]:
                    block_type, block_name, _, block_lines, parent = ctx
                    blocks[block_type].append(Block(block_type, block_name, block_lines, parent))
            stack.append(new_context)
        else:
            # Add line to current context or global
            if stack:
                stack[-1][3].append((num, line))
            else:
                global_lines.append((num, line))
    
    # Close remaining contexts
    while stack:
        ctx = stack.pop()
        if ctx[3]:
            block_type, block_name, _, block_lines, parent = ctx
            blocks[block_type].append(Block(block_type, block_name, block_lines, parent))
    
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
    note = finalize_note(note, status, evidence, blocks)
    return RuleResult(rid, desc, weight, status, score, note, ev_text, line_nums, blocks, rec)

def finalize_note(note, status, evidence, blocks):
    """Make the note field more explanatory for the Excel report."""
    evidence_count = len(evidence)
    block_count = len(blocks)
    if evidence_count:
        tail = f" Investigated {evidence_count} matching line(s) across {block_count} block(s)."
    else:
        tail = " Investigated the relevant config areas but found no direct matching lines."
    if status == 'Not Applicable':
        tail += " Rule marked Not Applicable based on platform/feature context."
    base = note.strip()
    if base and not base.endswith(('.', '!', '?')):
        base += '.'
    return (base + tail).strip()

def join_evidence(*groups):
    out = []
    for group in groups:
        out.extend(group)
    return unique_evidence(out)

def grep_non_negated(blocks, pattern):
    return non_negated(grep(blocks, pattern))

def grep_in_block_names(blocks, name_pattern, line_pattern=None):
    rx = re.compile(name_pattern, re.IGNORECASE)
    matched = [blk for blk in blocks if rx.search(blk.name)]
    if line_pattern is None:
        out = []
        for blk in matched:
            for ln, txt in blk.lines:
                out.append((ln, txt.strip(), f"{blk.kind}:{blk.name}"))
        return unique_evidence(out)
    return grep(matched, line_pattern)

def has_any(items):
    return bool(items)

def explain_presence(label, items):
    count = len(items)
    return f"{label}: {'found' if count else 'not found'} ({count} line(s))"



def unique_evidence(items):
    """De-duplicate evidence while preserving order."""
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out

def non_negated(items):
    """Keep only non-negated config lines."""
    return [x for x in items if not x[1].strip().lower().startswith('no ')]

def any_non_negated(items):
    return any(not x[1].strip().lower().startswith('no ') for x in items)

# ============================================================================
# ALL 31 IOS-XR SECURITY RULES - BEING VERY CAREFUL!
# ============================================================================

def r01(b):
    """R01: Password hashing - Type 8, 9, or 10"""
    desc = 'For non-reversable password (local accounts)  use Type 8, 9 or 10 hashing'
    username_blocks = b.get('username', [])
    if not username_blocks:
        return make_result('R01', desc, 'Critical', 'No', 'No local user account blocks were found, so compliant non-reversible local password hashing could not be verified', [])

    default_users, plaintext, weak, strong = [], [], [], []
    for ub in username_blocks:
        if re.search(r'^(admin|root|cisco)$', ub.name, re.IGNORECASE):
            default_users.extend([(ln, txt.strip(), f"username:{ub.name}") for ln, txt in ub.lines])
        for ln, txt in ub.lines:
            stripped = txt.strip()
            if re.search(r'\d+\.\d+\.\d+\.\d+', stripped):
                continue
            if re.search(r'^password\s+(0\s+|[^0-9])', stripped, re.IGNORECASE):
                plaintext.append((ln, stripped, f"username:{ub.name}"))
            elif re.search(r'^(secret|password)\s+[567]\b', stripped, re.IGNORECASE):
                weak.append((ln, stripped, f"username:{ub.name}"))
            elif re.search(r'^secret\s+(8|9|10)\b', stripped, re.IGNORECASE):
                strong.append((ln, stripped, f"username:{ub.name}"))

    default_users, plaintext, weak, strong = map(unique_evidence, (default_users, plaintext, weak, strong))
    if default_users:
        return make_result('R01', desc, 'Critical', 'No', 'Default local usernames were found. I investigated only username/local-account contexts and excluded routing neighbor password lines from this rule', default_users)
    if plaintext:
        return make_result('R01', desc, 'Critical', 'No', 'Plaintext or type 0 local account passwords were found after reviewing only local username contexts', plaintext)
    if weak:
        return make_result('R01', desc, 'Critical', 'No', 'Local account credentials were found with weak/reversible types 5/6/7. I excluded non-local contexts such as routing neighbor password lines from this assessment', weak)
    if strong:
        return make_result('R01', desc, 'Critical', 'Yes', f'Only strong local account secrets using type 8/9/10 were found ({len(strong)} matching line(s))', strong)

    sample = []
    for ub in username_blocks:
        sample.extend([(ln, txt.strip(), f"username:{ub.name}") for ln, txt in ub.lines[:2]])
    return make_result('R01', desc, 'Critical', 'No', 'Local user accounts exist but no compliant type 8/9/10 secret was found in those account blocks', unique_evidence(sample[:10]))

def r02(b):
    """R02: Type 6 key encryption"""
    desc = 'For reversable key strings (remote) use Type 6 encryption'
    g = b.get('global', [])
    tac = b.get('tacacs', [])
    remote_key_lines = []
    remote_key_lines += grep(tac + g, r'\btacacs(?:-server)?\b.*\bkey\s+\d+')
    remote_key_lines += grep(tac + g, r'\bradius(?:-server)?\b.*\bkey\s+\d+')
    remote_key_lines += grep(tac + g, r'\bserver-private\b.*\bkey\s+\d+')
    remote_key_lines += grep(tac, r'^\s*key\s+\d+')
    remote_key_lines = [x for x in unique_evidence(remote_key_lines) if 'password' not in x[1].lower()]
    if not remote_key_lines:
        return make_result('R02', desc, 'Critical', 'Not Applicable', 'No reversible remote/shared keys were found in TACACS/RADIUS-style contexts, so this rule is outside current scope', [])
    bad = [x for x in remote_key_lines if not re.search(r'\bkey\s+6\b', x[1], re.IGNORECASE)]
    if bad:
        return make_result('R02', desc, 'Critical', 'No', 'Remote/shared keys were found, but one or more are not using type 6. I limited this review to remote-key contexts and did not treat line passwords or local user passwords as evidence for this rule', bad)
    return make_result('R02', desc, 'Critical', 'Yes', f'All discovered remote/shared keys are using type 6 ({len(remote_key_lines)} matching line(s))', remote_key_lines)

def r03(b):
    """R03: Password strength checking"""
    desc = 'Enable password strength checking'
    g = b.get('global', [])
    disabled = join_evidence(grep(g, r'no\s+password-policy'), grep(g, r'no\s+password\s+strength-check'))
    if disabled:
        return make_result('R03', desc, 'Critical', 'No', 'Password strength checking is explicitly disabled. I did not assume this control is enabled by default on IOS XR', disabled)
    enabled = non_negated(join_evidence(grep(g, r'password-policy'), grep(g, r'password\s+strength-check')))
    if enabled:
        return make_result('R03', desc, 'Critical', 'Yes', 'Password strength checking is explicitly configured in the running configuration, so this is not relying on a default assumption', enabled)
    return make_result('R03', desc, 'Critical', 'No', 'Password strength checking is not explicitly configured. I reviewed the relevant global password-policy keywords and did not assume default enablement', [])

def r04(b):
    """R04: VTY and Console timeout"""
    desc = 'Set VTY and Console EXEC timeout'
    lines = b.get('line', [])

    if not lines:
        return make_result(
            'R04',
            desc,
            'Critical',
            'No',
            'No line configuration blocks were found, so VTY EXEC timeout could not be validated',
            []
        )

    console_blocks = [blk for blk in lines if 'console' in blk.name.lower()]
    vty_blocks = [blk for blk in lines if 'vty' in blk.name.lower() or 'template vty' in blk.name.lower()]

    # VTY is the main required context
    if not vty_blocks:
        return make_result(
            'R04',
            desc,
            'Critical',
            'No',
            'No VTY line configuration blocks were found, so VTY EXEC timeout could not be validated',
            []
        )

    target_blocks = console_blocks + vty_blocks

    # Explicitly disabled timeout anywhere in reviewed contexts = fail
    disabled = grep(target_blocks, r'(exec-timeout|session-timeout)\s+0\s+0')
    if disabled:
        return make_result(
            'R04',
            desc,
            'Critical',
            'No',
            'An EXEC/session timeout is explicitly disabled on one or more reviewed console/VTY contexts',
            disabled
        )

    vty_configured = grep(vty_blocks, r'(exec-timeout|session-timeout)\s+[1-9]\d*')
    console_configured = grep(console_blocks, r'(exec-timeout|session-timeout)\s+[1-9]\d*') if console_blocks else []

    # If VTY has no timeout, fail
    if not vty_configured:
        evidence = grep(vty_blocks, r'line ') or grep(vty_blocks, r'.*')
        return make_result(
            'R04',
            desc,
            'Critical',
            'No',
            'No EXEC/session timeout was found under the reviewed VTY line contexts',
            evidence
        )

    # If console exists but has no timeout, fail
    if console_blocks and not console_configured:
        evidence = vty_configured + grep(console_blocks, r'line ') + grep(console_blocks, r'.*')
        evidence = unique_evidence(evidence)
        return make_result(
            'R04',
            desc,
            'Critical',
            'No',
            'VTY timeout is configured, but console line configuration exists without an EXEC/session timeout',
            evidence
        )

    # Pass:
    # - VTY timeout exists
    # - no 0 0 disablement
    # - console either also has timeout, or console does not exist
    evidence = unique_evidence(vty_configured + console_configured)

    if console_blocks:
        note = 'EXEC/session timeout is configured for both VTY and console contexts, and no 0 0 disablement was found'
    else:
        note = 'EXEC/session timeout is configured for VTY contexts; no console line configuration was found, so compliance was evaluated based on VTY settings only'

    return make_result(
        'R04',
        desc,
        'Critical',
        'Yes',
        note,
        evidence
    )

def r05(b):
    """R05: Secure protocols"""
    desc = 'Enable SSH, SCP/SFTP (Where applicable), or HTTPS (Where applicable) protocols (Disable unencrypted protocols Telnet/FTP/HTTP)'
    g = b.get('global', [])
    ssh = b.get('ssh_server', [])
    lines = b.get('line', [])
    all_cfg = g + ssh + lines
    insecure = []
    insecure += grep(all_cfg, r'\btelnet\s+(server|ipv4|ipv6)\b')
    insecure += grep(lines, r'transport\s+input\s+.*\btelnet\b')
    insecure += grep(lines, r'transport\s+input\s+all\b')
    insecure += grep(lines, r'transport\s+output\s+.*\btelnet\b')
    for pat in [r'\bip\s+ftp\s+source-interface\b', r'\bftp\s+client\b', r'\bftp\s+username\b', r'\bftp\s+password\b', r'\bftp\s+server\b', r'\bcopy\s+ftp:', r'\bsource\s+ftp:', r'\bdestination\s+ftp:']:
        insecure += grep(all_cfg, pat)
    insecure += grep_non_negated(all_cfg, r'^\s*http\s+server\b(?!\s+ssl)')
    insecure = unique_evidence(non_negated(insecure))
    ssh_secure = grep_non_negated(all_cfg, r'\bssh\s+server(?:\s+v2)?\b')
    scp_secure = grep_non_negated(all_cfg, r'\bscp\s+server\b')
    https_secure = grep_non_negated(all_cfg, r'\b(http\s+server\s+ssl|https\s+server)\b')
    secure = join_evidence(ssh_secure, scp_secure, https_secure)
    if insecure:
        return make_result('R05', desc, 'Critical', 'No', 'Insecure protocol exposure was found. I investigated actual service/use patterns for Telnet, FTP, and plain HTTP rather than simple keyword references', join_evidence(insecure, secure[:10]))
    if secure:
        return make_result('R05', desc, 'Critical', 'Yes', 'Secure protocol evidence was found and no Telnet/FTP/plain HTTP exposure was detected in the reviewed contexts', secure)
    return make_result('R05', desc, 'Critical', 'No', 'No explicit secure protocol evidence was found, and the rule cannot be passed by assumption', [])

def r06(b):
    """R06: Management Plane Protection"""
    cp = b.get('control_plane', [])
    desc = 'Enable Management Plane Protection (SSH, SNMP, NTP, Netconf, TFTP, XML, HTTP/HTTPS)'

    if not cp:
        return make_result(
            'R06', desc, 'Critical', 'No',
            'Management plane protection not configured: no control-plane block found',
            []
        )

    mgmt_plane = grep(cp, r'\bmanagement-plane\b')
    inband = grep(cp, r'^\s*inband\b')
    iface_scope = grep(cp, r'^\s*interface\s+')
    allow_lines = grep(cp, r'^\s*allow\s+')

    peer_lines = []
    peer_lines += grep(cp, r'^\s*allow\s+(ssh|snmp|ntp|netconf|tftp|xml|http|https)\s+peer\b')
    peer_lines += grep(cp, r'^\s*allow\s+peer\s+(ssh|snmp|ntp|netconf|tftp|xml|http|https)\b')

    protocol_lines = []
    protocol_lines += grep(cp, r'^\s*allow\s+(ssh|snmp|ntp|netconf|tftp|xml|http|https)\b')
    protocol_lines += grep(cp, r'^\s*allow\s+peer\s+(ssh|snmp|ntp|netconf|tftp|xml|http|https)\b')
    protocol_lines = unique_evidence(protocol_lines + peer_lines)

    addr_lines = []
    addr_lines += grep(cp, r'^\s*address\s+ipv4\s+\S+')
    addr_lines += grep(cp, r'^\s*address\s+ipv6\s+\S+')
    addr_lines = unique_evidence(addr_lines)

    insecure_proto = [x for x in protocol_lines if re.search(r'\b(http|tftp)\b', x[1], re.IGNORECASE)]
    conditional_proto = [x for x in protocol_lines if re.search(r'\b(xml|https)\b', x[1], re.IGNORECASE)]
    secure_proto = [x for x in protocol_lines if re.search(r'\b(ssh|snmp|ntp|netconf)\b', x[1], re.IGNORECASE)]

    evidence = unique_evidence(mgmt_plane + inband + iface_scope + allow_lines + protocol_lines + addr_lines)

    if insecure_proto:
        return make_result(
            'R06', desc, 'Critical', 'Yes',
            f'Management Plane Protection configured but note that insecure management protocols are allowed under management-plane ({len(insecure_proto)} instance(s)); HTTP/TFTP should not be exposed here',
            unique_evidence(evidence + insecure_proto)
        )

    if mgmt_plane and protocol_lines and addr_lines:
        note_parts = []
        if secure_proto:
            note_parts.append(f'{len(secure_proto)} secure protocol allow line(s) validated')
        if conditional_proto:
            note_parts.append(f'{len(conditional_proto)} conditional protocol line(s) found (HTTPS/XML) and treated as acceptable only because peer/address restriction is present')
        note_parts.append(f'{len(addr_lines)} source restriction line(s) found')
        return make_result(
            'R06', desc, 'Critical', 'Yes',
            'Management Plane Protection configured: ' + '; '.join(note_parts),
            evidence
        )

    if mgmt_plane and protocol_lines and not addr_lines:
        return make_result(
            'R06', desc, 'Critical', 'No',
            'Partial Management Plane Protection configuration found: protocol allow statements exist, but no source address restriction was validated',
            evidence
        )

    if mgmt_plane and (allow_lines or iface_scope or inband):
        return make_result(
            'R06', desc, 'Critical', 'No',
            'Partial Management Plane Protection configuration found, but no clear protected protocol restriction could be validated',
            evidence
        )

    return make_result(
        'R06', desc, 'Critical', 'No',
        'Management plane protection not configured: control-plane exists but no usable management-plane protections were found',
        evidence
    )

def r07(b):
    """R07: Remote AAA"""
    desc = 'Deploy remote AAA server (TACACS and/or Radius)'
    aaa = b.get('aaa', [])
    g = b.get('global', [])
    tacacs_blocks = b.get('tacacs', [])
    method_refs = join_evidence(grep(aaa + g, r'aaa\s+(authentication|authorization|accounting).*group\s+(tacacs|radius)'), grep(aaa + g, r'aaa\s+group\s+server\s+tacacs\+'), grep(aaa + g, r'aaa\s+group\s+server\s+radius'))
    server_defs = join_evidence(grep(tacacs_blocks + g, r'tacacs-server\s+host'), grep(tacacs_blocks + g, r'\bserver\s+\d+\.'), grep(g, r'radius-server\s+host'))
    if method_refs and server_defs:
        return make_result('R07', desc, 'Critical', 'Yes', 'Remote AAA appears fully implemented because both AAA method/group references and backend server definitions were found', join_evidence(method_refs, server_defs))
    partial = join_evidence(method_refs, server_defs)
    if partial:
        return make_result('R07', desc, 'Critical', 'No', 'Remote AAA is only partially evidenced. I looked for both AAA method/group usage and actual TACACS/RADIUS server definitions, and only one side of that control is present', partial)
    return make_result('R07', desc, 'Critical', 'No', 'No remote AAA method/group usage or server definitions were found', [])

def r08(b):
    """R08: SNMPv3 only"""
    desc = 'Use SNMPv3, avoid using SNMPv2c or SNMPv1'
    g = b.get('global', [])
    snmp = b.get('snmp_server', [])
    communities = grep_non_negated(g + snmp, r'snmp-server\s+community')
    v3 = grep_non_negated(g + snmp, r'snmp-server\s+user')
    if communities:
        return make_result('R08', desc, 'Critical', 'No', 'SNMP community strings were found, which indicates v1/v2c exposure regardless of whether SNMPv3 users also exist', join_evidence(communities, v3[:10]))
    if v3:
        return make_result('R08', desc, 'Critical', 'Yes', 'SNMPv3 user configuration was found and no SNMP community strings were detected in the reviewed SNMP contexts', v3)
    return make_result('R08', desc, 'Critical', 'No', 'No SNMPv3 user configuration was found, so compliant SNMPv3-only operation could not be verified', [])

def r09(b):
    """R09: AAA Accounting"""
    aaa = b.get('aaa', [])
    g = b.get('global', [])
    acct = grep(aaa + g, r'aaa\s+accounting')
    if acct:
        return make_result('R09', 'Use AAA Accounting', 'Critical', 'Yes', 'Accounting configured', acct)
    return make_result('R09', 'Use AAA Accounting', 'Critical', 'No', 'No accounting', [])

def r10(b):
    """R10: Remote syslog"""
    desc = 'Use remote syslog server for log collection/corelation'
    g = b.get('global', [])
    servers = join_evidence(grep(g, r'logging\s+\d+\.\d+\.\d+\.\d+'), grep(g, r'logging\s+[A-Za-z][^\n]*\b(vrf|port)\b'))
    bad_local = [x for x in servers if re.search(r'\b127\.0\.0\.1\b|\blocalhost\b', x[1], re.IGNORECASE)]
    if bad_local and len(servers) == len(bad_local):
        return make_result('R10', desc, 'Major', 'No', 'Only local/loopback logging destinations were found; no remote syslog destination could be confirmed', bad_local)
    if servers:
        return make_result('R10', desc, 'Major', 'Yes', 'Remote syslog destinations were found in the reviewed logging configuration', [x for x in servers if x not in bad_local] or servers)
    return make_result('R10', desc, 'Major', 'No', 'No remote syslog destination was found', [])

def r11(b):
    """R11: Secure logging"""
    desc = 'Use Secure logging'
    g = b.get('global', [])
    secure = join_evidence(grep_non_negated(g, r'logging.*\bvrf\b'), grep_non_negated(g, r'logging\s+source-interface'))
    if secure:
        return make_result('R11', desc, 'Major', 'Yes', 'Logging security/hardening indicators such as VRF binding and/or source-interface were found', secure)
    return make_result('R11', desc, 'Major', 'No', 'Remote logging hardening indicators such as VRF binding or logging source-interface were not found', [])

def r12(b):
    """R12: Logging level informational"""
    desc = 'Use logging level "informational"'
    g = b.get('global', [])
    info = []
    info += grep(g, r'logging\s+(trap|buffered|monitor|console).*informational')
    info += grep(g, r'logging\s+(trap|buffered|monitor|console).*\binfo\b')
    info += grep(g, r'logging\s+(trap|buffered|monitor|console).*\s6(\s|$)')
    info += grep(g, r'logging\s+informational')
    info += grep(g, r'logging\s+\d+\.\d+\.\d+\.\d+.*severity\s+informational')
    info += grep(g, r'logging\s+\d+\.\d+\.\d+\.\d+.*severity\s+info\b')
    info += grep(g, r'logging\s+\d+\.\d+\.\d+\.\d+.*severity\s+6\b')
    info += grep(g, r'logging\s+severity\s+(informational|info)\b')
    info = unique_evidence(info)
    if info:
        return make_result('R12', desc, 'Major', 'Yes', 'Logging severity was explicitly reviewed for informational/info/level-6 patterns and compliant evidence was found', info)
    return make_result('R12', desc, 'Major', 'No', 'No explicit informational/info/level-6 logging severity setting was found', [])

def r13(b):
    """R13: Logging source interface"""
    desc = 'Configure logging source interface'
    g = b.get('global', [])
    source = grep_non_negated(g, r'logging\s+source-interface')
    if source:
        return make_result('R13', desc, 'Major', 'Yes', 'A logging source interface is explicitly configured', source)
    return make_result('R13', desc, 'Major', 'No', 'No logging source-interface statement was found', [])

def r14(b):
    """R14: Logging timestamps"""
    desc = 'Configure logging timestamps log datetime localtime msec'
    g = b.get('global', [])
    ts = grep_non_negated(g, r'service\s+timestamps\s+log\s+datetime')
    if ts:
        return make_result('R14', desc, 'Major', 'Yes', 'Logging timestamp configuration is present. I specifically checked for service timestamps log datetime style configuration', ts)
    return make_result('R14', desc, 'Major', 'No', 'No explicit logging timestamp configuration was found', [])

def r15(b):
    """R15: Avoid using HTTP/HTTPS web server feature"""
    desc = 'Avoid using HTTP/HTTPS web server feature'
    g = b.get('global', [])
    findings = join_evidence(grep_non_negated(g, r'\bhttp\s+server\b'), grep_non_negated(g, r'\bxml\s+agent\b'))
    if findings:
        return make_result('R15', desc, 'Major', 'No', 'Web/XML management exposure was found. I reviewed both HTTP server and XML agent style controls because they increase device management attack surface', findings)
    return make_result('R15', desc, 'Major', 'Yes', 'No HTTP server or XML agent management exposure was found in the reviewed global configuration', [])

def r16(b):
    """R16: Traffic Protection for TPA"""
    tpa = b.get('tpa', [])
    desc = 'Limit Third Party Application (TPA) access via Traffic Protection <If Applicable>'

    if not tpa:
        return make_result('R16', desc, 'Critical', 'Not Applicable', 'TPA not configured', [])

    allow_lines = grep(tpa, r'^\s*allow\s+')
    protocol_lines = []
    protocol_lines += grep(tpa, r'^\s*allow\s+(ssh|https|snmp)\b')
    protocol_lines += grep(tpa, r'^\s*allow\s+peer\s+(ssh|https|snmp)\b')
    addr_lines = []
    addr_lines += grep(tpa, r'^\s*address\s+ipv4\s+\S+')
    addr_lines += grep(tpa, r'^\s*address\s+ipv6\s+\S+')
    deny_or_default = grep(tpa, r'\b(default-action|deny|drop)\b')

    insecure = grep(tpa, r'^\s*allow\s+(http|tftp)\b')
    evidence = unique_evidence(allow_lines + protocol_lines + addr_lines + deny_or_default + insecure)

    if insecure:
        return make_result('R16', desc, 'Critical', 'No', 'TPA traffic protection includes insecure allowed protocols (HTTP/TFTP)', evidence)

    if protocol_lines and addr_lines:
        return make_result('R16', desc, 'Critical', 'Yes', f'TPA traffic protection configured: {len(protocol_lines)} protected protocol line(s) and {len(addr_lines)} source restriction line(s) validated', evidence)

    if protocol_lines or allow_lines or deny_or_default:
        return make_result('R16', desc, 'Critical', 'No', 'TPA configured but traffic protection is incomplete; protocol or source restriction evidence is missing', evidence)

    return make_result('R16', desc, 'Critical', 'No', 'TPA present but no traffic protection rules were validated', evidence)

def r17(b):
    """R17: Traffic Protection with Linux networking"""
    desc = 'Traffic Protection must be enabled if Linux networking is used'
    tpa = b.get('tpa', [])
    if not tpa:
        return make_result('R17', desc, 'Critical', 'Not Applicable', 'No TPA/Linux networking context was found, so this rule is not currently in scope', [])
    protections = join_evidence(grep(tpa, r'^\s*allow\b'), grep(tpa, r'\b(default-action|deny|drop)\b'))
    if protections:
        return make_result('R17', desc, 'Critical', 'Yes', 'Linux networking / TPA context is present and traffic protection controls were also found in that same area', protections)
    return make_result('R17', desc, 'Critical', 'No', 'Linux networking / TPA context is present but no traffic protection controls were found there', [])

def r18(b):
    """R18: NTP authentication"""
    desc = 'Use NTP authentication'
    g = b.get('global', [])
    ntp_blk = b.get('ntp', [])
    ntp_cfg = join_evidence(grep(g + ntp_blk, r'\bntp\s+(server|peer)\b'), grep(ntp_blk, r'^\s*(server|peer)\s+'))
    if not ntp_cfg:
        return make_result('R18', desc, 'Major', 'Not Applicable', 'No NTP server/peer configuration was found, so this rule is not in scope', [])
    auth = non_negated(join_evidence(grep(g + ntp_blk, r'\bntp\s+authenticate\b'), grep(ntp_blk, r'^\s*authenticate\s*$')))
    keys = non_negated(join_evidence(grep(g + ntp_blk, r'\bntp\s+authentication-key\b'), grep(ntp_blk, r'^\s*authentication-key\b')))
    trusted = non_negated(join_evidence(grep(g + ntp_blk, r'\bntp\s+trusted-key\b'), grep(ntp_blk, r'^\s*trusted-key\b')))
    key_refs = join_evidence(grep(g + ntp_blk, r'\bkey\s+\d+\b'), grep(g + ntp_blk, r'\bauthentication-key\s+\d+\b'))
    if auth and keys and trusted:
        return make_result('R18', desc, 'Major', 'Yes', 'NTP authentication was investigated end-to-end: NTP peers/servers exist, authentication is enabled, key material exists, and trusted-key statements were found', join_evidence(ntp_cfg, auth, keys, trusted, key_refs))
    partial = join_evidence(ntp_cfg, auth, keys, trusted, key_refs)
    if partial:
        missing = []
        if not auth: missing.append('authenticate')
        if not keys: missing.append('authentication-key')
        if not trusted: missing.append('trusted-key')
        return make_result('R18', desc, 'Major', 'No', 'NTP is configured but authentication is incomplete. Missing element(s): ' + ', '.join(missing), partial)
    return make_result('R18', desc, 'Major', 'No', 'NTP peers/servers were found without supporting authentication evidence', ntp_cfg)

def r19(b):
    """R19: BGP TTL security"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R19', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'Not Applicable', 'No BGP', [])
    ttl = grep(bgp, r'ttl-security')
    if ttl:
        return make_result('R19', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'Yes', 'TTL set', ttl)
    return make_result('R19', 'Configure BGP Time-to-Live-based security protection', 'Minor', 'No', 'No TTL', [])

def r20(b):
    """R20: BGP TCP-AO"""
    desc = 'Authenticate BGP peer sessions with TCP AO (not MD5)'
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R20', desc, 'Minor', 'Not Applicable', 'No BGP process block was found, so BGP session authentication is not in scope', [])
    md5 = join_evidence(grep(bgp, r'\bneighbor\b.*\bpassword\b'), grep(bgp, r'\bpassword\s+encrypted\b'))
    if md5:
        return make_result('R20', desc, 'Minor', 'No', 'Legacy password/MD5-style BGP authentication was found. I specifically checked for TCP-AO instead of accepting generic BGP password statements', md5)
    tcp_ao = join_evidence(grep(bgp, r'tcp\s+ao'), grep(bgp, r'tcp-ao'))
    if tcp_ao:
        return make_result('R20', desc, 'Minor', 'Yes', 'TCP-AO evidence was found in the reviewed BGP context and no MD5-style neighbor password statements were seen', tcp_ao)
    return make_result('R20', desc, 'Minor', 'No', 'No BGP authentication evidence was found; neither TCP-AO nor explicit MD5/password statements were present', [])

def r21(b):
    """R21: BGP max prefix"""
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R21', 'Set BGP maximum prefixes', 'Minor', 'Not Applicable', 'No BGP', [])
    mp = grep(bgp, r'maximum-prefix')
    if mp:
        return make_result('R21', 'Set BGP maximum prefixes', 'Minor', 'Yes', f'{len(mp)} set', mp)
    return make_result('R21', 'Set BGP maximum prefixes', 'Minor', 'No', 'Not set', [])

def r22(b):
    """R22: BGP filtering IPv4 with RPL"""
    desc = 'Filter iBGP prefixes with RPL policies for IPv4'
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R22', desc, 'Minor', 'Not Applicable', 'No BGP process block was found, so IPv4 RPL filtering is not in scope', [])
    ipv4_context = grep(bgp, r'address-family\s+ipv4')
    rpl = grep_non_negated(bgp, r'route-policy')
    if ipv4_context and rpl:
        return make_result('R22', desc, 'Minor', 'Yes', 'IPv4 BGP context and route-policy evidence were both found', join_evidence(ipv4_context, rpl))
    if rpl:
        return make_result('R22', desc, 'Minor', 'No', 'Route-policy statements were found, but IPv4-specific BGP context could not be confidently correlated from the reviewed lines', rpl)
    return make_result('R22', desc, 'Minor', 'No', 'No route-policy evidence was found for IPv4 BGP filtering', [])

def r23(b):
    """R23: BGP filtering IPv6 with RPL"""
    desc = 'Filter iBGP prefixes with RPL policies for IPv6'
    bgp = b.get('router_bgp', [])
    if not bgp:
        return make_result('R23', desc, 'Minor', 'Not Applicable', 'No BGP process block was found, so IPv6 RPL filtering is not in scope', [])
    ipv6_context = grep(bgp, r'address-family\s+ipv6')
    rpl = grep_non_negated(bgp, r'route-policy')
    if ipv6_context and rpl:
        return make_result('R23', desc, 'Minor', 'Yes', 'IPv6 BGP context and route-policy evidence were both found', join_evidence(ipv6_context, rpl))
    if rpl:
        return make_result('R23', desc, 'Minor', 'No', 'Route-policy statements were found, but IPv6-specific BGP context could not be confidently correlated from the reviewed lines', rpl)
    return make_result('R23', desc, 'Minor', 'No', 'No route-policy evidence was found for IPv6 BGP filtering', [])

def r24(b):
    """R24: IGP authentication"""
    desc = 'Authenticate IGP peer sessions with MD5'
    ospf = b.get('router_ospf', [])
    eigrp = b.get('router_eigrp', [])
    isis = b.get('router_isis', [])
    interfaces = b.get('interface', [])
    if not (ospf or eigrp or isis):
        return make_result('R24', desc, 'Minor', 'Not Applicable', 'No supported IGP process block was found, so IGP authentication is not in scope', [])
    auth = join_evidence(
        grep(ospf, r'authentication\s+message-digest'),
        grep(ospf, r'message-digest-key'),
        grep(ospf, r'authentication.*key-chain'),
        grep(interfaces, r'ospf\s+authentication\s+message-digest'),
        grep(interfaces, r'ospf\s+authentication.*key'),
        grep(eigrp, r'authentication\s+mode\s+md5'),
        grep(eigrp, r'authentication.*key-chain'),
        grep(isis, r'authentication.*key-chain'),
        grep(isis, r'(lsp-password|hello-password|interface-password)'),
        grep(interfaces, r'isis\s+authentication.*(key-chain|password)')
    )
    if auth:
        return make_result('R24', desc, 'Minor', 'Yes', 'IGP authentication evidence was found after reviewing OSPF/EIGRP/ISIS process and interface contexts', auth)
    return make_result('R24', desc, 'Minor', 'No', 'No IGP authentication evidence was found in the reviewed process/interface contexts', [])

def r25(b):
    """R25: Passive interfaces"""
    desc = 'Use Passive Interface on interfaces where no protocol adjacency is needed'
    ospf = b.get('router_ospf', [])
    eigrp = b.get('router_eigrp', [])
    isis = b.get('router_isis', [])
    interfaces = b.get('interface', [])
    if not (ospf or eigrp or isis):
        return make_result('R25', desc, 'Minor', 'Not Applicable', 'No supported IGP process block was found, so passive-interface review is not in scope', [])
    passive = join_evidence(grep(ospf + eigrp + isis, r'passive'), grep(interfaces, r'passive\s+enable'), grep(interfaces, r'(ospf|isis).*passive'))
    if passive:
        return make_result('R25', desc, 'Minor', 'Yes', 'Passive-interface evidence was found in the reviewed routing/interface contexts', passive)
    return make_result('R25', desc, 'Minor', 'No', 'No passive-interface evidence was found', [])

def r26(b):
    """R26: Disable IP source routing, IP directed broadcast, ICMP redirects, and proxy ARP"""
    intfs = b.get('interface', [])
    desc = 'Disable IP source routing, IP directed broadcast, ICMP redirects, and proxy ARP'

    disabled = []
    enabled = []

    feature_rx = re.compile(
        r'^\s*ipv4\s+(redirects|proxy-arp|source-route|directed-broadcast)\b',
        re.IGNORECASE
    )

    disable_rx = re.compile(
        r'^\s*ipv4\s+(redirects|proxy-arp|source-route|directed-broadcast)\s+disable\b',
        re.IGNORECASE
    )

    for block in intfs:
        for ln, txt in block.lines:
            line = txt.strip()

            if disable_rx.search(line):
                disabled.append((ln, line, f"{block.kind}:{block.name}"))

            elif feature_rx.search(line):
                enabled.append((ln, line, f"{block.kind}:{block.name}"))

    disabled = unique_evidence(disabled)
    enabled = unique_evidence(enabled)

    # ❌ If any explicitly enabled → FAIL
    if enabled:
        return make_result(
            'R26',
            desc,
            'Minor',
            'No',
            'One or more IP features that should be disabled are explicitly enabled in interface context',
            enabled
        )

    # ✅ Strong compliance (explicit disable)
    if disabled:
        return make_result(
            'R26',
            desc,
            'Minor',
            'Yes',
            f'All detected IP feature controls are explicitly disabled in interface context ({len(disabled)} disable line(s) found)',
            disabled
        )

    # ⚠️ Implicit compliance (default behavior)
    return make_result(
        'R26',
        desc,
        'Minor',
        'Yes',
        (
            'No explicit enablement of IP source routing, directed broadcast, ICMP redirects, or proxy ARP was found. '
            'Some of these features rely on platform default behavior in IOS XR; explicit configuration is recommended for strict hardening.'
        ),
        []
    )

def r27(b):
    """R27: No SNMP RW communities"""
    desc = 'Avoid SNMP V2 read-write community strings'
    g = b.get('global', [])
    snmp = b.get('snmp_server', [])
    snmp_cfg = grep_non_negated(g + snmp, r'snmp-server')
    if not snmp_cfg:
        return make_result('R27', desc, 'Major', 'Not Applicable', 'No SNMP configuration was found, so read-write community review is not in scope', [])
    rw = grep_non_negated(g + snmp, r'snmp-server\s+community.*\b[Rr][Ww]\b')
    if rw:
        return make_result('R27', desc, 'Major', 'No', 'SNMP read-write community strings were found', rw)
    return make_result('R27', desc, 'Major', 'Yes', 'SNMP is present but no read-write community strings were found in the reviewed SNMP contexts', snmp_cfg[:10])

def r28(b):
    """R28: Disable outbound VTY/TTY transport"""
    desc = 'Diable outbound SSH Transport for vty and tty Lines'
    lines = b.get('line', [])
    g = b.get('global', [])
    ssh_blk = b.get('ssh_server', [])
    ssh = grep_non_negated(g + ssh_blk, r'\bssh\s+server\b')
    if not ssh:
        return make_result('R28', desc, 'Major', 'Not Applicable', 'SSH server is not configured, so outbound SSH transport on VTY/TTY lines is not currently in scope', [])
    vty_tty = [l for l in lines if 'vty' in l.name.lower() or 'tty' in l.name.lower() or 'template vty' in l.name.lower()]
    if not vty_tty:
        return make_result('R28', desc, 'Major', 'Not Applicable', 'No VTY/TTY line blocks were found', [])
    bad = grep(vty_tty, r'transport\s+output\s+(?!none\b).+')
    if bad:
        return make_result('R28', desc, 'Major', 'No', 'Outbound transport is configured on one or more VTY/TTY lines. I reviewed only those line contexts, not console lines, for this rule', bad)
    good = grep(vty_tty, r'transport\s+output\s+none\b')
    if good:
        return make_result('R28', desc, 'Major', 'Yes', 'Outbound transport is explicitly disabled on VTY/TTY lines', good)
    return make_result('R28', desc, 'Major', 'Yes', 'No outbound transport configuration was found on the reviewed VTY/TTY lines', [])

def r29(b):
    """R29: Disable outbound console transport"""
    desc = 'Disable outbound SSH Transport for console'
    lines = b.get('line', [])
    g = b.get('global', [])
    ssh_blk = b.get('ssh_server', [])
    ssh = grep_non_negated(g + ssh_blk, r'\bssh\s+server\b')
    if not ssh:
        return make_result('R29', desc, 'Major', 'Not Applicable', 'SSH server is not configured, so outbound SSH transport on the console is not currently in scope', [])
    console = [l for l in lines if 'console' in l.name.lower()]
    if not console:
        return make_result('R29', desc, 'Major', 'Not Applicable', 'No console line block was found', [])
    bad = grep(console, r'transport\s+output\s+(?!none\b).+')
    if bad:
        return make_result('R29', desc, 'Major', 'No', 'Outbound transport is configured on the console line', bad)
    good = grep(console, r'transport\s+output\s+none\b')
    if good:
        return make_result('R29', desc, 'Major', 'Yes', 'Outbound transport is explicitly disabled on the console line', good)
    return make_result('R29', desc, 'Major', 'Yes', 'No outbound transport configuration was found on the console line', [])

def r30(b):
    """R30: NTP ACL"""
    desc = 'Use Access Control List for NTP'
    g = b.get('global', [])
    ntp_blk = b.get('ntp', [])
    ntp_cfg = join_evidence(grep(g + ntp_blk, r'ntp\s+(server|peer)'), grep(ntp_blk, r'^\s*(server|peer)\s+'))
    if not ntp_cfg:
        return make_result('R30', desc, 'Minor', 'Not Applicable', 'No NTP server/peer configuration was found, so NTP ACL validation is not in scope', [])
    acls = join_evidence(grep_non_negated(g + ntp_blk, r'ntp\s+access-group'), grep_non_negated(ntp_blk, r'^\s*access-group'))
    if acls:
        return make_result('R30', desc, 'Minor', 'Yes', 'NTP access-group / ACL application was found in the reviewed NTP contexts', join_evidence(ntp_cfg, acls))
    return make_result('R30', desc, 'Minor', 'No', 'NTP peers/servers were found, but no NTP access-group / ACL application was found', ntp_cfg)

def r31(b):
    """R31: TACACS over TLS"""
    desc = 'Use TACACS over TLS, not standard TACACS with pre-shared keys'
    tac = b.get('tacacs', [])
    g = b.get('global', [])
    tac_cfg = grep_non_negated(g + tac, r'tacacs')
    if not tac_cfg:
        return make_result('R31', desc, 'Critical', 'Not Applicable', 'No TACACS configuration was found, so TACACS-over-TLS review is not in scope', [])
    tls = grep_non_negated(g + tac, r'tls-trustpoint')
    if tls:
        return make_result('R31', desc, 'Critical', 'Yes', 'TACACS configuration was found and TLS trustpoint evidence is present, indicating TACACS-over-TLS intent', join_evidence(tac_cfg, tls))
    return make_result('R31', desc, 'Critical', 'No', 'TACACS configuration was found but no TLS trustpoint evidence was present, so standard TACACS with shared keys is assumed', tac_cfg[:15])

ALL_RULES = [r01, r02, r03, r04, r05, r06, r07, r08, r09, r10, r11, r12, r13, r14, r15,
             r16, r17, r18, r19, r20, r21, r22, r23, r24, r25, r26, r27, r28, r29, r30, r31]

def extract_hostname(config_text: str) -> str:
    """Extract hostname from IOS-XR config"""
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
        ['Platform', 'IOS-XR'],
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
|  [*] BROCCOLI - IOS-XR Security Auditor                      |
|  All 31 rules - Hierarchical parser!                       |
+==============================================================+
""")
    
    if len(sys.argv) < 2:
        print("Usage: python broccoli_IOSXR.py <config>")
        sys.exit(1)
    
    cfg_file = sys.argv[1]
    if not Path(cfg_file).exists():
        print(f"[X] Not found: {cfg_file}")
        sys.exit(1)
    
    print(f"[F] Reading: {cfg_file}")
    with open(cfg_file, 'r', encoding='utf-8', errors='ignore') as f:
        cfg_text = f.read()
    print(f"   {len(cfg_text.splitlines())} lines\n")
    
    print("??  Parsing (hierarchical)...")
    blocks = parse_config(cfg_text)
    total = sum(len(v) for v in blocks.values())
    print(f"   [OK] {total} blocks\n")
    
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
    
    # New filename format: hostname_IOSXR_date_report.xlsx
    output_file = reports_dir / f"{hostname}_IOSXR_{date_str}_report.xlsx"
    print(f"\n[>] Creating Excel...")
    
    try:
        create_excel(results, hostname, str(output_file))
    except Exception as e:
        print(f"[X] Error creating Excel: {e}")
        # Try saving to current directory as fallback
        fallback_file = f"{hostname}_IOSXR_{date_str}_report.xlsx"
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
