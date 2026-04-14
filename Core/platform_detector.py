#!/usr/bin/env python3
"""
Platform Detector for Network Configurations 
Detects NX-OS, IOS-XE, or IOS-XR from config files with confidence scoring.

- Always includes 'reasons' key in details
- Handles tuple unpacking correctly for UNKNOWN vs known platforms
- Adjusted confidence calculation for better detection
"""

import re
from typing import Tuple, Dict, List, Optional
from pathlib import Path
from collections import defaultdict


class PlatformDetector:
    """
    Robust network configuration platform detector.
    
    Supports: NX-OS (Cisco Nexus), IOS-XE (Cisco Catalyst/ASR), IOS-XR (Cisco ASR9k/NCS)
    Uses weighted signature scoring for high-precision detection.
    """
    
    # Pattern definitions: (name, regex, weight, description)
    # Weight guide: 20=extremely strong, 10=strong, 5=medium, 2=weak hint
    
    NXOS_PATTERNS = [
        # Extremely strong NX-OS signals (20 points)
        ('feature_cmd', re.compile(r'^feature\s+\S+', re.IGNORECASE), 20, 
         'NX-OS feature command'),
        ('vpc_domain', re.compile(r'^vpc\s+domain', re.IGNORECASE), 20,
         'NX-OS VPC domain'),
        ('fabricpath', re.compile(r'^fabricpath\s+', re.IGNORECASE), 20,
         'NX-OS FabricPath'),
        ('boot_nxos', re.compile(r'^boot\s+nxos', re.IGNORECASE), 20,
         'NX-OS boot directive'),
        ('vrf_context', re.compile(r'^vrf\s+context\s+', re.IGNORECASE), 15,
         'NX-OS VRF context (not "vrf definition")'),
        
        # Strong NX-OS signals (10-15 points)
        ('hardware_profile', re.compile(r'^hardware\s+profile', re.IGNORECASE), 15,
         'NX-OS hardware profile'),
        ('system_jumbomtu', re.compile(r'^system\s+jumbomtu', re.IGNORECASE), 15,
         'NX-OS system jumbomtu'),
        ('linecard', re.compile(r'^linecard\s+', re.IGNORECASE), 12,
         'NX-OS linecard config'),
        ('install_feature_set', re.compile(r'^install\s+feature-set', re.IGNORECASE), 12,
         'NX-OS feature-set install'),
        ('port_channel_load_balance', re.compile(r'^port-channel\s+load-balance', re.IGNORECASE), 10,
         'NX-OS port-channel load-balance'),
        
        # Medium NX-OS signals (5-8 points)
        ('interface_vlan', re.compile(r'^interface\s+vlan\d+', re.IGNORECASE), 8,
         'NX-OS VLAN interface'),
        ('switchport_mode', re.compile(r'^\s+switchport\s+mode\s+', re.IGNORECASE), 6,
         'Switchport config (common in NX-OS)'),
        ('spanning_tree_port', re.compile(r'^\s+spanning-tree\s+port', re.IGNORECASE), 5,
         'NX-OS spanning-tree port type'),
        ('mac_address_table', re.compile(r'^mac\s+address-table', re.IGNORECASE), 5,
         'NX-OS MAC address-table'),
        
        # Weak hints (2-3 points)
        ('no_password_strength', re.compile(r'^no\s+password\s+strength-check', re.IGNORECASE), 3,
         'NX-OS password strength-check'),
        ('copp_profile', re.compile(r'^copp\s+profile', re.IGNORECASE), 8,
         'NX-OS CoPP profile'),
    ]
    
    IOSXE_PATTERNS = [
        # Extremely strong IOS-XE signals (20 points)
        ('boot_system_flash', re.compile(r'^boot\s+system\s+flash:', re.IGNORECASE), 20,
         'IOS-XE boot system flash'),
        ('platform_console', re.compile(r'^platform\s+console', re.IGNORECASE), 18,
         'IOS-XE platform console'),
        ('license_boot', re.compile(r'^license\s+boot\s+level', re.IGNORECASE), 18,
         'IOS-XE license boot'),
        ('archive_config', re.compile(r'^archive\s*$', re.IGNORECASE), 15,
         'IOS-XE archive config'),
        
        # Strong IOS-XE signals (10-15 points)
        ('service_timestamps', re.compile(r'^service\s+timestamps', re.IGNORECASE), 12,
         'IOS-XE service timestamps'),
        ('ip_cef', re.compile(r'^ip\s+cef', re.IGNORECASE), 10,
         'IOS-XE CEF'),
        ('crypto_pki', re.compile(r'^crypto\s+pki', re.IGNORECASE), 10,
         'IOS-XE crypto PKI'),
        ('call_home', re.compile(r'^call-home\s*$', re.IGNORECASE), 12,
         'IOS-XE call-home'),
        ('redundancy_mode', re.compile(r'^redundancy\s*$', re.IGNORECASE), 10,
         'IOS-XE redundancy config'),
        ('version_number', re.compile(r'^version\s+1[5-7]\.\d+', re.IGNORECASE), 12,
         'IOS-XE version (15.x-17.x)'),
        
        # Medium IOS-XE signals (5-8 points)
        ('interface_gig', re.compile(r'^interface\s+GigabitEthernet\d+', re.IGNORECASE), 7,
         'GigabitEthernet interface'),
        ('interface_tengig', re.compile(r'^interface\s+TenGigabitEthernet\d+', re.IGNORECASE), 7,
         'TenGigabitEthernet interface'),
        ('interface_twentyfivegig', re.compile(r'^interface\s+TwentyFiveGigE\d+', re.IGNORECASE), 8,
         'TwentyFiveGigE interface'),
        ('interface_fortygig', re.compile(r'^interface\s+FortyGigabitEthernet\d+', re.IGNORECASE), 7,
         'FortyGigabitEthernet interface'),
        ('line_vty', re.compile(r'^line\s+vty\s+\d+', re.IGNORECASE), 6,
         'VTY line config'),
        ('ip_domain_name', re.compile(r'^ip\s+domain-name', re.IGNORECASE), 3,
         'IP domain name (weak)'),
        
        # Weak hints (2-3 points)
        ('logging_buffered', re.compile(r'^logging\s+buffered', re.IGNORECASE), 2,
         'Logging buffered (common)'),
        ('aaa_new_model', re.compile(r'^aaa\s+new-model', re.IGNORECASE), 5,
         'AAA new-model'),
    ]
    
    IOSXR_PATTERNS = [
        # Extremely strong IOS-XR signals (20 points)
        ('route_policy', re.compile(r'^route-policy\s+\S+', re.IGNORECASE), 20,
         'IOS-XR route-policy'),
        ('end_policy', re.compile(r'^\s+end-policy\s*$', re.IGNORECASE), 20,
         'IOS-XR end-policy'),
        ('commit_cmd', re.compile(r'^commit\s*$', re.IGNORECASE), 18,
         'IOS-XR commit command'),
        ('rpl_route_policy', re.compile(r'^rpl\s+route-policy', re.IGNORECASE), 20,
         'IOS-XR RPL route-policy'),
        
        # Strong IOS-XR signals (10-15 points)
        ('interface_xr_style', re.compile(r'^interface\s+\w+\d+/\d+/\d+/\d+', re.IGNORECASE), 15,
         'IOS-XR interface notation (x/x/x/x)'),
        ('control_plane', re.compile(r'^control-plane\s*$', re.IGNORECASE), 12,
         'IOS-XR control-plane'),
        ('grpc_config', re.compile(r'^grpc\s*$', re.IGNORECASE), 15,
         'IOS-XR gRPC'),
        ('telemetry_model', re.compile(r'^telemetry\s+model-driven', re.IGNORECASE), 15,
         'IOS-XR model-driven telemetry'),
        ('router_static_vrf', re.compile(r'^router\s+static\s+vrf', re.IGNORECASE), 12,
         'IOS-XR router static VRF'),
        ('vrf_xr_style', re.compile(r'^vrf\s+\S+\s*$', re.IGNORECASE), 10,
         'IOS-XR VRF (plain vrf, not vrf context)'),
        
        # Medium IOS-XR signals (5-8 points)
        ('interface_bundle', re.compile(r'^interface\s+Bundle-Ether\d+', re.IGNORECASE), 12,
         'IOS-XR Bundle-Ether'),
        ('interface_bvi', re.compile(r'^interface\s+BVI\d+', re.IGNORECASE), 8,
         'IOS-XR BVI interface'),
        ('ipv4_address', re.compile(r'^\s+ipv4\s+address', re.IGNORECASE), 8,
         'IOS-XR ipv4 address (not "ip address")'),
        ('ipv6_address', re.compile(r'^\s+ipv6\s+address', re.IGNORECASE), 6,
         'IOS-XR ipv6 address'),
        ('group_config', re.compile(r'^group\s+\S+', re.IGNORECASE), 5,
         'IOS-XR group configuration'),
        
        # Weak hints (2-3 points)
        ('end_group', re.compile(r'^\s+end-group\s*$', re.IGNORECASE), 8,
         'IOS-XR end-group'),
        ('apply_group', re.compile(r'^\s+apply-group', re.IGNORECASE), 8,
         'IOS-XR apply-group'),
    ]
    
    # Negative evidence: patterns that rule OUT a platform
    NEGATIVE_PATTERNS = [
        # If we see "feature", penalize IOS-XE and IOS-XR
        ('IOSXE', re.compile(r'^feature\s+\S+', re.IGNORECASE), 15),
        ('IOSXR', re.compile(r'^feature\s+\S+', re.IGNORECASE), 15),
        
        # If we see "route-policy", penalize NX-OS and IOS-XE
        ('NXOS', re.compile(r'^route-policy\s+\S+', re.IGNORECASE), 15),
        ('IOSXE', re.compile(r'^route-policy\s+\S+', re.IGNORECASE), 15),
        
        # If we see "boot system flash:", penalize NX-OS and IOS-XR
        ('NXOS', re.compile(r'^boot\s+system\s+flash:', re.IGNORECASE), 15),
        ('IOSXR', re.compile(r'^boot\s+system\s+flash:', re.IGNORECASE), 15),
        
        # If we see "commit", penalize NX-OS and IOS-XE
        ('NXOS', re.compile(r'^commit\s*$', re.IGNORECASE), 12),
        ('IOSXE', re.compile(r'^commit\s*$', re.IGNORECASE), 12),
        
        # If we see "vrf context", penalize IOS-XE and IOS-XR
        ('IOSXE', re.compile(r'^vrf\s+context\s+', re.IGNORECASE), 10),
        ('IOSXR', re.compile(r'^vrf\s+context\s+', re.IGNORECASE), 10),
        
        # If we see "ipv4 address" (XR style), penalize NX-OS and IOS-XE
        ('NXOS', re.compile(r'^\s+ipv4\s+address\s+', re.IGNORECASE), 8),
        ('IOSXE', re.compile(r'^\s+ipv4\s+address\s+', re.IGNORECASE), 8),
    ]
    
    # Compile all patterns once
    _COMPILED_PATTERNS = {
        'NXOS': NXOS_PATTERNS,
        'IOSXE': IOSXE_PATTERNS,
        'IOSXR': IOSXR_PATTERNS
    }
    
    @staticmethod
    def normalize_platform(label: str) -> str:
        """Normalize platform label to standard format."""
        normalized = label.upper().replace('-', '').replace('_', '').strip()
        
        if normalized in ['NXOS', 'NEXUS']:
            return 'NXOS'
        elif normalized in ['IOSXE', 'XE']:
            return 'IOSXE'
        elif normalized in ['IOSXR', 'XR']:
            return 'IOSXR'
        
        return normalized
    
    @classmethod
    def detect_from_file(
        cls,
        path: str,
        max_lines: int = 30000,
        confidence_threshold: float = 0.50  # LOWERED from 0.60 to 0.50
    ) -> Tuple[str, float, Dict]:
        """
        Detect platform from configuration file.
        
        Args:
            path: Path to configuration file
            max_lines: Maximum lines to scan (default 30000)
            confidence_threshold: Minimum confidence to return platform (default 0.50)
            
        Returns:
            Tuple of (platform, confidence, details_dict)
        """
        # Initialize scores and tracking
        scores = {'NXOS': 0, 'IOSXE': 0, 'IOSXR': 0}
        matches = defaultdict(list)
        lines_scanned = 0
        
        # Try to open with different encodings
        encodings = ['utf-8', 'latin-1', 'cp1252']
        
        for encoding in encodings:
            try:
                with open(path, 'r', encoding=encoding, errors='ignore') as f:
                    # Scan line by line
                    for line_num, line in enumerate(f, 1):
                        if line_num > max_lines:
                            break
                        
                        lines_scanned += 1
                        original_line = line.rstrip()
                        
                        if not original_line or original_line.startswith('!'):
                            continue
                        
                        # Score against all platforms
                        for platform, patterns in cls._COMPILED_PATTERNS.items():
                            for pattern_name, regex, weight, description in patterns:
                                if regex.search(original_line):
                                    scores[platform] += weight
                                    matches[platform].append(
                                        (pattern_name, original_line[:80], weight, description)
                                    )
                        
                        # Apply negative evidence
                        for penalized_platform, regex, penalty in cls.NEGATIVE_PATTERNS:
                            if regex.search(original_line):
                                scores[penalized_platform] -= penalty
                                scores[penalized_platform] = max(0, scores[penalized_platform])
                
                break  # Successfully read file
                
            except (UnicodeDecodeError, IOError) as e:
                if encoding == encodings[-1]:
                    return 'UNKNOWN', 0.0, {
                        'error': f'Failed to read file: {e}',
                        'scores': scores,
                        'reasons': [],  
                        'total_lines_scanned': 0
                    }
                continue
        
        # Calculate best platform
        sorted_platforms = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        best_platform, best_score = sorted_platforms[0]
        second_score = sorted_platforms[1][1] if len(sorted_platforms) > 1 else 0
        
        # IMPROVED confidence calculation
        if best_score == 0:
            confidence = 0.0
            final_platform = 'UNKNOWN'
        else:
            # Better confidence formula that considers absolute score and margin
            margin = best_score - second_score
            
            # Confidence based on margin AND absolute strength
            # Higher score = more confident even with smaller margin
            if best_score >= 100:
                # High score: base confidence on margin
                confidence = min(1.0, (margin / best_score) * 1.5)
            else:
                # Lower score: need bigger margin for confidence
                confidence = min(1.0, margin / (best_score + 10.0))
            
            # Apply threshold
            if confidence >= confidence_threshold and best_score >= 10:
                final_platform = best_platform
            else:
                final_platform = 'UNKNOWN'
        
        # Build top reasons - tuple format handling
        top_reasons = []
        if final_platform != 'UNKNOWN':
            # Get top 10 matches for winning platform
            platform_matches = matches[final_platform]
            platform_matches.sort(key=lambda x: x[2], reverse=True)
            top_reasons = platform_matches[:10]
            # Format: (name, sample, weight, desc) - 4 elements
        else:
            # Show top matches from all platforms
            all_matches = []
            for platform, match_list in matches.items():
                for match in match_list:
                    # Format: (platform, name, sample, weight, desc) - 5 elements
                    all_matches.append((platform, *match))
            all_matches.sort(key=lambda x: x[3], reverse=True)  # Sort by weight (index 3)
            top_reasons = all_matches[:10]
        
        # Build details dict - ALWAYS include 'reasons'
        details = {
            'scores': scores,
            'reasons': top_reasons,  
            'total_lines_scanned': lines_scanned,
            'match_counts': {p: len(matches[p]) for p in scores.keys()},
            'debug': {
                'best_platform': best_platform,
                'best_score': best_score,
                'second_score': second_score,
                'margin': best_score - second_score,
                'threshold_used': confidence_threshold
            }
        }
        
        return final_platform, confidence, details
    
    @classmethod
    def detect_from_string(
        cls,
        config_text: str,
        confidence_threshold: float = 0.50
    ) -> Tuple[str, float, Dict]:
        """Detect platform from configuration text string."""
        scores = {'NXOS': 0, 'IOSXE': 0, 'IOSXR': 0}
        matches = defaultdict(list)
        lines_scanned = 0
        
        for line in config_text.split('\n'):
            lines_scanned += 1
            original_line = line.rstrip()
            
            if not original_line or original_line.startswith('!'):
                continue
            
            # Score against all platforms
            for platform, patterns in cls._COMPILED_PATTERNS.items():
                for pattern_name, regex, weight, description in patterns:
                    if regex.search(original_line):
                        scores[platform] += weight
                        matches[platform].append(
                            (pattern_name, original_line[:80], weight, description)
                        )
            
            # Apply negative evidence
            for penalized_platform, regex, penalty in cls.NEGATIVE_PATTERNS:
                if regex.search(original_line):
                    scores[penalized_platform] -= penalty
                    scores[penalized_platform] = max(0, scores[penalized_platform])
        
        # Calculate result
        sorted_platforms = sorted(scores.items(), key=lambda x: x[1], reverse=True)
        best_platform, best_score = sorted_platforms[0]
        second_score = sorted_platforms[1][1] if len(sorted_platforms) > 1 else 0
        
        if best_score == 0:
            confidence = 0.0
            final_platform = 'UNKNOWN'
        else:
            margin = best_score - second_score
            
            # Improved confidence
            if best_score >= 100:
                confidence = min(1.0, (margin / best_score) * 1.5)
            else:
                confidence = min(1.0, margin / (best_score + 10.0))
            
            if confidence >= confidence_threshold and best_score >= 10:
                final_platform = best_platform
            else:
                final_platform = 'UNKNOWN'
        
        # Build top reasons 
        top_reasons = []
        if final_platform != 'UNKNOWN':
            platform_matches = matches[final_platform]
            platform_matches.sort(key=lambda x: x[2], reverse=True)
            top_reasons = platform_matches[:10]
        else:
            all_matches = []
            for platform, match_list in matches.items():
                for match in match_list:
                    all_matches.append((platform, *match))
            all_matches.sort(key=lambda x: x[3], reverse=True)
            top_reasons = all_matches[:10]
        
        details = {
            'scores': scores,
            'reasons': top_reasons,  
            'total_lines_scanned': lines_scanned,
            'match_counts': {p: len(matches[p]) for p in scores.keys()},
            'debug': {
                'best_platform': best_platform,
                'best_score': best_score,
                'second_score': second_score,
                'margin': best_score - second_score,
                'threshold_used': confidence_threshold
            }
        }
        
        return final_platform, confidence, details


def main():
    """Main entry point for CLI usage."""
    import sys
    
    if len(sys.argv) > 1:
        # File path provided
        config_file = sys.argv[1]
        
        print(f"Analyzing: {config_file}")
        print("-" * 80)
        
        platform, confidence, details = PlatformDetector.detect_from_file(config_file)
        
        print(f"\nPlatform: {platform}")
        print(f"Confidence: {confidence:.2%}")
        print(f"\nScores:")
        for plat, score in sorted(details['scores'].items(), key=lambda x: x[1], reverse=True):
            print(f"  {plat}: {score} points")
        
        print(f"\nTop Detection Signals:")
        
        # Handle both tuple formats correctly
        for i, reason in enumerate(details['reasons'][:10], 1):
            if len(reason) == 5:
                # Format when UNKNOWN: (platform, name, sample, weight, desc)
                platform_name, name, sample, weight, desc = reason
                print(f"\n  {i}. [{platform_name}] {desc} (weight: {weight})")
                print(f"     {sample}")
            elif len(reason) == 4:
                # Format when known: (name, sample, weight, desc)
                name, sample, weight, desc = reason
                print(f"\n  {i}. {desc} (weight: {weight})")
                print(f"     {sample}")
            # else: skip malformed reasons
        
        # Exit with code based on detection
        if platform == 'UNKNOWN':
            sys.exit(1)
        else:
            sys.exit(0)
    else:
        # No file provided - show usage
        print("Usage: python platform_detector.py <config_file>")
        print("\nExample:")
        print("  python platform_detector.py router-config.txt")
        sys.exit(1)


if __name__ == '__main__':
    main()
