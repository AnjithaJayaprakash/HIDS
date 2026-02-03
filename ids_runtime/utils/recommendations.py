"""Recommended mitigation actions for suspicious traffic.

This module is intentionally conservative: it suggests actions but does not
execute system changes (firewall rules, process termination) automatically.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def recommend_actions(*, flow: Dict[str, Any], detection: Dict[str, Any]) -> List[Dict[str, Any]]:
    dst_ip: Optional[str] = flow.get('dst_ip')
    src_ip: Optional[str] = flow.get('src_ip')
    dst_port = flow.get('dst_port')
    dst_domain: Optional[str] = flow.get('dst_domain') or detection.get('dst_domain')

    traffic_state = str(detection.get('traffic_state') or 'Normal')
    attack_type = str(detection.get('attack_type_raw') or detection.get('attack_type') or '').strip()
    confidence = detection.get('classifier_confidence') or detection.get('confidence')

    actions: List[Dict[str, Any]] = []

    # Base: reduce exposure
    if dst_domain:
        actions.append(
            {
                'title': 'Disconnect from suspicious domain',
                'action': f'If you did not expect traffic to {dst_domain}, disconnect and close related tabs/apps.',
                'severity': 'high' if traffic_state == 'Suspicious' else 'medium',
                'target': {'domain': dst_domain},
            }
        )

    if dst_ip:
        actions.append(
            {
                'title': 'Block destination IP (manual)',
                'action': f'Consider blocking outbound traffic to {dst_ip} using Windows Firewall or your router.',
                'severity': 'high' if traffic_state == 'Suspicious' else 'medium',
                'target': {'ip': dst_ip, 'port': dst_port},
            }
        )

    # Specific patterns
    if attack_type.lower() in {'port scan', 'portscan', 'scan'}:
        actions.append(
            {
                'title': 'Check for scanning activity',
                'action': 'If this is unexpected, disconnect from the network and run an AV scan. Review open ports and recent installs.',
                'severity': 'high',
                'target': {'src_ip': src_ip, 'dst_ip': dst_ip},
            }
        )

    if attack_type.lower() in {'ddos', 'dos'}:
        actions.append(
            {
                'title': 'Reduce network exposure',
                'action': 'Disconnect from VPN/proxy, stop any servers you are running, and contact your network admin if this persists.',
                'severity': 'high',
                'target': {'dst_ip': dst_ip},
            }
        )

    # Generic hygiene
    actions.append(
        {
            'title': 'Force close suspicious app (manual)',
            'action': 'If you recently opened a new app/site, close it and check Task Manager for unusual processes.',
            'severity': 'medium',
            'target': {'hint': 'task_manager'},
        }
    )

    if confidence is not None:
        actions.append(
            {
                'title': 'Record evidence',
                'action': 'Take a screenshot of this alert and note the time; it helps incident response and admin review.',
                'severity': 'low',
                'target': {'confidence': float(confidence)},
            }
        )

    return actions
