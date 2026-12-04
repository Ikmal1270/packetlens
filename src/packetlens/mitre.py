"""The MITRE ATT&CK techniques PacketLens maps its findings to (Enterprise v15)."""

from .models import Technique

NETWORK_SERVICE_DISCOVERY = Technique("T1046", "Network Service Discovery", "Discovery")
REMOTE_SYSTEM_DISCOVERY = Technique("T1018", "Remote System Discovery", "Discovery")
OS_EXHAUSTION_FLOOD = Technique("T1499.001", "Endpoint Denial of Service: OS Exhaustion Flood", "Impact")
DIRECT_NETWORK_FLOOD = Technique("T1498.001", "Network Denial of Service: Direct Network Flood", "Impact")
PASSWORD_GUESSING = Technique("T1110.001", "Brute Force: Password Guessing", "Credential Access")
ARP_CACHE_POISONING = Technique("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning", "Credential Access")
DNS_C2 = Technique("T1071.004", "Application Layer Protocol: DNS", "Command and Control")
NETWORK_SNIFFING = Technique("T1040", "Network Sniffing", "Credential Access")

# Kill-chain order, used to lay out the ATT&CK coverage view in reports.
TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]
