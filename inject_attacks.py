#!/usr/bin/env python3
"""
Generate and send APT attack events directly to Elasticsearch for demonstration
"""
import json
import requests
from datetime import datetime, timedelta
import random
import time

ES_HOST = "http://localhost:9200"

def send_event(event):
    """Send event to Elasticsearch"""
    index = "apt-logs-" + datetime.now().strftime("%Y.%m.%d")
    try:
        response = requests.post(
            f"{ES_HOST}/{index}/_doc",
            headers={"Content-Type": "application/json"},
            json=event,
            timeout=5
        )
        if response.status_code in [200, 201]:
            print(f"✅ Sent: {event.get('message', 'Event')}")
            return True
        else:
            print(f"❌ Failed: {response.status_code}")
            return False
    except Exception as e:
        print(f"❌ Error: {e}")
        return False

def inject_apt_attack_chain():
    """Inject a realistic multi-stage APT attack"""
    base_time = datetime.utcnow()
    source_ip = "203.0.113.42"  # External attacker
    dest_ip = "10.0.50.15"
    target_host = "finance-server-01"
    username = "john.doe"
    
    print("\n🎯 INJECTING APT ATTACK CHAIN...\n")
    time.sleep(1)
    
    # Stage 1: Port Scanning (Reconnaissance)
    print("━━━ STAGE 1: RECONNAISSANCE ━━━")
    for i, port in enumerate([445, 3389, 5985, 139, 135]):
        event = {
            "@timestamp": (base_time + timedelta(seconds=i)).isoformat() + "Z",
            "event.category": "network",
            "event.type": "connection",
            "event.action": "network_connection",
            "source.ip": source_ip,
            "destination.ip": dest_ip,
            "destination.port": port,
            "network.protocol": "tcp",
            "network.direction": "inbound",
            "host.hostname": target_host,
            "mitre.tactic": "reconnaissance",
            "mitre.technique": "T1046",
            "mitre.technique_name": "Network Service Scanning",
            "risk_score": 70,
            "message": f"Rapid port scan detected on port {port}",
            "log_type": "network"
        }
        send_event(event)
        time.sleep(0.2)
    
    # Stage 2: Initial Access - Phishing
    print("\n━━━ STAGE 2: INITIAL ACCESS ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=10)).isoformat() + "Z",
        "event.category": "file",
        "event.type": "creation",
        "event.action": "file_created",
        "file.name": "Q4_Financial_Report.docm",
        "file.path": f"C:\\Users\\{username}\\Downloads\\Q4_Financial_Report.docm",
        "file.extension": "docm",
        "process.name": "OUTLOOK.EXE",
        "process.executable": "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
        "user.name": username,
        "host.hostname": target_host,
        "mitre.tactic": "initial-access",
        "mitre.technique": "T1566.001",
        "mitre.technique_name": "Spearphishing Attachment",
        "risk_score": 85,
        "message": "Suspicious macro-enabled document downloaded via email",
        "log_type": "file"
    }
    send_event(event)
    time.sleep(1)
    
    # Stage 3: Execution - Malicious Macro -> PowerShell
    print("\n━━━ STAGE 3: EXECUTION ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=15)).isoformat() + "Z",
        "event.category": "process",
        "event.type": "start",
        "event.action": "process_started",
        "process.name": "powershell.exe",
        "process.executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "process.command_line": "powershell.exe -ExecutionPolicy Bypass -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAI",
        "process.parent.name": "WINWORD.EXE",
        "process.parent.executable": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        "user.name": username,
        "host.hostname": target_host,
        "mitre.tactic": "execution",
        "mitre.technique": "T1059.001",
        "mitre.technique_name": "PowerShell",
        "risk_score": 90,
        "message": "Obfuscated PowerShell launched from Office application",
        "log_type": "process"
    }
    send_event(event)
    time.sleep(1)
    
    # Stage 4: Persistence - Scheduled Task
    print("\n━━━ STAGE 4: PERSISTENCE ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=20)).isoformat() + "Z",
        "event.category": "process",
        "event.type": "start",
        "event.action": "scheduled_task_created",
        "process.name": "schtasks.exe",
        "process.command_line": 'schtasks.exe /Create /TN "Windows Update Check" /TR "C:\\Users\\Public\\winupd.exe" /SC DAILY /ST 09:00',
        "process.parent.name": "powershell.exe",
        "user.name": username,
        "host.hostname": target_host,
        "mitre.tactic": "persistence",
        "mitre.technique": "T1053.005",
        "mitre.technique_name": "Scheduled Task",
        "risk_score": 88,
        "message": "Suspicious scheduled task created for persistence",
        "log_type": "process"
    }
    send_event(event)
    time.sleep(1)
    
    # Stage 5: Credential Access - LSASS Memory Dump
    print("\n━━━ STAGE 5: CREDENTIAL ACCESS ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=25)).isoformat() + "Z",
        "event.category": "process",
        "event.type": "access",
        "event.action": "process_accessed",
        "process.name": "lsass.exe",
        "process.executable": "C:\\Windows\\System32\\lsass.exe",
        "process.pid": 620,
        "source.process.name": "powershell.exe",
        "user.name": username,
        "host.hostname": target_host,
        "mitre.tactic": "credential-access",
        "mitre.technique": "T1003.001",
        "mitre.technique_name": "LSASS Memory",
        "risk_score": 95,
        "message": "LSASS process memory accessed - possible credential dumping",
        "log_type": "process"
    }
    send_event(event)
    time.sleep(1)
    
    # Stage 6: Lateral Movement - PsExec
    print("\n━━━ STAGE 6: LATERAL MOVEMENT ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=30)).isoformat() + "Z",
        "event.category": "network",
        "event.type": "connection",
        "event.action": "network_connection",
        "source.ip": dest_ip,
        "destination.ip": "10.0.50.22",
        "destination.port": 445,
        "network.protocol": "smb",
        "process.name": "psexec.exe",
        "process.command_line": "psexec.exe \\\\DC-01 -u admin -p [REDACTED] cmd.exe",
        "user.name": username,
        "host.hostname": target_host,
        "mitre.tactic": "lateral-movement",
        "mitre.technique": "T1021.002",
        "mitre.technique_name": "SMB/Windows Admin Shares",
        "risk_score": 92,
        "message": "PsExec used for lateral movement to domain controller",
        "log_type": "network"
    }
    send_event(event)
    time.sleep(1)
    
    # Stage 7: Collection - Data Staging
    print("\n━━━ STAGE 7: COLLECTION ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=35)).isoformat() + "Z",
        "event.category": "file",
        "event.type": "creation",
        "event.action": "file_created",
        "file.name": "archive.zip",
        "file.path": "C:\\Users\\Public\\archive.zip",
        "file.size": 524288000,  # 500 MB
        "process.name": "7z.exe",
        "process.command_line": '7z.exe a -tzip -pEncrypted123 C:\\Users\\Public\\archive.zip C:\\Shares\\Finance\\*',
        "user.name": username,
        "host.hostname": target_host,
        "mitre.tactic": "collection",
        "mitre.technique": "T1560.001",
        "mitre.technique_name": "Archive via Utility",
        "risk_score": 80,
        "message": "Large archive created from sensitive file share",
        "log_type": "file"
    }
    send_event(event)
    time.sleep(1)
    
    # Stage 8: Exfiltration - DNS Tunneling
    print("\n━━━ STAGE 8: EXFILTRATION ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=40)).isoformat() + "Z",
        "event.category": "network",
        "event.type": "connection",
        "event.action": "dns_query",
        "source.ip": dest_ip,
        "destination.ip": "8.8.8.8",
        "destination.port": 53,
        "network.protocol": "dns",
        "dns.question.name": "MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6LnN1c3BpY2lvdXMtZG9tYWluLmNvbQ==.exfil-server.com",
        "dns.question.type": "TXT",
        "host.hostname": target_host,
        "user.name": username,
        "mitre.tactic": "exfiltration",
        "mitre.technique": "T1048.003",
        "mitre.technique_name": "Exfiltration Over Alternative Protocol",
        "risk_score": 98,
        "message": "Suspicious DNS query with encoded data - possible DNS tunneling",
        "log_type": "network"
    }
    send_event(event)
    time.sleep(1)
    
    # Stage 9: C2 Communication
    print("\n━━━ STAGE 9: COMMAND & CONTROL ━━━")
    event = {
        "@timestamp": (base_time + timedelta(seconds=45)).isoformat() + "Z",
        "event.category": "network",
        "event.type": "connection",
        "event.action": "network_connection",
        "source.ip": dest_ip,
        "destination.ip": source_ip,
        "destination.port": 443,
        "network.protocol": "https",
        "network.bytes": 1524000,
        "url.domain": "legitimate-looking-cdn.com",
        "process.name": "powershell.exe",
        "host.hostname": target_host,
        "user.name": username,
        "mitre.tactic": "command-and-control",
        "mitre.technique": "T1071.001",
        "mitre.technique_name": "Web Protocols",
        "risk_score": 87,
        "message": "Suspicious HTTPS beacon to known malicious domain",
        "log_type": "network"
    }
    send_event(event)
    
    print("\n" + "="*60)
    print("✅ APT ATTACK CHAIN INJECTION COMPLETE!")
    print("="*60)
    print(f"\n📊 Injected 14+ malicious events across 9 attack stages")
    print(f"🎯 Target: {target_host}")
    print(f"👤 Compromised User: {username}")
    print(f"🌐 Attacker IP: {source_ip}")
    print(f"\n⏱️  Wait 30-60 seconds for detection engines to process...")
    print(f"🔍 Check the Analyst UI at http://localhost:3000\n")

if __name__ == "__main__":
    try:
        inject_apt_attack_chain()
    except KeyboardInterrupt:
        print("\n\n⚠️  Injection cancelled by user")
    except Exception as e:
        print(f"\n❌ Error: {e}")
