import json
import random
from datetime import datetime, timedelta
from faker import Faker

fake = Faker()

class APTScenarioGenerator:
    """Generates realistic APT attack scenario logs"""
    
    def __init__(self, output_dir):
        self.output_dir = output_dir
        self.hosts = ['workstation-001', 'workstation-002', 'server-dc01', 'server-web01', 'server-db01']
        self.users = ['john.doe', 'jane.smith', 'admin', 'service_account', 'backup_user']
        self.attacker_ips = ['192.0.2.1', '198.51.100.1', '203.0.113.1']
    
    def generate_scenario(self, scenario_name):
        """Generate a specific APT scenario"""
        scenarios = {
            'reconnaissance': self._scenario_reconnaissance,
            'phishing_intrusion': self._scenario_phishing_intrusion,
            'credential_dump_lateral': self._scenario_credential_dump_lateral,
            'persistence_exfiltration': self._scenario_persistence_exfiltration,
            'privilege_escalation': self._scenario_privilege_escalation,
            'defense_evasion': self._scenario_defense_evasion,
            'full_attack_chain': self._scenario_full_attack_chain
        }
        
        if scenario_name in scenarios:
            logs = scenarios[scenario_name]()
            self._write_logs(logs, scenario_name)
            return logs
        else:
            raise ValueError(f"Unknown scenario: {scenario_name}")
    
    def _scenario_reconnaissance(self):
        """Reconnaissance phase logs"""
        logs = []
        base_time = datetime.utcnow()
        target_host = random.choice(self.hosts)
        attacker_ip = random.choice(self.attacker_ips)
        
        # Port scanning
        for i in range(30):
            logs.append({
                '@timestamp': (base_time + timedelta(seconds=i)).isoformat(),
                'event': {
                    'category': 'network',
                    'type': 'connection',
                    'outcome': 'failure',
                    'risk_score': 30,
                    'severity': 'medium'
                },
                'source': {'ip': attacker_ip},
                'destination': {'ip': fake.ipv4_private(), 'port': random.randint(1, 65535)},
                'host': {'name': target_host},
                'threat': {
                    'tactic': {'name': 'Reconnaissance'},
                    'technique': {'id': 'T1046', 'name': 'Network Service Scanning'}
                },
                'tags': ['apt_reconnaissance']
            })
        
        # DNS queries
        for i in range(20):
            logs.append({
                '@timestamp': (base_time + timedelta(seconds=30 + i * 2)).isoformat(),
                'event': {
                    'category': 'network',
                    'type': 'dns_query',
                    'risk_score': 25,
                    'severity': 'low'
                },
                'event_type': 'dns_query',
                'source': {'ip': attacker_ip},
                'dns': {'question': {'name': f'host-{i}.internal.local'}},
                'host': {'name': target_host},
                'threat': {
                    'tactic': {'name': 'Reconnaissance'},
                    'technique': {'id': 'T1595', 'name': 'Active Scanning'}
                },
                'tags': ['apt_reconnaissance']
            })
        
        # Network enumeration commands
        logs.append({
            '@timestamp': (base_time + timedelta(minutes=2)).isoformat(),
            'event': {
                'category': 'process',
                'type': 'start',
                'action': 'process_start',
                'risk_score': 40,
                'severity': 'medium'
            },
            'process': {
                'name': 'cmd.exe',
                'command_line': 'net view /domain',
                'pid': random.randint(1000, 9999)
            },
            'host': {'name': target_host},
            'user': {'name': random.choice(self.users)},
            'threat': {
                'tactic': {'name': 'Discovery'},
                'technique': {'id': 'T1018', 'name': 'Remote System Discovery'}
            },
            'tags': ['apt_reconnaissance']
        })
        
        return logs
    
    def _scenario_phishing_intrusion(self):
        """Phishing-based intrusion logs"""
        logs = []
        base_time = datetime.utcnow()
        victim_host = random.choice(self.hosts[:2])  # Workstation
        victim_user = random.choice(self.users[:2])
        
        # Email attachment opened
        logs.append({
            '@timestamp': base_time.isoformat(),
            'event': {
                'category': 'file',
                'action': 'open',
                'risk_score': 30,
                'severity': 'medium'
            },
            'file': {
                'path': f'C:\\Users\\{victim_user}\\Downloads\\Invoice_2024.docm',
                'extension': 'docm',
                'size': 245760
            },
            'process': {'name': 'winword.exe'},
            'host': {'name': victim_host},
            'user': {'name': victim_user}
        })
        
        # Malicious macro execution
        logs.append({
            '@timestamp': (base_time + timedelta(seconds=5)).isoformat(),
            'event': {
                'category': 'process',
                'type': 'start',
                'risk_score': 70,
                'severity': 'high'
            },
            'process': {
                'name': 'powershell.exe',
                'command_line': 'powershell.exe -WindowStyle Hidden -EncodedCommand JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0ACAAUwB5AHMAdABlAG0ALgBOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0AA==',
                'pid': random.randint(1000, 9999),
                'parent': {'name': 'winword.exe', 'pid': random.randint(1000, 9999)}
            },
            'host': {'name': victim_host},
            'user': {'name': victim_user},
            'threat': {
                'tactic': {'name': 'Execution'},
                'technique': {'id': 'T1059.001', 'name': 'PowerShell'}
            },
            'tags': ['powershell_execution', 'apt_execution']
        })
        
        # Download payload
        logs.append({
            '@timestamp': (base_time + timedelta(seconds=10)).isoformat(),
            'event': {
                'category': 'network',
                'type': 'connection',
                'risk_score': 80,
                'severity': 'high'
            },
            'source': {'ip': fake.ipv4_private()},
            'destination': {'ip': random.choice(self.attacker_ips), 'port': 443},
            'network': {'protocol': 'https', 'bytes': 524288},
            'host': {'name': victim_host},
            'user': {'name': victim_user},
            'threat': {
                'tactic': {'name': 'Command and Control'},
                'technique': {'id': 'T1071.001', 'name': 'Web Protocols'}
            }
        })
        
        return logs
    
    def _scenario_credential_dump_lateral(self):
        """Credential dumping to lateral movement"""
        logs = []
        base_time = datetime.utcnow()
        source_host = random.choice(self.hosts[:2])
        target_host = random.choice(self.hosts[2:])
        attacker_user = random.choice(self.users[:2])
        
        # LSASS access
        logs.append({
            '@timestamp': base_time.isoformat(),
            'event': {
                'category': 'process',
                'action': 'process_access',
                'risk_score': 95,
                'severity': 'critical'
            },
            'process': {
                'name': 'procdump.exe',
                'command_line': 'procdump.exe -ma lsass.exe lsass.dmp',
                'pid': random.randint(1000, 9999),
                'target': {'name': 'lsass.exe'}
            },
            'host': {'name': source_host},
            'user': {'name': attacker_user},
            'threat': {
                'tactic': {'name': 'Credential Access'},
                'technique': {'id': 'T1003.001', 'name': 'LSASS Memory'}
            },
            'tags': ['apt_credential_access']
        })
        
        # Mimikatz execution (after 2 minutes)
        logs.append({
            '@timestamp': (base_time + timedelta(minutes=2)).isoformat(),
            'event': {
                'category': 'process',
                'type': 'start',
                'risk_score': 100,
                'severity': 'critical'
            },
            'process': {
                'name': 'mimikatz.exe',
                'command_line': 'mimikatz.exe "sekurlsa::logonpasswords" exit',
                'pid': random.randint(1000, 9999)
            },
            'host': {'name': source_host},
            'user': {'name': attacker_user},
            'threat': {
                'tactic': {'name': 'Credential Access'},
                'technique': {'id': 'T1003', 'name': 'OS Credential Dumping'}
            },
            'tags': ['apt_credential_access', 'mimikatz']
        })
        
        # Lateral movement via PsExec
        logs.append({
            '@timestamp': (base_time + timedelta(minutes=5)).isoformat(),
            'event': {
                'category': 'process',
                'type': 'start',
                'risk_score': 90,
                'severity': 'high'
            },
            'process': {
                'name': 'psexec.exe',
                'command_line': f'psexec.exe \\\\{target_host} -u admin -p PASSWORD cmd.exe',
                'pid': random.randint(1000, 9999)
            },
            'host': {'name': source_host},
            'user': {'name': attacker_user},
            'target': {'host': target_host},
            'threat': {
                'tactic': {'name': 'Lateral Movement'},
                'technique': {'id': 'T1570', 'name': 'Lateral Tool Transfer'}
            },
            'tags': ['apt_lateral_movement']
        })
        
        # SMB connection
        logs.append({
            '@timestamp': (base_time + timedelta(minutes=5, seconds=5)).isoformat(),
            'event': {
                'category': 'network',
                'type': 'connection',
                'risk_score': 85,
                'severity': 'high'
            },
            'event_type': 'smb_connection',
            'source': {'ip': fake.ipv4_private()},
            'destination': {'ip': fake.ipv4_private(), 'port': 445, 'path': f'\\\\{target_host}\\ADMIN$'},
            'host': {'name': source_host},
            'user': {'name': 'admin'},
            'threat': {
                'tactic': {'name': 'Lateral Movement'},
                'technique': {'id': 'T1021.002', 'name': 'SMB/Windows Admin Shares'}
            },
            'tags': ['apt_lateral_movement']
        })
        
        return logs
    
    def _scenario_persistence_exfiltration(self):
        """Persistence to exfiltration chain"""
        logs = []
        base_time = datetime.utcnow()
        host = random.choice(self.hosts)
        user = random.choice(self.users)
        
        # Registry modification for persistence
        logs.append({
            '@timestamp': base_time.isoformat(),
            'event': {
                'category': 'registry',
                'action': 'modification',
                'risk_score': 75,
                'severity': 'high'
            },
            'event_type': 'registry_modification',
            'registry': {
                'path': 'HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater',
                'value': 'C:\\Windows\\Temp\\updater.exe'
            },
            'process': {'name': 'reg.exe'},
            'host': {'name': host},
            'user': {'name': user},
            'threat': {
                'tactic': {'name': 'Persistence'},
                'technique': {'id': 'T1547.001', 'name': 'Registry Run Keys'}
            },
            'tags': ['apt_persistence']
        })
        
        # Scheduled task creation
        logs.append({
            '@timestamp': (base_time + timedelta(minutes=1)).isoformat(),
            'event': {
                'category': 'process',
                'action': 'scheduled_task',
                'risk_score': 80,
                'severity': 'high'
            },
            'event_type': 'scheduled_task',
            'process': {
                'name': 'schtasks.exe',
                'command_line': 'schtasks /create /tn "Windows Update" /tr "C:\\Windows\\Temp\\updater.exe" /sc daily /st 02:00'
            },
            'host': {'name': host},
            'user': {'name': user},
            'threat': {
                'tactic': {'name': 'Persistence'},
                'technique': {'id': 'T1053.005', 'name': 'Scheduled Task'}
            },
            'tags': ['apt_persistence']
        })
        
        # Data collection
        logs.append({
            '@timestamp': (base_time + timedelta(hours=2)).isoformat(),
            'event': {
                'category': 'file',
                'action': 'creation',
                'risk_score': 60,
                'severity': 'medium'
            },
            'file': {
                'path': 'C:\\Windows\\Temp\\data.zip',
                'extension': 'zip',
                'size': 157286400  # 150 MB
            },
            'process': {'name': '7z.exe', 'command_line': '7z.exe a -p data.zip C:\\Users\\*\\Documents\\*'},
            'host': {'name': host},
            'user': {'name': user},
            'threat': {
                'tactic': {'name': 'Collection'},
                'technique': {'id': 'T1560', 'name': 'Archive Collected Data'}
            }
        })
        
        # Data exfiltration
        logs.append({
            '@timestamp': (base_time + timedelta(hours=2, minutes=10)).isoformat(),
            'event': {
                'category': 'network',
                'type': 'connection',
                'risk_score': 95,
                'severity': 'critical'
            },
            'event_type': 'data_exfiltration',
            'source': {'ip': fake.ipv4_private()},
            'destination': {'ip': random.choice(self.attacker_ips), 'port': 443},
            'network': {
                'protocol': 'https',
                'bytes': 157286400,
                'direction': 'outbound'
            },
            'host': {'name': host},
            'user': {'name': user},
            'threat': {
                'tactic': {'name': 'Exfiltration'},
                'technique': {'id': 'T1041', 'name': 'Exfiltration Over C2 Channel'}
            },
            'tags': ['apt_exfiltration']
        })
        
        return logs
    
    def _scenario_privilege_escalation(self):
        """Privilege escalation scenario"""
        logs = []
        base_time = datetime.utcnow()
        host = random.choice(self.hosts)
        user = random.choice(self.users[:2])
        
        # UAC bypass
        logs.append({
            '@timestamp': base_time.isoformat(),
            'event': {
                'category': 'process',
                'type': 'start',
                'action': 'privilege_escalation',
                'risk_score': 85,
                'severity': 'high'
            },
            'process': {
                'name': 'eventvwr.exe',
                'command_line': 'eventvwr.exe',
                'pid': random.randint(1000, 9999)
            },
            'registry': {
                'path': 'HKCU\\Software\\Classes\\mscfile\\shell\\open\\command',
                'value': 'C:\\Windows\\Temp\\malware.exe'
            },
            'host': {'name': host},
            'user': {'name': user},
            'threat': {
                'tactic': {'name': 'Privilege Escalation'},
                'technique': {'id': 'T1548.002', 'name': 'Bypass User Account Control'}
            }
        })
        
        return logs
    
    def _scenario_defense_evasion(self):
        """Defense evasion tactics"""
        logs = []
        base_time = datetime.utcnow()
        host = random.choice(self.hosts)
        
        # Clear event logs
        logs.append({
            '@timestamp': base_time.isoformat(),
            'event': {
                'category': 'process',
                'type': 'start',
                'risk_score': 90,
                'severity': 'high'
            },
            'process': {
                'name': 'wevtutil.exe',
                'command_line': 'wevtutil.exe cl Security',
                'pid': random.randint(1000, 9999)
            },
            'host': {'name': host},
            'threat': {
                'tactic': {'name': 'Defense Evasion'},
                'technique': {'id': 'T1070.001', 'name': 'Clear Windows Event Logs'}
            }
        })
        
        return logs
    
    def _scenario_full_attack_chain(self):
        """Complete APT attack chain"""
        logs = []
        
        # Combine all scenarios in sequence
        logs.extend(self._scenario_reconnaissance())
        logs.extend(self._scenario_phishing_intrusion())
        logs.extend(self._scenario_credential_dump_lateral())
        logs.extend(self._scenario_persistence_exfiltration())
        
        return logs
    
    def _write_logs(self, logs, scenario_name):
        """Write logs to file"""
        filename = f'{self.output_dir}/apt/{scenario_name}_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.log'
        
        with open(filename, 'w') as f:
            for log in logs:
                f.write(json.dumps(log) + '\n')
        
        print(f"Generated {len(logs)} logs for scenario '{scenario_name}' -> {filename}")
