import os
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from collections import defaultdict
import logging

logger = logging.getLogger(__name__)

class BehavioralAnalyzer:
    """Analyzes behavioral patterns to detect stealthy APT activities"""
    
    def __init__(self, es_client, model_path):
        self.es = es_client
        self.model_path = model_path
        
        # Define behavioral baselines
        self.baselines = {}
        
        # Suspicious behavior patterns
        self.behavior_rules = {
            'abnormal_process_spawning': {
                'description': 'Unusual parent-child process relationships',
                'severity': 'high',
                'indicators': ['cmd.exe spawning from Office app', 'powershell from browser']
            },
            'data_staging': {
                'description': 'Large files being aggregated in temp directories',
                'severity': 'medium',
                'indicators': ['Multiple large file copies', 'Archive creation in temp']
            },
            'credential_theft_behavior': {
                'description': 'LSASS access or credential file access',
                'severity': 'critical',
                'indicators': ['lsass.exe access', 'SAM/SYSTEM file access']
            },
            'living_off_the_land': {
                'description': 'Abuse of legitimate system tools',
                'severity': 'high',
                'indicators': ['certutil download', 'bitsadmin transfer', 'wmic execution']
            },
            'time_based_anomaly': {
                'description': 'Unusual activity during off-hours',
                'severity': 'medium',
                'indicators': ['Admin activity at 3 AM', 'Batch processing at odd hours']
            },
            'privilege_abuse': {
                'description': 'Unnecessary privilege escalation',
                'severity': 'high',
                'indicators': ['Non-admin running as SYSTEM', 'Unusual sudo usage']
            },
            'reconnaissance_behavior': {
                'description': 'Network and system enumeration',
                'severity': 'medium',
                'indicators': ['Port scanning', 'Network mapping', 'AD enumeration']
            },
            'persistence_installation': {
                'description': 'Installing persistence mechanisms',
                'severity': 'high',
                'indicators': ['Registry Run key modification', 'Scheduled task creation']
            }
        }
    
    def train(self):
        """Build behavioral baselines"""
        logger.info("Building behavioral baselines...")
        
        # Get historical data for baseline
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(days=14)
        
        try:
            # Build baselines for different entities
            self._build_user_baselines(start_time, end_time)
            self._build_host_baselines(start_time, end_time)
            self._build_process_baselines(start_time, end_time)
            
            # Save baselines
            import joblib
            baseline_file = os.path.join(self.model_path, 'behavioral_baselines.pkl')
            joblib.dump(self.baselines, baseline_file)
            
            logger.info("Behavioral baselines created successfully")
            
        except Exception as e:
            logger.error(f"Error building baselines: {e}")
    
    def analyze(self, start_time, end_time):
        """Analyze behavior for anomalies"""
        detections = []
        
        try:
            # Load baselines
            import joblib
            baseline_file = os.path.join(self.model_path, 'behavioral_baselines.pkl')
            if os.path.exists(baseline_file):
                self.baselines = joblib.load(baseline_file)
            
            # Get recent activity
            events = self._get_events(start_time, end_time)
            
            # Analyze different behavioral patterns
            detections.extend(self._detect_abnormal_processes(events))
            detections.extend(self._detect_data_staging(events))
            detections.extend(self._detect_credential_theft(events))
            detections.extend(self._detect_lolbins(events))
            detections.extend(self._detect_time_anomalies(events))
            detections.extend(self._detect_privilege_abuse(events))
            detections.extend(self._detect_reconnaissance(events))
            detections.extend(self._detect_persistence(events))
            
        except Exception as e:
            logger.error(f"Error in behavioral analysis: {e}")
        
        return detections
    
    def _build_user_baselines(self, start_time, end_time):
        """Build baseline behavior for users"""
        query = {
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": start_time.isoformat(),
                        "lte": end_time.isoformat()
                    }
                }
            },
            "size": 10000
        }
        
        try:
            response = self.es.search(index="apt-logs-*", body=query)
            hits = response['hits']['hits']
            
            user_activity = defaultdict(lambda: {
                'login_hours': [],
                'hosts_accessed': set(),
                'processes_run': defaultdict(int),
                'total_events': 0
            })
            
            for hit in hits:
                source = hit['_source']
                user = source.get('user', {}).get('name')
                
                if user:
                    timestamp = pd.to_datetime(source.get('@timestamp'))
                    hour = timestamp.hour
                    host = source.get('host', {}).get('name', '')
                    process = source.get('process', {}).get('name', '')
                    
                    user_activity[user]['login_hours'].append(hour)
                    user_activity[user]['hosts_accessed'].add(host)
                    if process:
                        user_activity[user]['processes_run'][process] += 1
                    user_activity[user]['total_events'] += 1
            
            # Calculate statistics
            for user, activity in user_activity.items():
                self.baselines[f'user_{user}'] = {
                    'typical_hours': self._calculate_hour_distribution(activity['login_hours']),
                    'typical_hosts': list(activity['hosts_accessed']),
                    'common_processes': dict(sorted(
                        activity['processes_run'].items(),
                        key=lambda x: x[1],
                        reverse=True
                    )[:20]),
                    'average_daily_events': activity['total_events'] / 14
                }
            
        except Exception as e:
            logger.error(f"Error building user baselines: {e}")
    
    def _build_host_baselines(self, start_time, end_time):
        """Build baseline behavior for hosts"""
        # Similar to user baselines but for hosts
        self.baselines['hosts'] = {}
    
    def _build_process_baselines(self, start_time, end_time):
        """Build baseline for process behavior"""
        query = {
            "query": {
                "bool": {
                    "must": [
                        {
                            "range": {
                                "@timestamp": {
                                    "gte": start_time.isoformat(),
                                    "lte": end_time.isoformat()
                                }
                            }
                        },
                        {
                            "exists": {"field": "process.parent.name"}
                        }
                    ]
                }
            },
            "size": 10000
        }
        
        try:
            response = self.es.search(index="apt-logs-*", body=query)
            hits = response['hits']['hits']
            
            parent_child = defaultdict(lambda: defaultdict(int))
            
            for hit in hits:
                source = hit['_source']
                parent = source.get('process', {}).get('parent', {}).get('name', '')
                child = source.get('process', {}).get('name', '')
                
                if parent and child:
                    parent_child[parent][child] += 1
            
            self.baselines['process_relationships'] = dict(parent_child)
            
        except Exception as e:
            logger.error(f"Error building process baselines: {e}")
    
    def _get_events(self, start_time, end_time):
        """Get events for analysis"""
        query = {
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": start_time.isoformat(),
                        "lte": end_time.isoformat()
                    }
                }
            },
            "size": 10000,
            "sort": [{"@timestamp": "asc"}]
        }
        
        try:
            response = self.es.search(index="apt-logs-*", body=query)
            return [hit['_source'] for hit in response['hits']['hits']]
        except Exception as e:
            logger.error(f"Error getting events: {e}")
            return []
    
    def _detect_abnormal_processes(self, events):
        """Detect abnormal process spawning"""
        detections = []
        
        suspicious_parent_child = {
            'winword.exe': ['cmd.exe', 'powershell.exe', 'wscript.exe'],
            'excel.exe': ['cmd.exe', 'powershell.exe', 'wscript.exe'],
            'chrome.exe': ['powershell.exe', 'cmd.exe'],
            'firefox.exe': ['powershell.exe', 'cmd.exe'],
            'outlook.exe': ['powershell.exe', 'cmd.exe']
        }
        
        for event in events:
            parent_name = event.get('process', {}).get('parent', {}).get('name', '').lower()
            child_name = event.get('process', {}).get('name', '').lower()
            
            for parent, suspicious_children in suspicious_parent_child.items():
                if parent in parent_name and any(child in child_name for child in suspicious_children):
                    detections.append({
                        'model': 'behavioral_analyzer',
                        'confidence': 90.0,
                        'severity': 'high',
                        'description': f'Suspicious process spawning: {parent_name} -> {child_name}',
                        'indicators': [
                            f'Parent process: {parent_name}',
                            f'Child process: {child_name}',
                            'Matches malware execution pattern'
                        ],
                        'affected_entities': {
                            'host': event.get('host', {}).get('name', 'unknown'),
                            'user': event.get('user', {}).get('name', 'unknown')
                        },
                        'mitre_tactics': ['Execution', 'Defense Evasion'],
                        'mitre_techniques': ['T1059', 'T1204'],
                        'event_ids': [event.get('id', '')],
                        'recommendations': [
                            'Isolate affected system',
                            'Scan for malware',
                            'Review email/web activity for initial infection',
                            'Check for additional malicious processes'
                        ]
                    })
        
        return detections
    
    def _detect_data_staging(self, events):
        """Detect data staging behavior"""
        detections = []
        
        # Track file operations in temp directories
        staging_dirs = ['/tmp', 'c:\\temp', 'c:\\windows\\temp', '%temp%', '/var/tmp']
        file_ops_by_host = defaultdict(lambda: {'count': 0, 'size': 0, 'files': []})
        
        for event in events:
            file_path = event.get('file', {}).get('path', '').lower()
            action = event.get('event', {}).get('action', '')
            
            if any(staging_dir in file_path for staging_dir in staging_dirs):
                if action in ['creation', 'modification', 'copy']:
                    host = event.get('host', {}).get('name', 'unknown')
                    size = event.get('file', {}).get('size', 0)
                    
                    file_ops_by_host[host]['count'] += 1
                    file_ops_by_host[host]['size'] += size
                    file_ops_by_host[host]['files'].append(file_path)
        
        # Alert on suspicious staging activity
        for host, ops in file_ops_by_host.items():
            if ops['count'] > 50 or ops['size'] > 100 * 1024 * 1024:  # > 100MB
                detections.append({
                    'model': 'behavioral_analyzer',
                    'confidence': 75.0,
                    'severity': 'medium',
                    'description': 'Potential data staging detected',
                    'indicators': [
                        f"File operations in temp: {ops['count']}",
                        f"Total data size: {ops['size'] / (1024*1024):.2f} MB",
                        'Possible preparation for exfiltration'
                    ],
                    'affected_entities': {'host': host},
                    'mitre_tactics': ['Collection'],
                    'mitre_techniques': ['T1074'],
                    'event_ids': [],
                    'recommendations': [
                        'Review files in staging directories',
                        'Check for scheduled exfiltration tasks',
                        'Monitor network traffic for large uploads'
                    ]
                })
        
        return detections
    
    def _detect_credential_theft(self, events):
        """Detect credential theft attempts"""
        detections = []
        
        credential_indicators = {
            'lsass.exe': ['process.name', 'high'],
            'lsass': ['process.target.name', 'critical'],
            'sam': ['file.path', 'high'],
            'system': ['file.path', 'high'],
            'security': ['file.path', 'medium'],
            'ntds.dit': ['file.path', 'critical'],
            'mimikatz': ['process.name', 'critical']
        }
        
        for event in events:
            for indicator, (field_path, severity) in credential_indicators.items():
                field_value = str(event)
                
                if indicator.lower() in field_value.lower():
                    detections.append({
                        'model': 'behavioral_analyzer',
                        'confidence': 95.0,
                        'severity': severity,
                        'description': f'Credential theft indicator detected: {indicator}',
                        'indicators': [
                            f'Indicator: {indicator}',
                            f'Event type: {event.get("event", {}).get("category", "unknown")}',
                            'Known credential access pattern'
                        ],
                        'affected_entities': {
                            'host': event.get('host', {}).get('name', 'unknown'),
                            'user': event.get('user', {}).get('name', 'unknown')
                        },
                        'mitre_tactics': ['Credential Access'],
                        'mitre_techniques': ['T1003', 'T1555'],
                        'event_ids': [event.get('id', '')],
                        'recommendations': [
                            'URGENT: Reset all credentials on affected system',
                            'Isolate system immediately',
                            'Check for credential dump tools',
                            'Review authentication logs for compromised accounts'
                        ]
                    })
        
        return detections
    
    def _detect_lolbins(self, events):
        """Detect living-off-the-land binaries abuse"""
        detections = []
        
        lolbins = {
            'certutil': ['-urlcache', 'download', '-decode'],
            'bitsadmin': ['/transfer', '/download'],
            'wmic': ['process call create', '/node:'],
            'powershell': ['-encodedcommand', '-nop', '-w hidden', 'downloadstring'],
            'cmd': ['/c', 'copy', 'xcopy'],
            'regsvr32': ['/i', 'scrobj.dll'],
            'rundll32': ['javascript:', 'vbscript:'],
            'mshta': ['http', 'vbscript:', 'javascript:']
        }
        
        for event in events:
            process_name = event.get('process', {}).get('name', '').lower()
            command_line = event.get('process', {}).get('command_line', '').lower()
            
            for lolbin, suspicious_args in lolbins.items():
                if lolbin in process_name:
                    if any(arg.lower() in command_line for arg in suspicious_args):
                        detections.append({
                            'model': 'behavioral_analyzer',
                            'confidence': 85.0,
                            'severity': 'high',
                            'description': f'Living-off-the-land binary abuse: {lolbin}',
                            'indicators': [
                                f'LOLBin: {lolbin}',
                                f'Command line: {command_line[:200]}',
                                'Suspicious argument detected'
                            ],
                            'affected_entities': {
                                'host': event.get('host', {}).get('name', 'unknown'),
                                'user': event.get('user', {}).get('name', 'unknown')
                            },
                            'mitre_tactics': ['Defense Evasion', 'Execution'],
                            'mitre_techniques': ['T1218', 'T1059'],
                            'event_ids': [event.get('id', '')],
                            'recommendations': [
                                'Investigate the process execution context',
                                'Check parent process for compromise',
                                'Review recent downloads/file modifications',
                                'Consider blocking or restricting LOLBin usage'
                            ]
                        })
        
        return detections
    
    def _detect_time_anomalies(self, events):
        """Detect unusual timing patterns"""
        detections = []
        
        # Group by user and host
        activity_by_entity = defaultdict(list)
        
        for event in events:
            timestamp = pd.to_datetime(event.get('@timestamp'))
            hour = timestamp.hour
            user = event.get('user', {}).get('name', '')
            host = event.get('host', {}).get('name', '')
            
            if user:
                activity_by_entity[f'user_{user}'].append(hour)
            if host:
                activity_by_entity[f'host_{host}'].append(hour)
        
        # Check for off-hours activity
        for entity, hours in activity_by_entity.items():
            off_hours = [h for h in hours if h < 6 or h > 22]
            
            if len(off_hours) > 10:  # Significant off-hours activity
                entity_type, entity_name = entity.split('_', 1)
                
                detections.append({
                    'model': 'behavioral_analyzer',
                    'confidence': 70.0,
                    'severity': 'medium',
                    'description': f'Unusual off-hours activity detected for {entity_type}: {entity_name}',
                    'indicators': [
                        f'Off-hours events: {len(off_hours)}',
                        f'Time range: {min(off_hours)}:00 - {max(off_hours)}:00',
                        'Deviates from normal business hours'
                    ],
                    'affected_entities': {entity_type: entity_name},
                    'mitre_tactics': ['Persistence', 'Command and Control'],
                    'mitre_techniques': ['T1053'],
                    'event_ids': [],
                    'recommendations': [
                        'Verify legitimacy of off-hours activity',
                        'Check for automated tasks or scheduled jobs',
                        'Review authentication logs',
                        'Contact user to confirm activity'
                    ]
                })
        
        return detections
    
    def _detect_privilege_abuse(self, events):
        """Detect privilege escalation and abuse"""
        detections = []
        
        for event in events:
            # Check for privilege escalation
            if event.get('event', {}).get('action', '') in ['privilege_escalation', 'elevation']:
                user = event.get('user', {}).get('name', '')
                
                detections.append({
                    'model': 'behavioral_analyzer',
                    'confidence': 80.0,
                    'severity': 'high',
                    'description': f'Privilege escalation detected for user: {user}',
                    'indicators': [
                        f'User: {user}',
                        'Privilege escalation event',
                        'Review for unauthorized elevation'
                    ],
                    'affected_entities': {
                        'user': user,
                        'host': event.get('host', {}).get('name', 'unknown')
                    },
                    'mitre_tactics': ['Privilege Escalation'],
                    'mitre_techniques': ['T1548', 'T1078'],
                    'event_ids': [event.get('id', '')],
                    'recommendations': [
                        'Verify escalation was authorized',
                        'Review commands executed with elevated privileges',
                        'Check for exploit usage',
                        'Audit privilege policies'
                    ]
                })
        
        return detections
    
    def _detect_reconnaissance(self, events):
        """Detect reconnaissance activities"""
        detections = []
        
        recon_commands = {
            'net': ['view', 'user', 'group', 'localgroup'],
            'ipconfig': ['/all'],
            'whoami': ['/all', '/priv'],
            'netstat': ['-ano'],
            'tasklist': [],
            'systeminfo': [],
            'nslookup': [],
            'ping': ['-n']
        }
        
        recon_count_by_host = defaultdict(int)
        
        for event in events:
            process_name = event.get('process', {}).get('name', '').lower()
            command_line = event.get('process', {}).get('command_line', '').lower()
            
            for recon_cmd, args in recon_commands.items():
                if recon_cmd in process_name or recon_cmd in command_line:
                    host = event.get('host', {}).get('name', 'unknown')
                    recon_count_by_host[host] += 1
        
        for host, count in recon_count_by_host.items():
            if count > 5:
                detections.append({
                    'model': 'behavioral_analyzer',
                    'confidence': 75.0,
                    'severity': 'medium',
                    'description': f'Reconnaissance activity detected on host: {host}',
                    'indicators': [
                        f'Recon commands executed: {count}',
                        'Multiple enumeration activities',
                        'Possible network/system discovery'
                    ],
                    'affected_entities': {'host': host},
                    'mitre_tactics': ['Discovery'],
                    'mitre_techniques': ['T1018', 'T1082', 'T1087'],
                    'event_ids': [],
                    'recommendations': [
                        'Review enumeration activities',
                        'Check for lateral movement indicators',
                        'Verify user authorization for discovery commands'
                    ]
                })
        
        return detections
    
    def _detect_persistence(self, events):
        """Detect persistence mechanism installation"""
        detections = []
        
        persistence_indicators = {
            'registry': ['run', 'runonce', 'currentversion\\windows'],
            'scheduled_task': ['schtasks', '/create'],
            'service': ['sc create', 'new-service'],
            'startup': ['startup', 'start menu'],
            'wmi': ['wmic', 'eventvnsconsumer']
        }
        
        for event in events:
            event_str = str(event).lower()
            
            for mechanism, indicators in persistence_indicators.items():
                if any(ind in event_str for ind in indicators):
                    detections.append({
                        'model': 'behavioral_analyzer',
                        'confidence': 85.0,
                        'severity': 'high',
                        'description': f'Persistence mechanism detected: {mechanism}',
                        'indicators': [
                            f'Mechanism type: {mechanism}',
                            f'Event category: {event.get("event", {}).get("category", "unknown")}',
                            'Persistence installation attempt'
                        ],
                        'affected_entities': {
                            'host': event.get('host', {}).get('name', 'unknown'),
                            'user': event.get('user', {}).get('name', 'unknown')
                        },
                        'mitre_tactics': ['Persistence'],
                        'mitre_techniques': ['T1547', 'T1053', 'T1543'],
                        'event_ids': [event.get('id', '')],
                        'recommendations': [
                            'Remove unauthorized persistence mechanisms',
                            'Audit startup/scheduled items',
                            'Check for additional backdoors',
                            'Reset affected system if necessary'
                        ]
                    })
        
        return detections
    
    def _calculate_hour_distribution(self, hours):
        """Calculate typical hour distribution"""
        if not hours:
            return {}
        
        hour_counts = defaultdict(int)
        for hour in hours:
            hour_counts[hour] += 1
        
        total = len(hours)
        return {hour: count / total for hour, count in hour_counts.items()}
