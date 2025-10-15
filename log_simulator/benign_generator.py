import json
import random
from datetime import datetime, timedelta
from faker import Faker

fake = Faker()

class BenignLogGenerator:
    """Generates benign/normal system activity logs"""
    
    def __init__(self, output_dir):
        self.output_dir = output_dir
        self.hosts = ['workstation-001', 'workstation-002', 'server-dc01', 'server-web01', 'server-db01']
        self.users = ['john.doe', 'jane.smith', 'bob.johnson', 'alice.williams', 'charlie.brown']
    
    def generate_batch(self, count=100):
        """Generate a batch of benign logs"""
        logs = []
        base_time = datetime.utcnow()
        
        for i in range(count):
            log_type = random.choice(['process', 'network', 'file', 'authentication'])
            
            if log_type == 'process':
                logs.append(self._generate_process_log(base_time + timedelta(seconds=i)))
            elif log_type == 'network':
                logs.append(self._generate_network_log(base_time + timedelta(seconds=i)))
            elif log_type == 'file':
                logs.append(self._generate_file_log(base_time + timedelta(seconds=i)))
            elif log_type == 'authentication':
                logs.append(self._generate_auth_log(base_time + timedelta(seconds=i)))
        
        self._write_logs(logs)
        return logs
    
    def _generate_process_log(self, timestamp):
        """Generate normal process execution log"""
        benign_processes = [
            ('chrome.exe', 'chrome.exe --profile-directory="Default"'),
            ('firefox.exe', 'firefox.exe'),
            ('outlook.exe', 'outlook.exe'),
            ('excel.exe', 'excel.exe "C:\\Users\\Documents\\report.xlsx"'),
            ('notepad.exe', 'notepad.exe'),
            ('explorer.exe', 'C:\\Windows\\explorer.exe')
        ]
        
        process, cmdline = random.choice(benign_processes)
        
        return {
            '@timestamp': timestamp.isoformat(),
            'event': {
                'category': 'process',
                'type': 'start',
                'risk_score': 0,
                'severity': 'low'
            },
            'process': {
                'name': process,
                'command_line': cmdline,
                'pid': random.randint(1000, 9999)
            },
            'host': {'name': random.choice(self.hosts)},
            'user': {'name': random.choice(self.users)}
        }
    
    def _generate_network_log(self, timestamp):
        """Generate normal network connection log"""
        return {
            '@timestamp': timestamp.isoformat(),
            'event': {
                'category': 'network',
                'type': 'connection',
                'outcome': 'success',
                'risk_score': 0,
                'severity': 'low'
            },
            'source': {'ip': fake.ipv4_private()},
            'destination': {'ip': fake.ipv4(), 'port': random.choice([80, 443, 8080])},
            'network': {
                'protocol': random.choice(['http', 'https']),
                'bytes': random.randint(1000, 100000)
            },
            'host': {'name': random.choice(self.hosts)},
            'user': {'name': random.choice(self.users)}
        }
    
    def _generate_file_log(self, timestamp):
        """Generate normal file operation log"""
        actions = ['creation', 'modification', 'deletion', 'access']
        extensions = ['docx', 'xlsx', 'pdf', 'txt', 'jpg', 'png']
        
        return {
            '@timestamp': timestamp.isoformat(),
            'event': {
                'category': 'file',
                'action': random.choice(actions),
                'risk_score': 0,
                'severity': 'low'
            },
            'file': {
                'path': f'C:\\Users\\{random.choice(self.users)}\\Documents\\{fake.file_name(extension=random.choice(extensions))}',
                'extension': random.choice(extensions),
                'size': random.randint(1000, 10000000)
            },
            'host': {'name': random.choice(self.hosts)},
            'user': {'name': random.choice(self.users)}
        }
    
    def _generate_auth_log(self, timestamp):
        """Generate authentication log"""
        return {
            '@timestamp': timestamp.isoformat(),
            'event': {
                'category': 'authentication',
                'action': 'login',
                'outcome': random.choice(['success'] * 9 + ['failure']),  # 90% success
                'risk_score': 0,
                'severity': 'low'
            },
            'source': {'ip': fake.ipv4_private()},
            'host': {'name': random.choice(self.hosts)},
            'user': {'name': random.choice(self.users)}
        }
    
    def _write_logs(self, logs):
        """Write logs to file"""
        filename = f'{self.output_dir}/benign/benign_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.log'
        
        with open(filename, 'w') as f:
            for log in logs:
                f.write(json.dumps(log) + '\n')
