import os
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
import logging

logger = logging.getLogger(__name__)

class AnomalyDetector:
    """Detects anomalous behavior using Isolation Forest and statistical methods"""
    
    def __init__(self, es_client, model_path):
        self.es = es_client
        self.model_path = model_path
        self.scaler = StandardScaler()
        self.models = {}
        
        # Feature definitions for different event types
        self.feature_configs = {
            'process': ['process_count', 'unique_processes', 'privileged_processes', 
                       'rare_processes', 'command_length', 'suspicious_args'],
            'network': ['connection_count', 'unique_destinations', 'data_volume',
                       'external_connections', 'rare_ports', 'failed_connections'],
            'file': ['file_operations', 'sensitive_files', 'rare_extensions',
                    'modification_rate', 'access_patterns'],
            'authentication': ['failed_logins', 'successful_logins', 'unique_users',
                             'off_hours_logins', 'privilege_escalations']
        }
        
    def train(self):
        """Train anomaly detection models"""
        logger.info("Training anomaly detection models...")
        
        # Get training data from last 7 days
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(days=7)
        
        for event_type in self.feature_configs.keys():
            try:
                # Extract features
                features_df = self._extract_features(event_type, start_time, end_time)
                
                if len(features_df) < 100:
                    logger.warning(f"Insufficient data for {event_type}, skipping...")
                    continue
                
                # Train model
                model = IsolationForest(
                    contamination=0.1,
                    max_samples=256,
                    random_state=42,
                    n_estimators=100
                )
                
                # Normalize features
                features_scaled = self.scaler.fit_transform(features_df)
                model.fit(features_scaled)
                
                # Save model
                self.models[event_type] = model
                model_file = os.path.join(self.model_path, f'anomaly_{event_type}.pkl')
                joblib.dump({
                    'model': model,
                    'scaler': self.scaler,
                    'features': list(features_df.columns)
                }, model_file)
                
                logger.info(f"Trained {event_type} anomaly detector with {len(features_df)} samples")
                
            except Exception as e:
                logger.error(f"Error training {event_type} model: {e}")
    
    def detect(self, start_time, end_time):
        """Detect anomalies in the specified time range"""
        detections = []
        
        for event_type in self.feature_configs.keys():
            try:
                # Load model if not in memory
                if event_type not in self.models:
                    model_file = os.path.join(self.model_path, f'anomaly_{event_type}.pkl')
                    if os.path.exists(model_file):
                        saved = joblib.load(model_file)
                        self.models[event_type] = saved['model']
                        self.scaler = saved['scaler']
                    else:
                        continue
                
                # Extract features for detection period
                features_df = self._extract_features(event_type, start_time, end_time, aggregate=False)
                
                if features_df.empty:
                    continue
                
                # Predict anomalies
                features_scaled = self.scaler.transform(features_df)
                predictions = self.models[event_type].predict(features_scaled)
                scores = self.models[event_type].score_samples(features_scaled)
                
                # Get anomalies (prediction = -1)
                anomaly_indices = np.where(predictions == -1)[0]
                
                for idx in anomaly_indices:
                    anomaly_score = abs(scores[idx])
                    
                    # Calculate confidence and severity
                    confidence = min(anomaly_score * 100, 100)
                    severity = self._calculate_severity(anomaly_score, event_type)
                    
                    detection = {
                        'model': f'isolation_forest_{event_type}',
                        'confidence': float(confidence),
                        'severity': severity,
                        'description': f'Anomalous {event_type} activity detected',
                        'indicators': self._get_indicators(features_df.iloc[idx], event_type),
                        'affected_entities': self._get_affected_entities(features_df.iloc[idx]),
                        'mitre_tactics': self._map_to_mitre_tactics(event_type),
                        'mitre_techniques': self._map_to_mitre_techniques(event_type),
                        'event_ids': [features_df.iloc[idx].name] if hasattr(features_df.iloc[idx], 'name') else [],
                        'recommendations': self._generate_recommendations(event_type, severity)
                    }
                    
                    detections.append(detection)
                    
            except Exception as e:
                logger.error(f"Error detecting anomalies for {event_type}: {e}")
        
        return detections
    
    def _extract_features(self, event_type, start_time, end_time, aggregate=True):
        """Extract features from Elasticsearch"""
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
                        }
                    ],
                    "filter": [
                        {"term": {"event.category": event_type}}
                    ]
                }
            },
            "size": 10000
        }
        
        try:
            response = self.es.search(index="apt-logs-*", body=query)
            hits = response['hits']['hits']
            
            if not hits:
                return pd.DataFrame()
            
            # Convert to DataFrame
            records = [hit['_source'] for hit in hits]
            df = pd.DataFrame(records)
            
            # Extract features based on event type
            if event_type == 'process':
                return self._extract_process_features(df, aggregate)
            elif event_type == 'network':
                return self._extract_network_features(df, aggregate)
            elif event_type == 'file':
                return self._extract_file_features(df, aggregate)
            elif event_type == 'authentication':
                return self._extract_auth_features(df, aggregate)
            
            return pd.DataFrame()
            
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return pd.DataFrame()
    
    def _extract_process_features(self, df, aggregate=True):
        """Extract process-related features"""
        features = []
        
        if aggregate:
            # Aggregate by host
            grouped = df.groupby('host.name') if 'host.name' in df.columns else [('all', df)]
            
            for host, group in grouped:
                feature_dict = {
                    'process_count': len(group),
                    'unique_processes': group['process.name'].nunique() if 'process.name' in group.columns else 0,
                    'privileged_processes': sum(group.get('process.privileged', pd.Series([False]*len(group)))),
                    'rare_processes': self._count_rare_items(group.get('process.name', pd.Series())),
                    'command_length': group.get('process.command_line', pd.Series()).str.len().mean() if 'process.command_line' in group.columns else 0,
                    'suspicious_args': sum(group.get('process.command_line', pd.Series()).str.contains('powershell|cmd|wget|curl', case=False, na=False))
                }
                features.append(feature_dict)
        else:
            # Individual events
            for idx, row in df.iterrows():
                feature_dict = {
                    'process_count': 1,
                    'unique_processes': 1,
                    'privileged_processes': 1 if row.get('process.privileged', False) else 0,
                    'rare_processes': 0,  # Can't determine without historical data
                    'command_length': len(row.get('process.command_line', '')) if pd.notna(row.get('process.command_line')) else 0,
                    'suspicious_args': 1 if pd.notna(row.get('process.command_line')) and any(
                        kw in str(row.get('process.command_line', '')).lower() 
                        for kw in ['powershell', 'cmd', 'wget', 'curl']
                    ) else 0
                }
                features.append(feature_dict)
        
        return pd.DataFrame(features)
    
    def _extract_network_features(self, df, aggregate=True):
        """Extract network-related features"""
        features = []
        
        if aggregate:
            grouped = df.groupby('host.name') if 'host.name' in df.columns else [('all', df)]
            
            for host, group in grouped:
                feature_dict = {
                    'connection_count': len(group),
                    'unique_destinations': group['destination.ip'].nunique() if 'destination.ip' in group.columns else 0,
                    'data_volume': group.get('network.bytes', pd.Series([0]*len(group))).sum(),
                    'external_connections': sum(~group.get('destination.ip', pd.Series()).str.startswith(('10.', '172.', '192.168.'), na=False)),
                    'rare_ports': self._count_rare_items(group.get('destination.port', pd.Series())),
                    'failed_connections': sum(group.get('event.outcome', pd.Series()) == 'failure')
                }
                features.append(feature_dict)
        else:
            for idx, row in df.iterrows():
                feature_dict = {
                    'connection_count': 1,
                    'unique_destinations': 1,
                    'data_volume': row.get('network.bytes', 0),
                    'external_connections': 1 if not str(row.get('destination.ip', '')).startswith(('10.', '172.', '192.168.')) else 0,
                    'rare_ports': 0,
                    'failed_connections': 1 if row.get('event.outcome') == 'failure' else 0
                }
                features.append(feature_dict)
        
        return pd.DataFrame(features)
    
    def _extract_file_features(self, df, aggregate=True):
        """Extract file-related features"""
        features = []
        
        if aggregate:
            grouped = df.groupby('host.name') if 'host.name' in df.columns else [('all', df)]
            
            for host, group in grouped:
                feature_dict = {
                    'file_operations': len(group),
                    'sensitive_files': sum(group.get('file.path', pd.Series()).str.contains('/etc|/root|/admin|system32', case=False, na=False)),
                    'rare_extensions': self._count_rare_items(group.get('file.extension', pd.Series())),
                    'modification_rate': len(group[group.get('event.action') == 'modification']) if 'event.action' in group.columns else 0,
                    'access_patterns': group['file.path'].nunique() if 'file.path' in group.columns else 0
                }
                features.append(feature_dict)
        else:
            for idx, row in df.iterrows():
                feature_dict = {
                    'file_operations': 1,
                    'sensitive_files': 1 if any(kw in str(row.get('file.path', '')).lower() for kw in ['/etc', '/root', '/admin', 'system32']) else 0,
                    'rare_extensions': 0,
                    'modification_rate': 1 if row.get('event.action') == 'modification' else 0,
                    'access_patterns': 1
                }
                features.append(feature_dict)
        
        return pd.DataFrame(features)
    
    def _extract_auth_features(self, df, aggregate=True):
        """Extract authentication-related features"""
        features = []
        
        if aggregate:
            grouped = df.groupby('host.name') if 'host.name' in df.columns else [('all', df)]
            
            for host, group in grouped:
                feature_dict = {
                    'failed_logins': sum(group.get('event.outcome') == 'failure'),
                    'successful_logins': sum(group.get('event.outcome') == 'success'),
                    'unique_users': group['user.name'].nunique() if 'user.name' in group.columns else 0,
                    'off_hours_logins': sum(pd.to_datetime(group['@timestamp']).dt.hour.between(22, 6)),
                    'privilege_escalations': sum(group.get('event.action', pd.Series()).str.contains('elevate|sudo|admin', case=False, na=False))
                }
                features.append(feature_dict)
        else:
            for idx, row in df.iterrows():
                hour = pd.to_datetime(row['@timestamp']).hour if '@timestamp' in row else 12
                feature_dict = {
                    'failed_logins': 1 if row.get('event.outcome') == 'failure' else 0,
                    'successful_logins': 1 if row.get('event.outcome') == 'success' else 0,
                    'unique_users': 1,
                    'off_hours_logins': 1 if hour >= 22 or hour <= 6 else 0,
                    'privilege_escalations': 1 if any(kw in str(row.get('event.action', '')).lower() for kw in ['elevate', 'sudo', 'admin']) else 0
                }
                features.append(feature_dict)
        
        return pd.DataFrame(features)
    
    def _count_rare_items(self, series, threshold=0.05):
        """Count items that appear rarely (< threshold of total)"""
        if len(series) == 0:
            return 0
        value_counts = series.value_counts()
        rare_threshold = len(series) * threshold
        return sum(value_counts < rare_threshold)
    
    def _calculate_severity(self, score, event_type):
        """Calculate severity based on anomaly score"""
        if score > 0.7:
            return 'critical'
        elif score > 0.5:
            return 'high'
        elif score > 0.3:
            return 'medium'
        return 'low'
    
    def _get_indicators(self, features, event_type):
        """Get specific indicators from features"""
        indicators = []
        for feature_name, value in features.items():
            if value > 0:
                indicators.append(f"{feature_name}: {value}")
        return indicators
    
    def _get_affected_entities(self, features):
        """Extract affected entities"""
        return {
            'host': features.get('host.name', 'unknown'),
            'user': features.get('user.name', 'unknown')
        }
    
    def _map_to_mitre_tactics(self, event_type):
        """Map event type to MITRE ATT&CK tactics"""
        mapping = {
            'process': ['Execution', 'Defense Evasion'],
            'network': ['Command and Control', 'Exfiltration'],
            'file': ['Persistence', 'Defense Evasion'],
            'authentication': ['Credential Access', 'Privilege Escalation']
        }
        return mapping.get(event_type, [])
    
    def _map_to_mitre_techniques(self, event_type):
        """Map event type to MITRE ATT&CK techniques"""
        mapping = {
            'process': ['T1059', 'T1055', 'T1027'],
            'network': ['T1071', 'T1041', 'T1095'],
            'file': ['T1547', 'T1564', 'T1070'],
            'authentication': ['T1110', 'T1078', 'T1548']
        }
        return mapping.get(event_type, [])
    
    def _generate_recommendations(self, event_type, severity):
        """Generate remediation recommendations"""
        recommendations = [
            "Investigate the affected systems immediately",
            "Review recent user activity on affected hosts",
            "Check for additional indicators of compromise"
        ]
        
        if severity in ['critical', 'high']:
            recommendations.insert(0, "URGENT: Isolate affected systems from network")
            recommendations.append("Engage incident response team")
        
        return recommendations
