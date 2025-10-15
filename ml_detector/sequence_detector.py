import os
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
import tensorflow as tf
from tensorflow import keras
from tensorflow.keras import layers
import joblib
import logging

logger = logging.getLogger(__name__)

class SequenceDetector:
    """Detects multi-stage attack sequences using LSTM and pattern matching"""
    
    def __init__(self, es_client, model_path):
        self.es = es_client
        self.model_path = model_path
        self.model = None
        self.sequence_length = 10
        
        # Define APT attack chain patterns
        self.attack_chains = {
            'reconnaissance_to_intrusion': {
                'stages': ['reconnaissance', 'initial_access', 'execution'],
                'max_time_window': timedelta(hours=24),
                'severity': 'high'
            },
            'credential_dump_to_lateral': {
                'stages': ['credential_access', 'lateral_movement'],
                'max_time_window': timedelta(hours=2),
                'severity': 'critical'
            },
            'persistence_to_exfiltration': {
                'stages': ['persistence', 'collection', 'exfiltration'],
                'max_time_window': timedelta(hours=12),
                'severity': 'critical'
            },
            'privilege_escalation_chain': {
                'stages': ['privilege_escalation', 'defense_evasion', 'persistence'],
                'max_time_window': timedelta(hours=4),
                'severity': 'high'
            }
        }
        
        # MITRE ATT&CK tactic to stage mapping
        self.tactic_to_stage = {
            'Reconnaissance': 'reconnaissance',
            'Initial Access': 'initial_access',
            'Execution': 'execution',
            'Persistence': 'persistence',
            'Privilege Escalation': 'privilege_escalation',
            'Defense Evasion': 'defense_evasion',
            'Credential Access': 'credential_access',
            'Discovery': 'discovery',
            'Lateral Movement': 'lateral_movement',
            'Collection': 'collection',
            'Command and Control': 'command_and_control',
            'Exfiltration': 'exfiltration',
            'Impact': 'impact'
        }
        
    def train(self):
        """Train LSTM model for sequence detection"""
        logger.info("Training sequence detection model...")
        
        # Get training data
        end_time = datetime.utcnow()
        start_time = end_time - timedelta(days=30)
        
        try:
            sequences, labels = self._prepare_training_data(start_time, end_time)
            
            if len(sequences) < 100:
                logger.warning("Insufficient sequence data, creating synthetic data...")
                sequences, labels = self._generate_synthetic_sequences(1000)
            
            # Build LSTM model
            self.model = self._build_lstm_model()
            
            # Train model
            self.model.fit(
                np.array(sequences),
                np.array(labels),
                epochs=50,
                batch_size=32,
                validation_split=0.2,
                verbose=0
            )
            
            # Save model
            model_file = os.path.join(self.model_path, 'sequence_detector.h5')
            self.model.save(model_file)
            
            logger.info(f"Trained sequence detector with {len(sequences)} sequences")
            
        except Exception as e:
            logger.error(f"Error training sequence model: {e}")
    
    def detect(self, start_time, end_time):
        """Detect attack sequences in the specified time range"""
        detections = []
        
        try:
            # Load model if not in memory
            if self.model is None:
                model_file = os.path.join(self.model_path, 'sequence_detector.h5')
                if os.path.exists(model_file):
                    self.model = keras.models.load_model(model_file)
                else:
                    logger.warning("Sequence model not found, using pattern matching only")
            
            # Get events grouped by host
            events_by_host = self._get_events_by_host(start_time, end_time)
            
            for host, events in events_by_host.items():
                # Pattern-based detection
                pattern_detections = self._detect_patterns(events, host)
                detections.extend(pattern_detections)
                
                # ML-based detection
                if self.model is not None:
                    ml_detections = self._detect_with_lstm(events, host)
                    detections.extend(ml_detections)
            
        except Exception as e:
            logger.error(f"Error detecting sequences: {e}")
        
        return detections
    
    def _build_lstm_model(self):
        """Build LSTM neural network"""
        model = keras.Sequential([
            layers.LSTM(128, return_sequences=True, input_shape=(self.sequence_length, 20)),
            layers.Dropout(0.3),
            layers.LSTM(64, return_sequences=True),
            layers.Dropout(0.3),
            layers.LSTM(32),
            layers.Dropout(0.2),
            layers.Dense(16, activation='relu'),
            layers.Dense(1, activation='sigmoid')
        ])
        
        model.compile(
            optimizer='adam',
            loss='binary_crossentropy',
            metrics=['accuracy', 'precision', 'recall']
        )
        
        return model
    
    def _prepare_training_data(self, start_time, end_time):
        """Prepare training sequences from historical data"""
        sequences = []
        labels = []
        
        events_by_host = self._get_events_by_host(start_time, end_time)
        
        for host, events in events_by_host.items():
            # Create sequences of events
            event_vectors = self._vectorize_events(events)
            
            for i in range(len(event_vectors) - self.sequence_length):
                sequence = event_vectors[i:i + self.sequence_length]
                sequences.append(sequence)
                
                # Label as attack if contains known attack patterns
                is_attack = self._is_attack_sequence(events[i:i + self.sequence_length])
                labels.append(1 if is_attack else 0)
        
        return sequences, labels
    
    def _generate_synthetic_sequences(self, count):
        """Generate synthetic training sequences"""
        sequences = []
        labels = []
        
        for _ in range(count):
            # Generate normal sequence
            if np.random.rand() > 0.3:  # 70% normal
                sequence = np.random.rand(self.sequence_length, 20) * 0.3
                label = 0
            else:  # 30% attack
                sequence = np.random.rand(self.sequence_length, 20)
                # Add attack patterns
                sequence[:, 0] += 0.5  # Higher risk scores
                sequence[:, 1:5] += np.random.rand(self.sequence_length, 4) * 0.7
                label = 1
            
            sequences.append(sequence)
            labels.append(label)
        
        return sequences, labels
    
    def _get_events_by_host(self, start_time, end_time):
        """Get events grouped by host"""
        query = {
            "query": {
                "range": {
                    "@timestamp": {
                        "gte": start_time.isoformat(),
                        "lte": end_time.isoformat()
                    }
                }
            },
            "sort": [{"@timestamp": "asc"}],
            "size": 10000
        }
        
        try:
            response = self.es.search(index="apt-logs-*", body=query)
            hits = response['hits']['hits']
            
            events_by_host = {}
            for hit in hits:
                source = hit['_source']
                host = source.get('host', {}).get('name', 'unknown')
                
                if host not in events_by_host:
                    events_by_host[host] = []
                
                events_by_host[host].append(source)
            
            return events_by_host
            
        except Exception as e:
            logger.error(f"Error getting events: {e}")
            return {}
    
    def _vectorize_events(self, events):
        """Convert events to numerical vectors"""
        vectors = []
        
        for event in events:
            vector = np.zeros(20)
            
            # Event risk score
            vector[0] = event.get('event', {}).get('risk_score', 0) / 100
            
            # Event category encoding
            categories = ['process', 'network', 'file', 'authentication']
            category = event.get('event', {}).get('category', '')
            if category in categories:
                vector[1 + categories.index(category)] = 1
            
            # Severity encoding
            severities = ['low', 'medium', 'high', 'critical']
            severity = event.get('event', {}).get('severity', 'low')
            if severity in severities:
                vector[5 + severities.index(severity)] = 1
            
            # MITRE tactic encoding (simplified)
            tactic = event.get('threat', {}).get('tactic', {}).get('name', '')
            if tactic in self.tactic_to_stage:
                stage = self.tactic_to_stage[tactic]
                vector[9] = list(self.tactic_to_stage.values()).index(stage) / 13
            
            # Time features
            timestamp = pd.to_datetime(event.get('@timestamp', datetime.utcnow()))
            vector[10] = timestamp.hour / 24
            vector[11] = timestamp.weekday() / 7
            
            # Additional indicators
            vector[12] = 1 if 'powershell_execution' in event.get('tags', []) else 0
            vector[13] = 1 if 'apt_' in str(event.get('tags', [])) else 0
            
            vectors.append(vector)
        
        return vectors
    
    def _is_attack_sequence(self, events):
        """Check if event sequence matches known attack patterns"""
        stages = []
        for event in events:
            tactic = event.get('threat', {}).get('tactic', {}).get('name', '')
            if tactic in self.tactic_to_stage:
                stages.append(self.tactic_to_stage[tactic])
        
        # Check against known attack chains
        for chain_name, chain_config in self.attack_chains.items():
            if self._matches_pattern(stages, chain_config['stages']):
                return True
        
        return False
    
    def _matches_pattern(self, observed_stages, pattern_stages):
        """Check if observed stages match attack pattern"""
        if len(observed_stages) < len(pattern_stages):
            return False
        
        pattern_idx = 0
        for stage in observed_stages:
            if pattern_idx < len(pattern_stages) and stage == pattern_stages[pattern_idx]:
                pattern_idx += 1
                if pattern_idx == len(pattern_stages):
                    return True
        
        return False
    
    def _detect_patterns(self, events, host):
        """Detect known attack chain patterns"""
        detections = []
        
        # Group events by tactic
        tactic_timeline = []
        for event in events:
            tactic = event.get('threat', {}).get('tactic', {}).get('name', '')
            if tactic in self.tactic_to_stage:
                tactic_timeline.append({
                    'stage': self.tactic_to_stage[tactic],
                    'timestamp': pd.to_datetime(event.get('@timestamp')),
                    'event': event
                })
        
        # Check each attack chain
        for chain_name, chain_config in self.attack_chains.items():
            matches = self._find_chain_matches(tactic_timeline, chain_config)
            
            for match in matches:
                detection = {
                    'model': 'pattern_matcher',
                    'confidence': 85.0,
                    'severity': chain_config['severity'],
                    'description': f'APT attack chain detected: {chain_name.replace("_", " ").title()}',
                    'indicators': [
                        f"Stage: {stage}" for stage in chain_config['stages']
                    ],
                    'affected_entities': {'host': host},
                    'mitre_tactics': [stage.replace('_', ' ').title() for stage in chain_config['stages']],
                    'mitre_techniques': self._get_techniques_for_chain(match),
                    'event_ids': [e['event'].get('id', '') for e in match],
                    'recommendations': self._generate_chain_recommendations(chain_name),
                    'timeline': [
                        {
                            'stage': e['stage'],
                            'timestamp': e['timestamp'].isoformat()
                        } for e in match
                    ]
                }
                detections.append(detection)
        
        return detections
    
    def _find_chain_matches(self, timeline, chain_config):
        """Find all instances of attack chain in timeline"""
        matches = []
        stages = chain_config['stages']
        max_window = chain_config['max_time_window']
        
        for i in range(len(timeline)):
            if timeline[i]['stage'] == stages[0]:
                # Try to match the rest of the chain
                match = [timeline[i]]
                stage_idx = 1
                
                for j in range(i + 1, len(timeline)):
                    # Check time window
                    time_diff = timeline[j]['timestamp'] - timeline[i]['timestamp']
                    if time_diff > max_window:
                        break
                    
                    # Check if matches next stage
                    if stage_idx < len(stages) and timeline[j]['stage'] == stages[stage_idx]:
                        match.append(timeline[j])
                        stage_idx += 1
                        
                        # Complete match found
                        if stage_idx == len(stages):
                            matches.append(match)
                            break
        
        return matches
    
    def _detect_with_lstm(self, events, host):
        """Detect sequences using LSTM model"""
        detections = []
        
        try:
            event_vectors = self._vectorize_events(events)
            
            if len(event_vectors) < self.sequence_length:
                return detections
            
            # Create sequences
            for i in range(len(event_vectors) - self.sequence_length):
                sequence = event_vectors[i:i + self.sequence_length]
                sequence_array = np.array([sequence])
                
                # Predict
                prediction = self.model.predict(sequence_array, verbose=0)[0][0]
                
                if prediction > 0.7:  # High confidence threshold
                    detection = {
                        'model': 'lstm_sequence_detector',
                        'confidence': float(prediction * 100),
                        'severity': 'high' if prediction > 0.85 else 'medium',
                        'description': f'Suspicious event sequence detected by ML model',
                        'indicators': [
                            f"Sequence anomaly score: {prediction:.2f}",
                            f"Events in sequence: {self.sequence_length}"
                        ],
                        'affected_entities': {'host': host},
                        'mitre_tactics': self._extract_tactics_from_sequence(events[i:i + self.sequence_length]),
                        'mitre_techniques': [],
                        'event_ids': [e.get('id', f'evt_{i+j}') for j, e in enumerate(events[i:i + self.sequence_length])],
                        'recommendations': [
                            "Review the flagged event sequence",
                            "Investigate user and process activity on the host",
                            "Check for additional suspicious patterns"
                        ]
                    }
                    detections.append(detection)
        
        except Exception as e:
            logger.error(f"Error in LSTM detection: {e}")
        
        return detections
    
    def _extract_tactics_from_sequence(self, events):
        """Extract unique MITRE tactics from event sequence"""
        tactics = set()
        for event in events:
            tactic = event.get('threat', {}).get('tactic', {}).get('name', '')
            if tactic:
                tactics.add(tactic)
        return list(tactics)
    
    def _get_techniques_for_chain(self, match):
        """Extract MITRE techniques from matched chain"""
        techniques = []
        for event_data in match:
            event = event_data['event']
            techs = event.get('threat', {}).get('technique', {})
            if isinstance(techs, list):
                techniques.extend([t.get('id', '') for t in techs if t.get('id')])
            elif isinstance(techs, dict) and techs.get('id'):
                techniques.append(techs['id'])
        return list(set(techniques))
    
    def _generate_chain_recommendations(self, chain_name):
        """Generate recommendations for specific attack chain"""
        base_recommendations = [
            "Immediately investigate all affected systems",
            "Review authentication logs for compromised accounts",
            "Check for persistence mechanisms",
            "Scan for malware and suspicious processes"
        ]
        
        specific = {
            'reconnaissance_to_intrusion': [
                "Block reconnaissance sources at firewall",
                "Review initial access vectors (phishing, exploits)"
            ],
            'credential_dump_to_lateral': [
                "URGENT: Reset credentials for affected accounts",
                "Enable MFA on all accounts",
                "Isolate affected systems immediately"
            ],
            'persistence_to_exfiltration': [
                "Check data exfiltration volumes",
                "Review scheduled tasks and startup items",
                "Engage data breach response team"
            ],
            'privilege_escalation_chain': [
                "Review privilege escalation vectors",
                "Audit administrative account usage",
                "Check for kernel exploits"
            ]
        }
        
        return base_recommendations + specific.get(chain_name, [])
