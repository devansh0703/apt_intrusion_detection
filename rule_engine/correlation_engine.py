import logging
from datetime import datetime, timedelta
from collections import defaultdict
import pandas as pd

logger = logging.getLogger(__name__)

class CorrelationEngine:
    """Correlates events to detect multi-stage attacks"""
    
    def __init__(self, es_client):
        self.es = es_client
        
        # Define correlation rules
        self.correlation_rules = [
            {
                'id': 'recon_to_exploit',
                'name': 'Reconnaissance followed by exploitation',
                'stages': [
                    {'tactic': 'Reconnaissance', 'time_window': timedelta(hours=24)},
                    {'tactic': 'Initial Access', 'time_window': timedelta(hours=2)}
                ],
                'severity': 'high',
                'confidence': 85
            },
            {
                'id': 'credential_dump_lateral',
                'name': 'Credential dumping to lateral movement',
                'stages': [
                    {'tactic': 'Credential Access', 'time_window': timedelta(hours=4)},
                    {'tactic': 'Lateral Movement', 'time_window': timedelta(hours=2)}
                ],
                'severity': 'critical',
                'confidence': 90
            },
            {
                'id': 'persistence_exfil',
                'name': 'Persistence to exfiltration chain',
                'stages': [
                    {'tactic': 'Persistence', 'time_window': timedelta(hours=12)},
                    {'tactic': 'Collection', 'time_window': timedelta(hours=6)},
                    {'tactic': 'Exfiltration', 'time_window': timedelta(hours=4)}
                ],
                'severity': 'critical',
                'confidence': 95
            },
            {
                'id': 'priv_esc_defense_evasion',
                'name': 'Privilege escalation with defense evasion',
                'stages': [
                    {'tactic': 'Privilege Escalation', 'time_window': timedelta(hours=2)},
                    {'tactic': 'Defense Evasion', 'time_window': timedelta(hours=1)}
                ],
                'severity': 'high',
                'confidence': 80
            },
            {
                'id': 'execution_persistence',
                'name': 'Execution to persistence',
                'stages': [
                    {'tactic': 'Execution', 'time_window': timedelta(hours=1)},
                    {'tactic': 'Persistence', 'time_window': timedelta(minutes=30)}
                ],
                'severity': 'high',
                'confidence': 75
            }
        ]
    
    async def correlate(self, start_time, end_time):
        """Run correlation analysis"""
        correlations = []
        
        try:
            # Get all events with MITRE tactics
            events = await self._get_tactical_events(start_time, end_time)
            
            # Group by entity (host, user)
            events_by_host = self._group_by_entity(events, 'host.name')
            events_by_user = self._group_by_entity(events, 'user.name')
            
            # Correlate by host
            for host, host_events in events_by_host.items():
                host_correlations = self._find_correlations(host_events, {'host': host})
                correlations.extend(host_correlations)
            
            # Correlate by user
            for user, user_events in events_by_user.items():
                user_correlations = self._find_correlations(user_events, {'user': user})
                correlations.extend(user_correlations)
            
        except Exception as e:
            logger.error(f"Error in correlation: {e}")
        
        return correlations
    
    async def _get_tactical_events(self, start_time, end_time):
        """Get events with MITRE tactics"""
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
                            "exists": {"field": "threat.tactic.name"}
                        }
                    ]
                }
            },
            "sort": [{"@timestamp": "asc"}],
            "size": 10000
        }
        
        try:
            response = self.es.search(index="apt-logs-*,apt-alerts-*", body=query)
            return [hit['_source'] for hit in response['hits']['hits']]
        except Exception as e:
            logger.error(f"Error getting tactical events: {e}")
            return []
    
    def _group_by_entity(self, events, field_path):
        """Group events by entity field"""
        grouped = defaultdict(list)
        
        for event in events:
            entity_value = self._get_nested_field(event, field_path)
            if entity_value and entity_value != 'unknown':
                grouped[entity_value].append(event)
        
        return grouped
    
    def _find_correlations(self, events, entity_context):
        """Find correlations in event set"""
        correlations = []
        
        # Sort events by timestamp
        events_sorted = sorted(events, key=lambda x: pd.to_datetime(x.get('@timestamp')))
        
        # Try to match each correlation rule
        for rule in self.correlation_rules:
            matches = self._match_correlation_rule(events_sorted, rule)
            
            for match in matches:
                correlation = {
                    '@timestamp': datetime.utcnow().isoformat(),
                    'correlation_rule': {
                        'id': rule['id'],
                        'name': rule['name'],
                        'severity': rule['severity'],
                        'confidence': rule['confidence']
                    },
                    'entity': entity_context,
                    'matched_events': match['events'],
                    'timeline': match['timeline'],
                    'tactics_chain': match['tactics'],
                    'description': f"Multi-stage attack detected: {rule['name']}",
                    'recommendations': self._generate_recommendations(rule)
                }
                correlations.append(correlation)
        
        return correlations
    
    def _match_correlation_rule(self, events, rule):
        """Match events against correlation rule"""
        matches = []
        stages = rule['stages']
        
        for i, event in enumerate(events):
            # Check if event matches first stage
            event_tactic = event.get('threat', {}).get('tactic', {}).get('name', '')
            
            if event_tactic == stages[0]['tactic']:
                # Try to complete the chain
                chain_events = [event]
                chain_tactics = [event_tactic]
                chain_timeline = [pd.to_datetime(event.get('@timestamp'))]
                
                stage_idx = 1
                start_time = chain_timeline[0]
                
                # Look for remaining stages
                for j in range(i + 1, len(events)):
                    next_event = events[j]
                    next_tactic = next_event.get('threat', {}).get('tactic', {}).get('name', '')
                    next_time = pd.to_datetime(next_event.get('@timestamp'))
                    
                    # Check time window
                    time_diff = next_time - chain_timeline[-1]
                    if time_diff > stages[stage_idx - 1]['time_window']:
                        break
                    
                    # Check if matches next stage
                    if next_tactic == stages[stage_idx]['tactic']:
                        chain_events.append(next_event)
                        chain_tactics.append(next_tactic)
                        chain_timeline.append(next_time)
                        stage_idx += 1
                        
                        # Complete match
                        if stage_idx >= len(stages):
                            matches.append({
                                'events': chain_events,
                                'tactics': chain_tactics,
                                'timeline': [t.isoformat() for t in chain_timeline]
                            })
                            break
        
        return matches
    
    def _get_nested_field(self, obj, field_path):
        """Get nested field value"""
        parts = field_path.split('.')
        value = obj
        
        for part in parts:
            if isinstance(value, dict) and part in value:
                value = value[part]
            else:
                return None
        
        return value
    
    def _generate_recommendations(self, rule):
        """Generate recommendations for correlation"""
        recommendations = [
            "Immediate investigation required",
            "Review all events in the attack chain",
            "Isolate affected systems",
            "Check for additional indicators of compromise"
        ]
        
        if rule['severity'] == 'critical':
            recommendations.insert(0, "CRITICAL: Engage incident response team immediately")
            recommendations.append("Consider network-wide threat hunt")
        
        return recommendations
