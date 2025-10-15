import logging
from datetime import datetime
from elasticsearch import Elasticsearch

logger = logging.getLogger(__name__)

class RuleExecutor:
    """Executes detection rules against Elasticsearch"""
    
    def __init__(self, es_client):
        self.es = es_client
    
    async def execute_rule(self, rule, start_time, end_time):
        """Execute a single rule"""
        matches = []
        
        try:
            # Build Elasticsearch query from rule
            query = self._build_query(rule, start_time, end_time)
            
            # Execute search
            response = self.es.search(
                index=rule.get('index_pattern', 'apt-logs-*'),
                body=query,
                size=rule.get('max_results', 100)
            )
            
            hits = response['hits']['hits']
            
            # Process matches
            for hit in hits:
                match = {
                    'event_id': hit['_id'],
                    'timestamp': hit['_source'].get('@timestamp'),
                    'matched_fields': self._get_matched_fields(hit['_source'], rule),
                    'source': hit['_source']
                }
                matches.append(match)
            
        except Exception as e:
            logger.error(f"Error executing rule {rule.get('name')}: {e}")
        
        return matches
    
    def _build_query(self, rule, start_time, end_time):
        """Build Elasticsearch query from rule definition"""
        must_clauses = []
        should_clauses = []
        filter_clauses = []
        
        # Time range
        filter_clauses.append({
            "range": {
                "@timestamp": {
                    "gte": start_time.isoformat(),
                    "lte": end_time.isoformat()
                }
            }
        })
        
        # Process rule conditions
        detection = rule.get('detection', {})
        
        # Field matches
        if 'fields' in detection:
            for field, value in detection['fields'].items():
                if isinstance(value, list):
                    should_clauses.append({
                        "terms": {field: value}
                    })
                else:
                    must_clauses.append({
                        "term": {field: value}
                    })
        
        # Wildcards
        if 'wildcards' in detection:
            for field, pattern in detection['wildcards'].items():
                must_clauses.append({
                    "wildcard": {field: pattern}
                })
        
        # Regular expressions
        if 'regexes' in detection:
            for field, pattern in detection['regexes'].items():
                must_clauses.append({
                    "regexp": {field: pattern}
                })
        
        # Keywords
        if 'keywords' in detection:
            for keyword in detection['keywords']:
                should_clauses.append({
                    "query_string": {
                        "query": keyword,
                        "default_operator": "AND"
                    }
                })
        
        # Build final query
        query = {
            "query": {
                "bool": {
                    "must": must_clauses,
                    "filter": filter_clauses
                }
            }
        }
        
        if should_clauses:
            query["query"]["bool"]["should"] = should_clauses
            query["query"]["bool"]["minimum_should_match"] = 1
        
        return query
    
    def _get_matched_fields(self, source, rule):
        """Extract which fields matched the rule"""
        matched = []
        
        detection = rule.get('detection', {})
        
        # Check field matches
        if 'fields' in detection:
            for field, value in detection['fields'].items():
                if self._get_nested_field(source, field) == value:
                    matched.append(f"{field}={value}")
        
        return matched
    
    def _get_nested_field(self, obj, field_path):
        """Get nested field value using dot notation"""
        parts = field_path.split('.')
        value = obj
        
        for part in parts:
            if isinstance(value, dict) and part in value:
                value = value[part]
            else:
                return None
        
        return value
