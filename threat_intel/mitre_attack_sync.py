import requests
import json
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

class MitreAttackSync:
    """Syncs MITRE ATT&CK framework data"""
    
    ENTERPRISE_ATTACK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
    
    def __init__(self, es_client):
        self.es = es_client
    
    def sync(self):
        """Sync MITRE ATT&CK data"""
        try:
            # Download MITRE ATT&CK data
            logger.info("Downloading MITRE ATT&CK framework...")
            response = requests.get(self.ENTERPRISE_ATTACK_URL, timeout=30)
            response.raise_for_status()
            
            attack_data = response.json()
            
            # Process tactics
            tactics = self._extract_tactics(attack_data)
            logger.info(f"Extracted {len(tactics)} tactics")
            self._store_tactics(tactics)
            
            # Process techniques
            techniques = self._extract_techniques(attack_data)
            logger.info(f"Extracted {len(techniques)} techniques")
            self._store_techniques(techniques)
            
            # Process groups
            groups = self._extract_groups(attack_data)
            logger.info(f"Extracted {len(groups)} threat groups")
            self._store_groups(groups)
            
            # Process software
            software = self._extract_software(attack_data)
            logger.info(f"Extracted {len(software)} software/malware")
            self._store_software(software)
            
            logger.info("MITRE ATT&CK sync completed")
            
        except Exception as e:
            logger.error(f"Error syncing MITRE ATT&CK: {e}")
    
    def _extract_tactics(self, data):
        """Extract tactics from MITRE data"""
        tactics = []
        
        for obj in data.get('objects', []):
            if obj.get('type') == 'x-mitre-tactic':
                tactic = {
                    'id': obj.get('external_references', [{}])[0].get('external_id', ''),
                    'name': obj.get('name', ''),
                    'description': obj.get('description', ''),
                    'short_name': obj.get('x_mitre_shortname', ''),
                    'created': obj.get('created', ''),
                    'modified': obj.get('modified', '')
                }
                tactics.append(tactic)
        
        return tactics
    
    def _extract_techniques(self, data):
        """Extract techniques from MITRE data"""
        techniques = []
        
        for obj in data.get('objects', []):
            if obj.get('type') == 'attack-pattern':
                ext_refs = obj.get('external_references', [{}])
                
                technique = {
                    'id': ext_refs[0].get('external_id', '') if ext_refs else '',
                    'name': obj.get('name', ''),
                    'description': obj.get('description', ''),
                    'tactics': [phase['phase_name'] for phase in obj.get('kill_chain_phases', [])],
                    'platforms': obj.get('x_mitre_platforms', []),
                    'data_sources': obj.get('x_mitre_data_sources', []),
                    'detection': obj.get('x_mitre_detection', ''),
                    'is_subtechnique': obj.get('x_mitre_is_subtechnique', False),
                    'created': obj.get('created', ''),
                    'modified': obj.get('modified', '')
                }
                techniques.append(technique)
        
        return techniques
    
    def _extract_groups(self, data):
        """Extract threat groups from MITRE data"""
        groups = []
        
        for obj in data.get('objects', []):
            if obj.get('type') == 'intrusion-set':
                ext_refs = obj.get('external_references', [{}])
                
                group = {
                    'id': ext_refs[0].get('external_id', '') if ext_refs else '',
                    'name': obj.get('name', ''),
                    'aliases': obj.get('aliases', []),
                    'description': obj.get('description', ''),
                    'created': obj.get('created', ''),
                    'modified': obj.get('modified', '')
                }
                groups.append(group)
        
        return groups
    
    def _extract_software(self, data):
        """Extract software/malware from MITRE data"""
        software = []
        
        for obj in data.get('objects', []):
            if obj.get('type') in ['malware', 'tool']:
                ext_refs = obj.get('external_references', [{}])
                
                sw = {
                    'id': ext_refs[0].get('external_id', '') if ext_refs else '',
                    'name': obj.get('name', ''),
                    'type': obj.get('type', ''),
                    'description': obj.get('description', ''),
                    'platforms': obj.get('x_mitre_platforms', []),
                    'created': obj.get('created', ''),
                    'modified': obj.get('modified', '')
                }
                software.append(sw)
        
        return software
    
    def _store_tactics(self, tactics):
        """Store tactics in Elasticsearch"""
        for tactic in tactics:
            try:
                doc = {
                    '@timestamp': datetime.utcnow().isoformat(),
                    'intel_type': 'mitre_tactic',
                    **tactic
                }
                self.es.index(
                    index='threat-intel-mitre',
                    id=tactic['id'],
                    document=doc
                )
            except Exception as e:
                logger.error(f"Error storing tactic {tactic.get('id')}: {e}")
    
    def _store_techniques(self, techniques):
        """Store techniques in Elasticsearch"""
        for technique in techniques:
            try:
                doc = {
                    '@timestamp': datetime.utcnow().isoformat(),
                    'intel_type': 'mitre_technique',
                    **technique
                }
                self.es.index(
                    index='threat-intel-mitre',
                    id=technique['id'],
                    document=doc
                )
            except Exception as e:
                logger.error(f"Error storing technique {technique.get('id')}: {e}")
    
    def _store_groups(self, groups):
        """Store groups in Elasticsearch"""
        for group in groups:
            try:
                doc = {
                    '@timestamp': datetime.utcnow().isoformat(),
                    'intel_type': 'threat_group',
                    **group
                }
                self.es.index(
                    index='threat-intel-groups',
                    id=group['id'],
                    document=doc
                )
            except Exception as e:
                logger.error(f"Error storing group {group.get('id')}: {e}")
    
    def _store_software(self, software):
        """Store software in Elasticsearch"""
        for sw in software:
            try:
                doc = {
                    '@timestamp': datetime.utcnow().isoformat(),
                    'intel_type': 'malware_software',
                    **sw
                }
                self.es.index(
                    index='threat-intel-software',
                    id=sw['id'],
                    document=doc
                )
            except Exception as e:
                logger.error(f"Error storing software {sw.get('id')}: {e}")
