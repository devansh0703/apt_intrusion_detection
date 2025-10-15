import os
import yaml
import glob
import logging

logger = logging.getLogger(__name__)

class RuleLoader:
    """Loads and manages detection rules"""
    
    def __init__(self, rule_dir):
        self.rule_dir = rule_dir
        self.rules_cache = []
    
    def load_rules(self):
        """Load all rules from directory"""
        rules = []
        
        # Find all YAML rule files
        rule_files = glob.glob(os.path.join(self.rule_dir, '**/*.yml'), recursive=True)
        rule_files.extend(glob.glob(os.path.join(self.rule_dir, '**/*.yaml'), recursive=True))
        
        for rule_file in rule_files:
            try:
                with open(rule_file, 'r') as f:
                    rule_data = yaml.safe_load(f)
                    
                    if isinstance(rule_data, list):
                        rules.extend(rule_data)
                    elif isinstance(rule_data, dict):
                        rules.append(rule_data)
                        
            except Exception as e:
                logger.error(f"Error loading rule file {rule_file}: {e}")
        
        self.rules_cache = rules
        return rules
    
    def get_rule_by_id(self, rule_id):
        """Get a specific rule by ID"""
        for rule in self.rules_cache:
            if rule.get('id') == rule_id:
                return rule
        return None
    
    def get_rules_by_tactic(self, tactic):
        """Get rules for a specific MITRE tactic"""
        return [
            rule for rule in self.rules_cache
            if tactic in rule.get('mitre_tactics', [])
        ]
    
    def get_rules_by_severity(self, severity):
        """Get rules by severity level"""
        return [
            rule for rule in self.rules_cache
            if rule.get('severity') == severity
        ]
