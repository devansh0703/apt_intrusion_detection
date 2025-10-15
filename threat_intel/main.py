import os
import time
import logging
import schedule
from datetime import datetime
from elasticsearch import Elasticsearch
from mitre_attack_sync import MitreAttackSync
from threat_feed_sync import ThreatFeedSync

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class ThreatIntelService:
    def __init__(self):
        self.es_host = os.getenv('ELASTICSEARCH_HOST', 'http://elasticsearch:9200')
        self.es = Elasticsearch([self.es_host])
        
        self.mitre_sync = MitreAttackSync(self.es)
        self.feed_sync = ThreatFeedSync(self.es)
    
    def wait_for_elasticsearch(self):
        """Wait for Elasticsearch"""
        max_retries = 30
        for i in range(max_retries):
            try:
                if self.es.ping():
                    logger.info("Elasticsearch is ready")
                    return True
            except:
                logger.warning(f"Waiting for Elasticsearch... ({i+1}/{max_retries})")
                time.sleep(2)
        raise Exception("Elasticsearch not available")
    
    def sync_all(self):
        """Sync all threat intelligence"""
        logger.info("Starting threat intelligence sync...")
        
        try:
            # Sync MITRE ATT&CK
            logger.info("Syncing MITRE ATT&CK framework...")
            self.mitre_sync.sync()
            
            # Sync threat feeds
            logger.info("Syncing threat intelligence feeds...")
            self.feed_sync.sync()
            
            logger.info("Threat intelligence sync completed")
            
        except Exception as e:
            logger.error(f"Error syncing threat intelligence: {e}", exc_info=True)
    
    def run(self):
        """Run threat intelligence service"""
        logger.info("Threat Intelligence Service started")
        
        # Initial sync
        self.sync_all()
        
        # Schedule daily updates
        schedule.every().day.at("02:00").do(self.sync_all)
        
        # Run scheduler
        while True:
            schedule.run_pending()
            time.sleep(60)

def main():
    service = ThreatIntelService()
    service.wait_for_elasticsearch()
    service.run()

if __name__ == '__main__':
    main()
