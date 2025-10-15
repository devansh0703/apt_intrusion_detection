import os
import logging
import asyncio
from datetime import datetime, timedelta
from fastapi import FastAPI, BackgroundTasks
from elasticsearch import Elasticsearch
from rule_loader import RuleLoader
from rule_executor import RuleExecutor
from correlation_engine import CorrelationEngine
import uvicorn

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = FastAPI(title="APT Detection Rule Engine")

class RuleEngineService:
    def __init__(self):
        self.es_host = os.getenv('ELASTICSEARCH_HOST', 'http://elasticsearch:9200')
        self.es = Elasticsearch([self.es_host])
        self.rule_dir = os.getenv('RULE_DIR', '/app/rules')
        
        self.rule_loader = RuleLoader(self.rule_dir)
        self.rule_executor = RuleExecutor(self.es)
        self.correlation_engine = CorrelationEngine(self.es)
        
        self.running = False
    
    def wait_for_elasticsearch(self):
        """Wait for Elasticsearch"""
        import time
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
    
    async def run_detection_loop(self):
        """Main detection loop"""
        logger.info("Starting rule engine detection loop...")
        self.running = True
        
        while self.running:
            try:
                # Load/reload rules
                rules = self.rule_loader.load_rules()
                logger.info(f"Loaded {len(rules)} detection rules")
                
                # Execute rules
                end_time = datetime.utcnow()
                start_time = end_time - timedelta(minutes=5)
                
                for rule in rules:
                    try:
                        matches = await self.rule_executor.execute_rule(rule, start_time, end_time)
                        if matches:
                            logger.info(f"Rule '{rule['name']}' matched {len(matches)} events")
                            await self._store_alerts(rule, matches)
                    except Exception as e:
                        logger.error(f"Error executing rule {rule.get('name')}: {e}")
                
                # Run correlation
                correlations = await self.correlation_engine.correlate(start_time, end_time)
                if correlations:
                    logger.info(f"Found {len(correlations)} correlated events")
                    await self._store_correlations(correlations)
                
                # Sleep
                await asyncio.sleep(60)
                
            except Exception as e:
                logger.error(f"Error in detection loop: {e}", exc_info=True)
                await asyncio.sleep(10)
    
    async def _store_alerts(self, rule, matches):
        """Store alerts in Elasticsearch"""
        for match in matches:
            alert = {
                '@timestamp': datetime.utcnow().isoformat(),
                'rule': {
                    'id': rule.get('id', ''),
                    'name': rule.get('name', ''),
                    'description': rule.get('description', ''),
                    'severity': rule.get('severity', 'medium'),
                    'mitre_tactics': rule.get('mitre_tactics', []),
                    'mitre_techniques': rule.get('mitre_techniques', [])
                },
                'event': match,
                'alert_type': 'rule_match',
                'confidence': rule.get('confidence', 80)
            }
            
            try:
                self.es.index(
                    index=f"apt-alerts-{datetime.utcnow().strftime('%Y.%m.%d')}",
                    document=alert
                )
            except Exception as e:
                logger.error(f"Error storing alert: {e}")
    
    async def _store_correlations(self, correlations):
        """Store correlations in Elasticsearch"""
        for correlation in correlations:
            try:
                self.es.index(
                    index=f"apt-correlations-{datetime.utcnow().strftime('%Y.%m.%d')}",
                    document=correlation
                )
            except Exception as e:
                logger.error(f"Error storing correlation: {e}")

# Global service instance
service = RuleEngineService()

@app.on_event("startup")
async def startup_event():
    """Startup event"""
    service.wait_for_elasticsearch()
    # Start detection loop in background
    asyncio.create_task(service.run_detection_loop())

@app.on_event("shutdown")
async def shutdown_event():
    """Shutdown event"""
    service.running = False

@app.get("/")
async def root():
    return {"service": "APT Detection Rule Engine", "status": "running"}

@app.get("/rules")
async def get_rules():
    """Get all loaded rules"""
    rules = service.rule_loader.load_rules()
    return {"count": len(rules), "rules": rules}

@app.get("/rules/{rule_id}")
async def get_rule(rule_id: str):
    """Get specific rule"""
    rules = service.rule_loader.load_rules()
    for rule in rules:
        if rule.get('id') == rule_id:
            return rule
    return {"error": "Rule not found"}

@app.post("/rules/reload")
async def reload_rules():
    """Reload rules from disk"""
    rules = service.rule_loader.load_rules()
    return {"message": "Rules reloaded", "count": len(rules)}

@app.get("/health")
async def health():
    """Health check"""
    es_status = service.es.ping()
    return {
        "status": "healthy" if es_status else "unhealthy",
        "elasticsearch": es_status,
        "running": service.running
    }

if __name__ == '__main__':
    uvicorn.run(app, host="0.0.0.0", port=8000)
