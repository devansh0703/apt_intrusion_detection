import os
import time
import logging
from datetime import datetime, timedelta
from elasticsearch import Elasticsearch
from anomaly_detector import AnomalyDetector
from sequence_detector import SequenceDetector
from behavioral_analyzer import BehavioralAnalyzer

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class MLDetectorService:
    def __init__(self):
        self.es_host = os.getenv('ELASTICSEARCH_HOST', 'http://elasticsearch:9200')
        self.es = Elasticsearch([self.es_host])
        self.model_path = os.getenv('MODEL_PATH', '/app/models')
        
        # Initialize detectors
        self.anomaly_detector = AnomalyDetector(self.es, self.model_path)
        self.sequence_detector = SequenceDetector(self.es, self.model_path)
        self.behavioral_analyzer = BehavioralAnalyzer(self.es, self.model_path)
        
        logger.info("ML Detector Service initialized")
    
    def wait_for_elasticsearch(self):
        """Wait for Elasticsearch to be ready"""
        max_retries = 30
        retry_count = 0
        
        while retry_count < max_retries:
            try:
                if self.es.ping():
                    logger.info("Elasticsearch is ready")
                    return True
            except Exception as e:
                logger.warning(f"Waiting for Elasticsearch... ({retry_count + 1}/{max_retries})")
                time.sleep(2)
                retry_count += 1
        
        raise Exception("Elasticsearch not available")
    
    def train_models(self):
        """Train all ML models"""
        logger.info("Training ML models...")
        
        # Train anomaly detector
        logger.info("Training anomaly detection model...")
        self.anomaly_detector.train()
        
        # Train sequence detector
        logger.info("Training sequence detection model...")
        self.sequence_detector.train()
        
        # Train behavioral analyzer
        logger.info("Training behavioral analysis model...")
        self.behavioral_analyzer.train()
        
        logger.info("All models trained successfully")
    
    def run_detection_loop(self):
        """Main detection loop"""
        logger.info("Starting detection loop...")
        
        while True:
            try:
                # Get recent logs
                end_time = datetime.utcnow()
                start_time = end_time - timedelta(minutes=5)
                
                # Run anomaly detection
                anomalies = self.anomaly_detector.detect(start_time, end_time)
                if anomalies:
                    logger.info(f"Detected {len(anomalies)} anomalies")
                    self._store_detections(anomalies, 'anomaly')
                
                # Run sequence detection
                sequences = self.sequence_detector.detect(start_time, end_time)
                if sequences:
                    logger.info(f"Detected {len(sequences)} attack sequences")
                    self._store_detections(sequences, 'sequence')
                
                # Run behavioral analysis
                behaviors = self.behavioral_analyzer.analyze(start_time, end_time)
                if behaviors:
                    logger.info(f"Detected {len(behaviors)} behavioral anomalies")
                    self._store_detections(behaviors, 'behavioral')
                
                # Sleep for 1 minute before next iteration
                time.sleep(60)
                
            except Exception as e:
                logger.error(f"Error in detection loop: {e}", exc_info=True)
                time.sleep(10)
    
    def _store_detections(self, detections, detection_type):
        """Store detections in Elasticsearch"""
        for detection in detections:
            doc = {
                '@timestamp': datetime.utcnow().isoformat(),
                'detection_type': detection_type,
                'ml_model': detection.get('model', 'unknown'),
                'confidence': detection.get('confidence', 0),
                'severity': detection.get('severity', 'medium'),
                'description': detection.get('description', ''),
                'indicators': detection.get('indicators', []),
                'affected_entities': detection.get('affected_entities', {}),
                'mitre_tactics': detection.get('mitre_tactics', []),
                'mitre_techniques': detection.get('mitre_techniques', []),
                'event_ids': detection.get('event_ids', []),
                'recommendations': detection.get('recommendations', [])
            }
            
            try:
                self.es.index(
                    index=f"ml-detections-{datetime.utcnow().strftime('%Y.%m.%d')}",
                    document=doc
                )
            except Exception as e:
                logger.error(f"Error storing detection: {e}")

def main():
    service = MLDetectorService()
    
    # Wait for Elasticsearch
    service.wait_for_elasticsearch()
    
    # Train models (skip if models already exist)
    if not os.path.exists(os.path.join(service.model_path, 'anomaly_detector.pkl')):
        logger.info("Models not found, training new models...")
        service.train_models()
    else:
        logger.info("Loading existing models...")
    
    # Run detection loop
    service.run_detection_loop()

if __name__ == '__main__':
    main()
