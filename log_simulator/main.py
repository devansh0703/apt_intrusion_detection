import os
import time
import logging
import random
from datetime import datetime, timedelta
from apt_scenarios import APTScenarioGenerator
from benign_generator import BenignLogGenerator

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class LogSimulator:
    def __init__(self):
        self.output_dir = '/app/output'
        self.apt_generator = APTScenarioGenerator(self.output_dir)
        self.benign_generator = BenignLogGenerator(self.output_dir)
        
        os.makedirs(f'{self.output_dir}/apt', exist_ok=True)
        os.makedirs(f'{self.output_dir}/benign', exist_ok=True)
    
    def run_continuous(self):
        """Run continuous log generation"""
        logger.info("Starting continuous log generation...")
        
        while True:
            try:
                # Generate benign logs (80% of traffic)
                logger.info("Generating benign logs...")
                self.benign_generator.generate_batch(count=100)
                
                # Randomly generate APT scenarios (20% of time)
                if random.random() < 0.2:
                    scenario = random.choice([
                        'reconnaissance',
                        'phishing_intrusion',
                        'credential_dump_lateral',
                        'persistence_exfiltration',
                        'full_attack_chain'
                    ])
                    logger.info(f"Generating APT scenario: {scenario}")
                    self.apt_generator.generate_scenario(scenario)
                
                # Sleep for a bit
                time.sleep(10)
                
            except Exception as e:
                logger.error(f"Error generating logs: {e}", exc_info=True)
                time.sleep(5)
    
    def run_demo(self):
        """Run demo with all APT scenarios"""
        logger.info("Running demo mode - generating all APT scenarios...")
        
        scenarios = [
            'reconnaissance',
            'phishing_intrusion',
            'credential_dump_lateral',
            'persistence_exfiltration',
            'privilege_escalation',
            'defense_evasion',
            'full_attack_chain'
        ]
        
        for scenario in scenarios:
            logger.info(f"Generating scenario: {scenario}")
            self.apt_generator.generate_scenario(scenario)
            time.sleep(2)
        
        # Generate benign logs
        logger.info("Generating benign logs...")
        self.benign_generator.generate_batch(count=500)
        
        logger.info("Demo completed!")

def main():
    simulator = LogSimulator()
    
    mode = os.getenv('MODE', 'demo')
    
    if mode == 'continuous':
        simulator.run_continuous()
    else:
        simulator.run_demo()
        # After demo, run continuous
        time.sleep(5)
        simulator.run_continuous()

if __name__ == '__main__':
    main()
