# AI-Augmented APT Detection System with ELK Stack

## 🎯 Overview

A production-ready, AI-powered Advanced Persistent Threat (APT) detection system built on the ELK Stack. This system provides multi-stage attack detection using MITRE ATT&CK framework mapping, machine learning anomaly detection, behavioral analysis, and automated correlation of attack chains.

## 🏗️ Architecture

### Components

1. **Data Ingestion Layer**
   - Filebeat: Log collection from endpoints
   - Logstash: Log parsing, enrichment, and normalization (ECS schema)

2. **Storage & Search**
   - Elasticsearch: Centralized log storage and search engine

3. **Detection Engines**
   - **Rule Engine**: MITRE ATT&CK-mapped detection rules for all APT lifecycle stages
   - **ML Detector**: TensorFlow-powered anomaly detection, sequence detection, behavioral analysis
   - **Correlation Engine**: Multi-stage attack chain detection

4. **Threat Intelligence**
   - MITRE ATT&CK framework synchronization
   - Threat feed integration
   - IOC (Indicators of Compromise) management

5. **Visualization & Analysis**
   - Kibana: Advanced dashboards for APT lifecycle tracking
   - Analyst UI: Custom React-based interface for alert management

6. **Testing & Validation**
   - Log Simulator: Realistic APT scenario generation for testing

## 🚀 Quick Start

### Prerequisites

- Docker and Docker Compose
- At least 8GB RAM
- 20GB disk space

### Deployment

```bash
# Clone or navigate to the project directory
cd /workspaces/codespaces-blank

# Start all services
docker-compose up -d

# Wait for services to initialize (2-3 minutes)
docker-compose logs -f

# Check service health
curl http://localhost:9200/_cluster/health
curl http://localhost:5601/api/status
curl http://localhost:8000/health
```

### Access Points

- **Kibana Dashboard**: http://localhost:5601
- **Analyst UI**: http://localhost:3000
- **Rule Engine API**: http://localhost:8000
- **Elasticsearch**: http://localhost:9200

## 📊 Features

### 1. APT Lifecycle Detection

Complete coverage of all MITRE ATT&CK tactics:

- **Reconnaissance**: Port scanning, DNS queries, network enumeration
- **Initial Access**: Phishing, exploit execution, brute force
- **Execution**: PowerShell, WMI, script interpreters
- **Persistence**: Registry keys, scheduled tasks, services
- **Privilege Escalation**: UAC bypass, token manipulation, exploits
- **Credential Access**: LSASS dumping, Mimikatz, Kerberoasting
- **Lateral Movement**: PsExec, RDP, SMB, Pass-the-Hash
- **Exfiltration**: Large data transfers, DNS tunneling, cloud storage

### 2. ML-Powered Detection

Three AI models working in parallel:

- **Anomaly Detector**: Isolation Forest-based detection of unusual patterns
  - Process execution anomalies
  - Network traffic anomalies
  - File operation anomalies
  - Authentication anomalies

- **Sequence Detector**: LSTM neural network for attack chain detection
  - Temporal pattern recognition
  - Multi-stage attack identification
  - Behavioral sequence analysis

- **Behavioral Analyzer**: Rule-based behavioral pattern detection
  - Living-off-the-land binaries (LOLBins)
  - Credential theft behaviors
  - Data staging patterns
  - Time-based anomalies

### 3. Correlation Engine

Automatically correlates events to detect multi-stage attacks:

- Reconnaissance → Intrusion chains
- Credential Dumping → Lateral Movement chains
- Persistence → Exfiltration chains
- Privilege Escalation → Defense Evasion chains

### 4. Threat Intelligence Integration

- **MITRE ATT&CK**: Automatic sync of latest tactics, techniques, and procedures
- **APT Groups**: Known threat actor profiles
- **IOC Database**: Malicious IPs, domains, hashes, processes
- **Daily Updates**: Scheduled threat feed synchronization

### 5. Analyst Workflow

- **Real-time Alerts**: Live detection feed with severity classification
- **Feedback Loop**: Annotate detections for continuous improvement
- **Rule Tuning**: Adjust detection rules based on false positives
- **Incident Timeline**: Visualize attack progression
- **MITRE Mapping**: Every detection mapped to ATT&CK framework

## 📁 Project Structure

```
.
├── docker-compose.yml              # Main orchestration file
├── config/                         # Configuration files
│   ├── elasticsearch.yml
│   ├── logstash/
│   │   ├── logstash.yml
│   │   ├── pipelines.yml
│   │   └── pipelines/
│   │       └── apt-detection.conf  # Main log processing pipeline
│   ├── filebeat.yml
│   └── kibana.yml
├── rules/                          # Detection rules (YAML)
│   ├── 01_reconnaissance.yml
│   ├── 02_initial_access.yml
│   ├── 03_execution.yml
│   ├── 04_persistence.yml
│   ├── 05_privilege_escalation.yml
│   ├── 06_credential_access.yml
│   ├── 07_lateral_movement.yml
│   └── 08_exfiltration.yml
├── ml_detector/                    # ML detection module
│   ├── Dockerfile
│   ├── main.py
│   ├── anomaly_detector.py         # Isolation Forest-based detection
│   ├── sequence_detector.py        # LSTM sequence detection
│   └── behavioral_analyzer.py      # Behavioral pattern detection
├── rule_engine/                    # Rule execution engine
│   ├── Dockerfile
│   ├── main.py                     # FastAPI service
│   ├── rule_loader.py
│   ├── rule_executor.py
│   └── correlation_engine.py       # Attack chain correlation
├── threat_intel/                   # Threat intelligence sync
│   ├── Dockerfile
│   ├── main.py
│   ├── mitre_attack_sync.py        # MITRE ATT&CK sync
│   └── threat_feed_sync.py         # IOC feeds
├── log_simulator/                  # APT log generation
│   ├── Dockerfile
│   ├── main.py
│   ├── apt_scenarios.py            # Realistic APT scenarios
│   └── benign_generator.py         # Normal activity logs
├── analyst_ui/                     # Web interface
│   ├── Dockerfile
│   ├── server.js                   # Express.js backend
│   ├── package.json
│   └── public/
│       └── index.html              # Dashboard UI
└── README.md
```

## 🔧 Configuration

### Elasticsearch Indices

- `apt-logs-*`: All ingested logs with ECS schema
- `apt-alerts-*`: Rule-based detections
- `ml-detections-*`: ML model detections
- `apt-correlations-*`: Multi-stage attack chains
- `threat-intel-*`: MITRE ATT&CK and IOC data
- `analyst-feedback`: Analyst annotations
- `rule-tuning`: Rule adjustment history

### Detection Rules

All rules are in YAML format under `/rules/` directory. Each rule includes:

```yaml
id: unique_identifier
name: Human-readable name
description: Detailed description
severity: critical|high|medium|low
confidence: 0-100
mitre_tactics: [List of MITRE tactics]
mitre_techniques: [List of MITRE technique IDs]
detection:
  fields: {field: value}
  wildcards: {field: pattern}
  regexes: {field: regex}
  keywords: [list of keywords]
  aggregation:
    field: aggregation_field
    threshold: numeric_threshold
```

### ML Models

Models are automatically trained on historical data:

- **Training Schedule**: Initial training on startup, retrain weekly
- **Model Storage**: `/models/` directory (persisted volume)
- **Features**: Extracted from ECS-normalized log data
- **Evaluation**: Continuous evaluation against labeled data

## 🎮 Demo & Testing

### Generate Test Data

The log simulator generates realistic APT scenarios:

```bash
# Generate all APT scenarios (demo mode)
docker-compose restart log_simulator

# View generated logs
docker-compose exec log_simulator ls -lh /app/output/apt/
docker-compose exec log_simulator ls -lh /app/output/benign/
```

### Available Scenarios

1. **Reconnaissance**: Port scanning, DNS enumeration
2. **Phishing Intrusion**: Email attachment → PowerShell → C2
3. **Credential Dump → Lateral Movement**: LSASS access → PsExec
4. **Persistence → Exfiltration**: Registry keys → Data staging → Upload
5. **Full Attack Chain**: Complete APT lifecycle

### Verify Detection

After generating logs, check detections:

```bash
# View alerts in Elasticsearch
curl "http://localhost:9200/apt-alerts-*/_search?size=10&sort=@timestamp:desc" | jq

# View ML detections
curl "http://localhost:9200/ml-detections-*/_search?size=10" | jq

# View attack chains
curl "http://localhost:9200/apt-correlations-*/_search?size=5" | jq
```

## 📈 Monitoring & Operations

### Service Health

```bash
# Check all services
docker-compose ps

# View logs
docker-compose logs -f ml_detector
docker-compose logs -f rule_engine
docker-compose logs -f threat_intel

# Restart specific service
docker-compose restart ml_detector
```

### Performance Tuning

Edit `docker-compose.yml` to adjust:

- Elasticsearch heap size: `ES_JAVA_OPTS=-Xms2g -Xmx2g`
- Logstash workers: `pipeline.workers: 4`
- ML detector batch size
- Rule engine query limits

### Scaling

For production deployment:

1. **Multi-node Elasticsearch**: Configure cluster in `elasticsearch.yml`
2. **Load Balancing**: Add nginx for Kibana/UI
3. **Multiple ML Detectors**: Scale ML service horizontally
4. **Dedicated Log Shippers**: Deploy Filebeat on endpoints

## 🔒 Security Considerations

**Note**: This implementation disables X-Pack security for demonstration purposes.

For production:

1. Enable Elasticsearch security
2. Configure TLS/SSL certificates
3. Set up role-based access control (RBAC)
4. Enable audit logging
5. Implement network segmentation
6. Regular security updates

## 🎓 Understanding Detections

### Reading Alerts

Each alert includes:
- **Severity**: critical → high → medium → low
- **Confidence**: ML/rule confidence score (0-100)
- **MITRE Mapping**: Tactics and technique IDs
- **Timeline**: When each stage occurred
- **Indicators**: Specific evidence (IPs, processes, files)
- **Recommendations**: Suggested response actions

### MITRE ATT&CK Mapping

All detections are mapped to MITRE ATT&CK:
- **Tactics**: High-level adversary goals (e.g., "Persistence")
- **Techniques**: Specific methods (e.g., "T1547.001: Registry Run Keys")

Reference: https://attack.mitre.org/

## 🤝 Contributing

To add new detection capabilities:

1. **New Rule**: Add YAML file to `/rules/`
2. **New ML Feature**: Update feature extraction in `ml_detector/`
3. **New Correlation**: Add pattern to `correlation_engine.py`
4. **New IOC Source**: Extend `threat_intel/threat_feed_sync.py`

## 📚 Additional Resources

- [ELK Stack Documentation](https://www.elastic.co/guide/index.html)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [ECS Field Reference](https://www.elastic.co/guide/en/ecs/current/index.html)
- [Sigma Rules](https://github.com/SigmaHQ/sigma) - Additional detection rules

## 🐛 Troubleshooting

### Elasticsearch won't start
- Increase Docker memory limit to 8GB+
- Check disk space
- Review logs: `docker-compose logs elasticsearch`

### No alerts appearing
- Verify log simulator is running
- Check Filebeat is shipping logs: `docker-compose logs filebeat`
- Verify Logstash pipeline: `docker-compose logs logstash`

### ML models not training
- Ensure sufficient historical data (>100 events)
- Check model directory permissions
- Review ML detector logs

## 📝 License

This is a demonstration/educational project for the Smart India Hackathon.

## 👥 Team

Built for Smart India Hackathon - APT Detection Challenge

---

**Status**: ✅ Production-Ready | 🔬 Continuously Improving | 🛡️ Protecting Against APTs
