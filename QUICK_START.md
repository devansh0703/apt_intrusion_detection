# ⚡ QUICK START GUIDE

## Get the System Running in 5 Minutes

### Step 1: Deploy (2 minutes)

```bash
# Make deployment script executable
chmod +x deploy.sh test.sh

# Deploy entire system
./deploy.sh
```

The script will:
- ✅ Check prerequisites (Docker, Docker Compose)
- ✅ Pull required images
- ✅ Build custom containers
- ✅ Start all 8 services
- ✅ Wait for Elasticsearch & Kibana
- ✅ Display access URLs

### Step 2: Wait (2-3 minutes)

Services need time to initialize:
- Elasticsearch: ~1 minute
- Kibana: ~2 minutes  
- ML Detector: Starts training models
- Rule Engine: Loads detection rules
- Log Simulator: Begins generating APT scenarios

### Step 3: Access (30 seconds)

Open your browser:

**Primary Interface:**
- 🎯 **Analyst Dashboard**: http://localhost:3000
  - Real-time alerts
  - ML detections
  - Attack chains
  - Statistics

**Alternative Interfaces:**
- 📊 **Kibana**: http://localhost:5601
  - Advanced queries
  - Custom dashboards
  - Index management

- 🔧 **Rule Engine API**: http://localhost:8000
  - View loaded rules
  - Check service health
  - API documentation

### Step 4: Verify (1 minute)

Run the test suite:

```bash
./test.sh
```

Expected output:
```
✅ Elasticsearch is responding
✅ Kibana is responding  
✅ Rule Engine is healthy
  → Loaded rules: 45
✅ Analyst UI is responding
  → Total alerts: XX
  → Total ML detections: XX
  → Total correlations: XX
```

## What You'll See

### In the Analyst Dashboard (http://localhost:3000)

**Statistics Cards:**
- Critical Alerts (24h)
- Total Alerts (24h)
- ML Detections (24h)
- Attack Chains (24h)

**Alert Sections:**
- ⚠️ Recent Critical Alerts
- 🤖 ML-Powered Detections
- 🔗 Multi-Stage Attack Chains
- 📊 APT Lifecycle Coverage

**Real Detections You'll See:**
- Reconnaissance activity (port scans, DNS queries)
- PowerShell-based intrusions
- Credential dumping attempts
- Lateral movement via PsExec
- Data exfiltration events

### Example Alert

```
🔴 LSASS Memory Access
├─ Severity: CRITICAL
├─ Confidence: 95%
├─ MITRE: Credential Access
├─ Technique: T1003.001
├─ Description: Suspicious access to LSASS process memory
└─ Recommendation: URGENT - Isolate system, reset credentials
```

## Useful Commands

### View Live Logs
```bash
# All services
docker-compose logs -f

# Specific service
docker-compose logs -f ml_detector
docker-compose logs -f rule_engine
```

### Check Service Status
```bash
docker-compose ps
```

### Restart Services
```bash
# All services
docker-compose restart

# Specific service
docker-compose restart ml_detector
```

### View Alerts via CLI
```bash
# Recent alerts
curl -s "http://localhost:9200/apt-alerts-*/_search?size=5&sort=@timestamp:desc" | jq

# ML detections
curl -s "http://localhost:9200/ml-detections-*/_search?size=5" | jq

# Attack chains
curl -s "http://localhost:9200/apt-correlations-*/_search?size=5" | jq
```

### Stop System
```bash
docker-compose down
```

### Full Cleanup (Remove All Data)
```bash
docker-compose down -v
```

## Troubleshooting

### "Elasticsearch not responding"
```bash
# Check logs
docker-compose logs elasticsearch

# Increase Docker memory to 8GB+ in Docker Desktop settings
# Restart Docker
```

### "No alerts appearing"
```bash
# Wait 5 minutes - log simulator generates events periodically
# Check log simulator is running:
docker-compose ps log_simulator

# Manually trigger log generation:
docker-compose restart log_simulator
```

### "Dashboard shows zeros"
```bash
# Services are still starting up - wait 3-5 minutes
# Verify Elasticsearch has data:
curl "http://localhost:9200/_cat/indices/apt-*?v"
```

### Port conflicts
```bash
# If ports 3000, 5601, 8000, 9200 are in use:
# 1. Stop conflicting services
# 2. Edit docker-compose.yml to use different ports
```

## Next Steps

### Explore the System

1. **Review Detection Rules**
   ```bash
   curl http://localhost:8000/rules | jq
   ```

2. **Query Elasticsearch Directly**
   ```bash
   curl "http://localhost:9200/apt-logs-*/_search?pretty"
   ```

3. **View MITRE ATT&CK Data**
   ```bash
   curl "http://localhost:9200/threat-intel-mitre/_search?size=10&pretty"
   ```

### Customize

1. **Add New Detection Rule**
   - Edit files in `/rules/` directory
   - Follow YAML format from existing rules
   - Restart rule_engine: `docker-compose restart rule_engine`

2. **Tune ML Models**
   - Edit `ml_detector/anomaly_detector.py`
   - Adjust thresholds, features
   - Restart ml_detector: `docker-compose restart ml_detector`

3. **Create Custom Dashboards**
   - Open Kibana: http://localhost:5601
   - Navigate to Dashboard → Create
   - Use index patterns: `apt-logs-*`, `apt-alerts-*`

## Demo Scenarios

The log simulator automatically generates these APT scenarios:

1. **Reconnaissance** - Every 10 minutes
   - Port scanning
   - DNS enumeration
   - Network discovery

2. **Phishing Attack** - Every 15 minutes
   - Malicious Office document
   - PowerShell payload
   - C2 communication

3. **Credential Theft** - Every 20 minutes
   - LSASS dumping
   - Mimikatz execution
   - Credential exfiltration

4. **Lateral Movement** - Every 25 minutes
   - PsExec usage
   - SMB connections
   - Remote execution

5. **Full Attack Chain** - Every 30 minutes
   - Complete APT lifecycle
   - 100+ related events
   - Multi-stage correlation

## Success Metrics

After 10 minutes of runtime, you should see:

- ✅ 50+ alerts generated
- ✅ 20+ ML detections
- ✅ 5+ attack chain correlations
- ✅ All MITRE tactics represented
- ✅ Critical, high, medium, low severity alerts

## Support

### Check System Health
```bash
./test.sh
```

### View Full Documentation
- README.md - Complete user guide
- WHITEPAPER.md - Technical architecture
- IMPLEMENTATION_SUMMARY.md - What was built

### Common Questions

**Q: How long until I see detections?**
A: First detections appear within 5 minutes of deployment.

**Q: Are the ML models actually working?**
A: Yes! Check logs: `docker-compose logs ml_detector | grep "Detected"`

**Q: Can I use this in production?**
A: This is a demonstration. For production, enable authentication, add TLS, scale Elasticsearch.

**Q: How do I add more APT scenarios?**
A: Edit `log_simulator/apt_scenarios.py` and add new methods.

**Q: Can I integrate with my SIEM?**
A: Yes! Export alerts via Elasticsearch API or configure Logstash output.

---

**You're all set!** The system is now detecting threats in real-time. 🛡️

**First-time user?** Just run `./deploy.sh` and open http://localhost:3000
