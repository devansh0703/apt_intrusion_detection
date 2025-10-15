#!/bin/bash

# Quick test script to verify system functionality

echo "🧪 APT Detection System - Test Suite"
echo "======================================"
echo ""

# Test Elasticsearch
echo "Testing Elasticsearch..."
if curl -s http://localhost:9200/_cluster/health | grep -q "cluster_name"; then
    echo "✅ Elasticsearch is responding"
else
    echo "❌ Elasticsearch is not responding"
    exit 1
fi

# Test Kibana
echo ""
echo "Testing Kibana..."
if curl -s http://localhost:5601/api/status | grep -q "statusCode"; then
    echo "✅ Kibana is responding"
else
    echo "❌ Kibana is not responding"
fi

# Test Rule Engine
echo ""
echo "Testing Rule Engine..."
if curl -s http://localhost:8000/health | grep -q "healthy"; then
    echo "✅ Rule Engine is healthy"
    
    # Get rule count
    RULE_COUNT=$(curl -s http://localhost:8000/rules | jq -r '.count // 0')
    echo "  → Loaded rules: $RULE_COUNT"
else
    echo "❌ Rule Engine is not responding"
fi

# Test Analyst UI
echo ""
echo "Testing Analyst UI..."
if curl -s http://localhost:3000/health | grep -q "healthy"; then
    echo "✅ Analyst UI is responding"
else
    echo "❌ Analyst UI is not responding"
fi

# Check indices
echo ""
echo "Checking Elasticsearch indices..."
curl -s "http://localhost:9200/_cat/indices/apt-*?v&h=index,docs.count" | head -10

# Check for alerts
echo ""
echo "Checking for recent alerts..."
ALERT_COUNT=$(curl -s "http://localhost:9200/apt-alerts-*/_count" | jq -r '.count // 0')
echo "  → Total alerts: $ALERT_COUNT"

# Check for ML detections
echo ""
echo "Checking for ML detections..."
ML_COUNT=$(curl -s "http://localhost:9200/ml-detections-*/_count" | jq -r '.count // 0')
echo "  → Total ML detections: $ML_COUNT"

# Check for correlations
echo ""
echo "Checking for attack chain correlations..."
CORR_COUNT=$(curl -s "http://localhost:9200/apt-correlations-*/_count" | jq -r '.count // 0')
echo "  → Total correlations: $CORR_COUNT"

echo ""
echo "======================================"
echo "Test suite completed!"
echo ""
