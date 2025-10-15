#!/bin/bash

# APT Detection System - Deployment Script
# Deploys full ELK-based APT detection system

set -e

echo "🛡️  APT Detection System - Deployment Script"
echo "================================================"
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Check prerequisites
echo "📋 Checking prerequisites..."

if ! command -v docker &> /dev/null; then
    echo -e "${RED}❌ Docker is not installed${NC}"
    exit 1
fi

if ! command -v docker-compose &> /dev/null; then
    echo -e "${RED}❌ Docker Compose is not installed${NC}"
    exit 1
fi

echo -e "${GREEN}✅ Docker and Docker Compose found${NC}"

# Check system resources
TOTAL_MEM=$(free -g | awk '/^Mem:/{print $2}')
if [ "$TOTAL_MEM" -lt 8 ]; then
    echo -e "${YELLOW}⚠️  Warning: System has less than 8GB RAM. Performance may be affected.${NC}"
fi

# Create necessary directories
echo ""
echo "📁 Creating directories..."
mkdir -p logs/{apt,benign}
mkdir -p models
mkdir -p intel_feeds

echo -e "${GREEN}✅ Directories created${NC}"

# Pull Docker images
echo ""
echo "📥 Pulling Docker images (this may take a few minutes)..."
docker-compose pull

# Build custom images
echo ""
echo "🔨 Building custom images..."
docker-compose build

# Start services
echo ""
echo "🚀 Starting services..."
docker-compose up -d

# Wait for Elasticsearch
echo ""
echo "⏳ Waiting for Elasticsearch to be ready..."
max_tries=30
count=0
until curl -s http://localhost:9200/_cluster/health | grep -q '"status":"green"\|"status":"yellow"'; do
    count=$((count + 1))
    if [ $count -gt $max_tries ]; then
        echo -e "${RED}❌ Elasticsearch failed to start${NC}"
        echo "Check logs with: docker-compose logs elasticsearch"
        exit 1
    fi
    echo "Waiting... ($count/$max_tries)"
    sleep 2
done

echo -e "${GREEN}✅ Elasticsearch is ready${NC}"

# Wait for Kibana
echo ""
echo "⏳ Waiting for Kibana to be ready..."
max_tries=30
count=0
until curl -s http://localhost:5601/api/status | grep -q '"state":"green"'; do
    count=$((count + 1))
    if [ $count -gt $max_tries ]; then
        echo -e "${YELLOW}⚠️  Kibana may take a bit longer to start${NC}"
        break
    fi
    echo "Waiting... ($count/$max_tries)"
    sleep 2
done

echo -e "${GREEN}✅ Kibana is ready${NC}"

# Check all services
echo ""
echo "🔍 Checking service status..."
docker-compose ps

# Display access information
echo ""
echo -e "${GREEN}================================================${NC}"
echo -e "${GREEN}✅ Deployment Complete!${NC}"
echo -e "${GREEN}================================================${NC}"
echo ""
echo "📊 Access Points:"
echo "  • Kibana Dashboard:  http://localhost:5601"
echo "  • Analyst UI:        http://localhost:3000"
echo "  • Rule Engine API:   http://localhost:8000"
echo "  • Elasticsearch:     http://localhost:9200"
echo ""
echo "📝 Useful Commands:"
echo "  • View logs:         docker-compose logs -f"
echo "  • Stop services:     docker-compose down"
echo "  • Restart:           docker-compose restart"
echo "  • View alerts:       curl http://localhost:9200/apt-alerts-*/_search | jq"
echo ""
echo "🧪 Testing:"
echo "  Log simulator is generating APT scenarios automatically."
echo "  Check the Analyst UI at http://localhost:3000 for detections."
echo ""
echo -e "${YELLOW}💡 Tip: Wait 2-3 minutes for all services to fully initialize${NC}"
echo ""
