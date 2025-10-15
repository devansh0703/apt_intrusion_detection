const express = require('express');
const axios = require('axios');
const bodyParser = require('body-parser');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const ES_HOST = process.env.ELASTICSEARCH_HOST || 'http://elasticsearch:9200';
const RULE_ENGINE_HOST = process.env.RULE_ENGINE_HOST || 'http://rule_engine:8000';

app.use(cors());
app.use(bodyParser.json());
app.use(express.static('public'));

// API Routes

// Get alerts
app.get('/api/alerts', async (req, res) => {
    try {
        const response = await axios.post(`${ES_HOST}/apt-alerts-*/_search`, {
            size: 100,
            sort: [{ '@timestamp': 'desc' }],
            query: {
                range: {
                    '@timestamp': {
                        gte: 'now-24h'
                    }
                }
            }
        });
        
        res.json({
            total: response.data.hits.total.value,
            alerts: response.data.hits.hits.map(hit => ({
                id: hit._id,
                ...hit._source
            }))
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Get ML detections
app.get('/api/ml-detections', async (req, res) => {
    try {
        const response = await axios.post(`${ES_HOST}/ml-detections-*/_search`, {
            size: 100,
            sort: [{ '@timestamp': 'desc' }],
            query: {
                range: {
                    '@timestamp': {
                        gte: 'now-24h'
                    }
                }
            }
        });
        
        res.json({
            total: response.data.hits.total.value,
            detections: response.data.hits.hits.map(hit => ({
                id: hit._id,
                ...hit._source
            }))
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Get correlations
app.get('/api/correlations', async (req, res) => {
    try {
        const response = await axios.post(`${ES_HOST}/apt-correlations-*/_search`, {
            size: 50,
            sort: [{ '@timestamp': 'desc' }],
            query: {
                range: {
                    '@timestamp': {
                        gte: 'now-24h'
                    }
                }
            }
        });
        
        res.json({
            total: response.data.hits.total.value,
            correlations: response.data.hits.hits.map(hit => ({
                id: hit._id,
                ...hit._source
            }))
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Get APT lifecycle statistics
app.get('/api/stats/lifecycle', async (req, res) => {
    try {
        const response = await axios.post(`${ES_HOST}/apt-logs-*,apt-alerts-*/_search`, {
            size: 0,
            aggs: {
                tactics: {
                    terms: {
                        field: 'threat.tactic.name.keyword',
                        size: 20
                    }
                },
                severity: {
                    terms: {
                        field: 'event.severity.keyword',
                        size: 10
                    }
                }
            },
            query: {
                range: {
                    '@timestamp': {
                        gte: 'now-24h'
                    }
                }
            }
        });
        
        res.json({
            tactics: response.data.aggregations.tactics.buckets,
            severity: response.data.aggregations.severity.buckets
        });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Get detection rules
app.get('/api/rules', async (req, res) => {
    try {
        const response = await axios.get(`${RULE_ENGINE_HOST}/rules`);
        res.json(response.data);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Submit feedback on detection
app.post('/api/feedback', async (req, res) => {
    try {
        const { detection_id, feedback, notes } = req.body;
        
        const feedbackDoc = {
            '@timestamp': new Date().toISOString(),
            detection_id,
            feedback,
            notes,
            analyst: req.body.analyst || 'unknown'
        };
        
        await axios.post(`${ES_HOST}/analyst-feedback/_doc`, feedbackDoc);
        
        res.json({ success: true, message: 'Feedback recorded' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Tune detection rule
app.post('/api/rules/tune', async (req, res) => {
    try {
        const { rule_id, adjustments } = req.body;
        
        const tuningDoc = {
            '@timestamp': new Date().toISOString(),
            rule_id,
            adjustments,
            analyst: req.body.analyst || 'unknown'
        };
        
        await axios.post(`${ES_HOST}/rule-tuning/_doc`, tuningDoc);
        
        res.json({ success: true, message: 'Rule tuning recorded' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Health check
app.get('/health', (req, res) => {
    res.json({ status: 'healthy' });
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`Analyst UI running on port ${PORT}`);
});
