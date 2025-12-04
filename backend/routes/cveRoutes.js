const express = require('express');
const router = express.Router();
const fs = require('fs');
const path = require('path');

// Load CVE data
const getCVEData = () => {
  const dataPath = path.join(__dirname, '../data/cves.json');
  const rawData = fs.readFileSync(dataPath);
  return JSON.parse(rawData);
};

// GET all CVEs with filters
router.get('/', (req, res) => {
  try {
    let cves = getCVEData();
    
    // Query parameters
    const { q, minCvss, maxCvss, severity, vendor, year, exploit, patch } = req.query;
    
    // Apply filters
    if (q) {
      const query = q.toLowerCase();
      cves = cves.filter(cve => 
        cve.cve_id.toLowerCase().includes(query) ||
        cve.description.toLowerCase().includes(query) ||
        cve.vendor.toLowerCase().includes(query) ||
        cve.product.toLowerCase().includes(query)
      );
    }
    
    if (minCvss) {
      cves = cves.filter(cve => cve.cvss_v3.base_score >= parseFloat(minCvss));
    }
    
    if (maxCvss) {
      cves = cves.filter(cve => cve.cvss_v3.base_score <= parseFloat(maxCvss));
    }
    
    if (severity) {
      cves = cves.filter(cve => cve.severity === severity.toUpperCase());
    }
    
    if (vendor) {
      cves = cves.filter(cve => cve.vendor.toLowerCase() === vendor.toLowerCase());
    }
    
    if (year) {
      cves = cves.filter(cve => cve.published_date.startsWith(year));
    }
    
    if (exploit !== undefined) {
      cves = cves.filter(cve => cve.exploit_available === (exploit === 'true'));
    }
    
    if (patch !== undefined) {
      cves = cves.filter(cve => cve.patch_available === (patch === 'true'));
    }
    
    res.json({
      total: cves.length,
      data: cves
    });
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET single CVE by ID
router.get('/:id', (req, res) => {
  try {
    const cves = getCVEData();
    const cve = cves.find(c => c.cve_id === req.params.id);
    
    if (!cve) {
      return res.status(404).json({ error: 'CVE not found' });
    }
    
    res.json(cve);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET statistics
router.get('/stats/summary', (req, res) => {
  try {
    const cves = getCVEData();
    
    const stats = {
      total: cves.length,
      critical: cves.filter(c => c.severity === 'CRITICAL').length,
      high: cves.filter(c => c.severity === 'HIGH').length,
      medium: cves.filter(c => c.severity === 'MEDIUM').length,
      low: cves.filter(c => c.severity === 'LOW').length,
      withExploit: cves.filter(c => c.exploit_available).length,
      withPatch: cves.filter(c => c.patch_available).length,
      avgCvss: (cves.reduce((sum, c) => sum + c.cvss_v3.base_score, 0) / cves.length).toFixed(2)
    };
    
    res.json(stats);
  } catch (error) {
    res.status(500).json({ error: 'Internal server error' });
  }
});

module.exports = router;