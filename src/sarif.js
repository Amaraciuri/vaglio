'use strict';
// SARIF 2.1.0 output, the format GitHub code scanning and most security tools read.
const path = require('node:path');
const pkg = require('../package.json');

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
// GitHub uses this number to label alerts as critical / high / medium / low.
const SECURITY_SEVERITY = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '1.0' };

function toSarif(result, opts = {}) {
  const base = opts.uriPrefix ? opts.uriPrefix.split(path.sep).join('/').replace(/^\.\/?/, '').replace(/\/$/, '') : '';
  const rules = new Map();
  const results = [];
  for (const f of result.findings) {
    if (!rules.has(f.id)) {
      rules.set(f.id, {
        id: f.id,
        name: f.id.replace(/(^|-)(\w)/g, (_, __, c) => c.toUpperCase()),
        shortDescription: { text: f.title },
        fullDescription: { text: f.detail || f.title },
        help: { text: f.fix || f.detail || f.title },
        defaultConfiguration: { level: LEVEL[f.severity] || 'note' },
        properties: { tags: ['security', f.category || 'secrets'], 'security-severity': SECURITY_SEVERITY[f.severity] || '1.0' },
      });
    }
    // A finding inside an archive points at the archive file itself.
    const file = String(f.file || '').split('!/')[0];
    const uri = [base, file].filter(Boolean).join('/');
    const inArchive = String(f.file || '').includes('!/');
    results.push({
      ruleId: f.id,
      level: LEVEL[f.severity] || 'note',
      message: { text: [f.title, f.detail, inArchive ? `Inside the archive, at ${String(f.file).split('!/').slice(1).join('!/')}.` : null].filter(Boolean).join(' ') },
      locations: [{ physicalLocation: { artifactLocation: { uri, uriBaseId: '%SRCROOT%' }, region: { startLine: !inArchive && f.line ? f.line : 1 } } }],
      properties: { severity: f.severity },
    });
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'vaglio', version: pkg.version, informationUri: 'https://github.com/Amaraciuri/vaglio', rules: [...rules.values()] } },
        results,
      },
    ],
  };
}

module.exports = { toSarif };
