// Downloads the 16 labelled samples of Loghub, at a pinned commit, with their licence.
// The licence allows research and academic use and asks for a citation (see the LICENSE it saves):
//   Zhu et al., "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics", ISSRE 2023.
const fs = require('fs');
const path = require('path');

const BASE = 'https://raw.githubusercontent.com/logpai/loghub/dd61d0952749ee7963bde24220d1be5ede023033';
const SYSTEMS = ['Android', 'Apache', 'BGL', 'HDFS', 'HPC', 'Hadoop', 'HealthApp', 'Linux', 'Mac', 'OpenSSH',
  'OpenStack', 'Proxifier', 'Spark', 'Thunderbird', 'Windows', 'Zookeeper'];
const out = process.argv[2];

(async () => {
  const files = ['LICENSE', ...SYSTEMS.flatMap((s) => [`${s}/${s}_2k.log`, `${s}/${s}_2k.log_structured.csv`])];
  let bytes = 0;
  for (const file of files) {
    const answer = await fetch(`${BASE}/${file}`);
    if (!answer.ok) throw new Error(`${file}: HTTP ${answer.status}`);
    const body = Buffer.from(await answer.arrayBuffer());
    fs.writeFileSync(path.join(out, path.basename(file)), body);
    bytes += body.length;
  }
  console.log(`${files.length} files, ${(bytes / 1048576).toFixed(1)} MB`);
})();
