// Tests use an empty settings folder, so the level someone picked for themselves does not change the results.
import fs from 'node:fs'; import os from 'node:os'; import path from 'node:path';
process.env.CLAUDE_CONFIG_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'dc-home-'));
