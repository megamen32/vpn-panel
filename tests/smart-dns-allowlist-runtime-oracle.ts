import {allowlistPage} from '../src/smart-dns-allowlist.js';
import {readFileSync} from 'node:fs';
const input=JSON.parse(readFileSync(process.argv[2],'utf8')) as Parameters<typeof allowlistPage>[0];
process.stdout.write(allowlistPage(input));
