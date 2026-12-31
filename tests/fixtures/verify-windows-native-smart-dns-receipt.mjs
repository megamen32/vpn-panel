import { readFileSync } from 'node:fs';
import { verifyWindowsNativeSmartDns } from './windows-native-smart-dns-acceptance.mjs';

const paths = process.argv.slice(2);
if (paths.length !== 3) {
  console.error('Usage: node verify-windows-native-smart-dns-receipt.mjs BEFORE.json ACTIVE.json AFTER.json');
  process.exitCode = 2;
} else {
  try {
    const [before, active, after] = paths.map((path) => JSON.parse(readFileSync(path, 'utf8')));
    const failures = verifyWindowsNativeSmartDns({ before, active, after });
    process.exitCode = failures.length ? 1 : 0;
    console.log(JSON.stringify({ passed: failures.length === 0, failures }));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
