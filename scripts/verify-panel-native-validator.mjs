import { verifyPanelNativeValidatorPackage } from "./stage-panel-linux-validator.mjs";

try {
  const [root, artifact, extra] = process.argv.slice(2);
  if (!root || !artifact || extra !== undefined) throw new Error("expected the panel checkout and an absolute package path");
  process.stdout.write(await verifyPanelNativeValidatorPackage({ root, artifact }));
} catch (error) {
  console.error("native Telegram validator package: " + error.message);
  process.exitCode = 1;
}
