const { withAppBuildGradle, withDangerousMod } = require("expo/config-plugins");
const fs = require("node:fs/promises");
const path = require("node:path");
module.exports = config => withAppBuildGradle(withDangerousMod(config, ["android", async c => {
  // RN 0.83's toolchain resolver uses a Gradle API removed in 9.0.
  const file = path.join(c.modRequest.platformProjectRoot, "gradle/wrapper/gradle-wrapper.properties");
  await fs.writeFile(file, (await fs.readFile(file, "utf8")).replace("gradle-9.0.0-bin", "gradle-8.14.3-bin"));
  return c;
}]), c => {
  // A local release must never silently use the Android development signing key.
  c.modResults.contents = c.modResults.contents.replace(/(release\s*\{[^}]*?)signingConfig signingConfigs\.debug/s, "$1");
  return c;
});
