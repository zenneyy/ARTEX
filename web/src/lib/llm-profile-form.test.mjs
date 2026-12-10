import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "../..");

test("LLM profile sheet uses single-screen manual configuration with auto context and vision ping", () => {
  const sheet = fs.readFileSync(
    path.join(WEB_ROOT, "src/app/(main)/system/llm/_components/profile-sheet.tsx"),
    "utf8",
  );
  assert.doesNotMatch(sheet, /llmPresets\(/);
  assert.doesNotMatch(sheet, /filteredPresets/);
  assert.doesNotMatch(sheet, /选厂商/);
  assert.match(sheet, /api\.llmContextProbe/);
  assert.match(sheet, /api\.llmVisionProbe/);
  assert.match(sheet, /api\.llmThinkingProbe/);
  assert.match(sheet, /model_info/);
  assert.match(sheet, /Ping 上下文/);
  assert.match(sheet, /Ping 视觉/);
  assert.match(sheet, /Ping 思考/);
  // Thinking card sits in main body before the collapsed Advanced settings section.
  const thinkIdx = sheet.indexOf("thinkingSection");
  const advIdx = sheet.indexOf("const advancedSection");
  assert.ok(thinkIdx > 0 && advIdx > 0 && sheet.lastIndexOf("{thinkingSection}") < sheet.lastIndexOf("{advancedSection}"));
});
