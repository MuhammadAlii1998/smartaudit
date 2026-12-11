import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { expect, it } from "vitest";
import { systemPrompt } from "../src/assistant";

// The model bake-off (ml/bakeoff) must test the exact prompt the apps use.
it("ml/bakeoff/system_prompt.txt matches the app's system prompt", () => {
  const file = resolve(__dirname, "../../../ml/bakeoff/system_prompt.txt");
  if (process.env.UPDATE_PROMPT_SNAPSHOT || !existsSync(file)) writeFileSync(file, systemPrompt());
  expect(readFileSync(file, "utf8")).toBe(systemPrompt());
});
