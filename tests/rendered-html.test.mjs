import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

async function render() {
  return readFile(new URL("../out/index.html", import.meta.url), "utf8");
}

test("renders the Field Force public landing page", async () => {
  const html = await render();
  assert.match(html, /<h1>Move with purpose\.<\/h1>/);
  assert.match(html, /A product of/);
  assert.match(html, /RM Digital/);
  assert.match(html, /RM Digital is a subsidiary of RM &amp; Co\./);
  assert.match(html, /Request a pilot/);
  assert.doesNotMatch(html, /Your site is taking shape|SkeletonPreview/);
});
