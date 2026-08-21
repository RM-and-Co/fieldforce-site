import assert from "node:assert/strict";
import test from "node:test";

async function render() {
  const workerUrl = new URL("../dist/server/index.js", import.meta.url);
  workerUrl.searchParams.set("test", `${process.pid}-${Date.now()}`);
  const { default: worker } = await import(workerUrl.href);
  return worker.fetch(new Request("http://localhost/", { headers: { accept: "text/html" } }), { ASSETS: { fetch: async () => new Response("Not found", { status: 404 }) } }, { waitUntil() {}, passThroughOnException() {} });
}

test("renders the Field Force public landing page", async () => {
  const response = await render();
  assert.equal(response.status, 200);
  const html = await response.text();
  assert.match(html, /<h1>Move with purpose\.<\/h1>/);
  assert.match(html, /A product of/);
  assert.match(html, /RM Digital/);
  assert.match(html, /RM Digital is a subsidiary of RM &amp; Co\./);
  assert.match(html, /Request a pilot/);
  assert.doesNotMatch(html, /Your site is taking shape|SkeletonPreview/);
});
