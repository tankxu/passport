import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { provisionLinkedMember } from "./provision.ts";

describe("a client provision hook records the returned external id", () => {
  it("keeps an external id that matches the configured pattern", async () => {
    const calls: { url: string; key: string; body: unknown }[] = [];
    const created = await provisionLinkedMember(async (url, init) => {
      calls.push({
        url: String(url),
        key: new Headers(init?.headers).get("X-Service-Key") ?? "",
        body: JSON.parse(String(init?.body)),
      });
      return new Response(JSON.stringify({ member_id: 9, external_id: "member:9", application: false }), { status: 200 });
    }, {
      serviceKey: "svc", email: "a@b.c", name: "A", sub: "sub-a",
      url: "https://app.example/internal/member", externalIdPattern: "^member:\\d+$",
    });
    assert.deepEqual(created, { externalId: "member:9" });
    assert.equal(calls[0]?.url, "https://app.example/internal/member");
    assert.equal(calls[0]?.key, "svc");
    assert.equal((calls[0]?.body as { email: string }).email, "a@b.c");
  });

  it("does not invent a link when the other app refuses", async () => {
    const missed = await provisionLinkedMember(async () => new Response("no", { status: 401 }), {
      serviceKey: "svc", email: "a@b.c", name: null, sub: "sub-a", url: "https://app.example/internal/member",
    });
    assert.equal(missed, null);
  });

  it("requires the pattern to match the whole external id", async () => {
    const opts = {
      serviceKey: "svc", email: "a@b.c", name: null, sub: "sub-a",
      url: "https://app.example/internal/member", externalIdPattern: "member:\\d+",
    };
    const returning = (externalId: string) => (async () => Response.json({ external_id: externalId })) as typeof fetch;
    assert.deepEqual(await provisionLinkedMember(returning("member:12"), opts), { externalId: "member:12" });
    for (const externalId of ["xmember:1junk", "member:1junk"]) {
      assert.equal(await provisionLinkedMember(returning(externalId), opts), null, externalId);
    }
  });
});
