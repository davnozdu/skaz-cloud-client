import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile, mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, createPublicKey, verify } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";
import { createClient, createDeviceSigner, generateDeviceSigningKey, fileFingerprint, fingerprint, fingerprintFile, paragraphFingerprint } from "../node.mjs";

const hex = data => createHash("sha256").update(data).digest("hex");
const token = "1".repeat(64);
const signer = await createDeviceSigner(await generateDeviceSigningKey());
const sections = [["Тестовая книга.", "Лена сказала: — Привет!"]];
const book = await fingerprint(sections);
const edits = { edits: [{ paragraph: 0, offset: 1, kind: "stress" }] };
const scene = { schema: 1, events: [{ paragraph: 1, soundId: "door.close" }] };

test("enrollment and upload sign the exact endpoint, token, body and headers", async () => {
    const seen = new Set();
    const key = createPublicKey({ key: Buffer.from(signer.publicKey, "base64url"), format: "der", type: "spki" });
    const client = createClient({ token, signer, fetch: async (url, opts) => {
        const headers = opts.headers;
        const nonce = headers["X-Skaz-Nonce"];
        const bodyHash = hex(opts.body ?? "");
        assert.match(nonce, /^[0-9a-f]{32}$/);
        assert(!seen.has(nonce));
        seen.add(nonce);
        assert.equal(headers["X-Skaz-Body-SHA256"], bodyHash);
        const payload = ["skaz-sign-v1", "PUT", url.pathname, hex(token), headers["X-Skaz-Timestamp"], nonce,
            bodyHash, headers["If-Match"] ?? "", headers["If-None-Match"] ?? "", headers["X-Skaz-Layers"] ?? "",
            headers["X-Skaz-Next-Token"] ?? "", headers["X-Skaz-Public-Key"] ?? "",
            ...(headers["X-Skaz-Model-Sources"] ? [headers["X-Skaz-Model-Sources"]] : [])].join("\n");
        assert(verify("sha256", Buffer.from(payload), { key, dsaEncoding: "ieee-p1363" },
            Buffer.from(headers["X-Skaz-Signature"], "hex")));
        return Response.json({ accepted: true }, { status: 201 });
    } });
    await client.enroll();
    await client.submit(book, { text: edits }, null, undefined, { modelSources: {
        text: { provider: "deepseek", model: "example-future-model", pipeline: "text-v1" },
    } });
    assert.equal(seen.size, 2);
    const readOnly = createClient({ token, fetch: async () => assert.fail("unsigned write reached the network") });
    await assert.rejects(() => readOnly.submit(book, { text: edits }), /device signer/);
});

function packageWith(layers) {
    const manifest = {};
    const chunks = [];
    for (const name of Object.keys(layers).sort()) {
        const bytes = gzipSync(JSON.stringify(layers[name]), { level: 1 });
        manifest[name] = { bytes: bytes.length, sha256: hex(bytes) };
        chunks.push(bytes);
    }
    return {
        revision: { revision: hex(JSON.stringify(manifest)), layers: manifest },
        body: Buffer.concat(chunks),
    };
}

test("contribution reports a private first draft as pending", async () => {
    const cloud = createClient({ token, signer, fetch: async (_url, request) => {
        if (!request.method) return new Response(null, { status: 404 });
        assert.equal(request.headers["If-None-Match"], "*");
        return Response.json({ status: "pending" }, { status: 201 });
    } });
    assert.deepEqual(await cloud.contribute({ enabled: true, eligible: true, sections, layers: { text: edits } }),
        { status: "pending" });
});

test("automatic contribution offers new layers before differing existing layers", async () => {
    const active = packageWith({ text: edits });
    const cloud = createClient({ token, signer, fetch: async (url, request) => {
        if (request.method === "PUT") {
            assert.equal(request.headers["If-Match"], `"${active.revision.revision}"`);
            const lengths = Object.fromEntries(request.headers["X-Skaz-Layers"].split(",").map(item => item.split("=")));
            assert.deepEqual(Buffer.from(request.body.subarray(Number(lengths.scene))), active.body);
            assert.deepEqual(JSON.parse(request.headers["X-Skaz-Model-Sources"]), { scene: { provider: "google", model: "example-model" } });
            return Response.json({ status: "candidate" }, { status: 201 });
        }
        if (url.pathname.includes("/revisions/")) return new Response(active.body);
        return Response.json({ active: active.revision, candidate: null });
    } });
    const changed = { edits: [{ paragraph: 0, offset: 4, kind: "stress" }] };
    assert.deepEqual(await cloud.contribute({ enabled: true, eligible: true, sections, layers: { text: changed, scene },
        modelSources: { text: { provider: "openai", model: "first-model" }, scene: { provider: "google", model: "example-model" } } }),
        { status: "candidate" });
});

test("batch and combined downloads each take one request and preserve integrity checks", async () => {
    const saved = packageWith({ text: edits, scene });
    const record = { active: saved.revision, candidate: null };
    const missing = await fingerprint([["Missing"]]);
    let calls = 0;
    const cloud = createClient({ token, fetch: async url => {
        calls++;
        if (url.pathname === "/v1/books") {
            assert.equal(url.searchParams.get("keys"), `${book},${missing}`);
            return Response.json({ books: { [book]: record, [missing]: null } });
        }
        if (url.pathname === `/v1/books/${book}/active`) return new Response(saved.body, {
            headers: { "X-Skaz-Record": JSON.stringify(record) },
        });
        assert.equal(url.pathname, `/v1/books/${missing}/active`);
        return new Response(null, { status: 404 });
    } });
    assert.deepEqual(await cloud.getBooks([book, missing]), { [book]: record, [missing]: null });
    assert.deepEqual(await cloud.getActive(book, { wanted: ["text"] }), { record, layers: { text: edits } });
    assert.equal(await cloud.getActive(missing), null);
    await assert.rejects(() => cloud.getBooks([book, book]), TypeError);
    assert.equal(calls, 3);
    const damaged = createClient({ token, fetch: async () => new Response(new Uint8Array(saved.body.length), {
        headers: { "X-Skaz-Record": JSON.stringify(record) },
    }) });
    await assert.rejects(() => damaged.getActive(book), /checksum/);
});

test("canonical text, file bytes, and on-demand paragraphs use separate checksums", async () => {
    const vectors = JSON.parse(await readFile(new URL("../fingerprint-vectors.json", import.meta.url), "utf8"));
    for (const vector of vectors) assert.equal(await fingerprint(vector.sections), vector.sha256, vector.name);
    assert.equal(new Set(vectors.map(vector => vector.sha256)).size, vectors.length - 1);
    assert.equal(await paragraphFingerprint("Ещё.\r\n— Пока!"), await paragraphFingerprint("Ещё.\n— Пока!"));
    assert.notEqual(await paragraphFingerprint("Ещё."), await paragraphFingerprint("Еще."));
    assert.notEqual(await paragraphFingerprint("Да?"), await fingerprint([["Да?"]]));
    await assert.rejects(() => fingerprint([["\ud800"]]), TypeError);
    const dir = await mkdtemp(join(tmpdir(), "skaz-file-hash-"));
    try {
        const path = join(dir, "bytes");
        await writeFile(path, "abc");
        const expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert.equal(await fingerprintFile(path), expected);
        assert.equal(await fileFingerprint(new TextEncoder().encode("abc")), expected);
    } finally {
        await rm(dir, { force: true, recursive: true });
    }
});

test("data stays on device until enabled, and raw-text and audio-shaped uploads are rejected", async () => {
    const client = createClient({ token, signer, fetch: async () => assert.fail("unexpected network request") });
    assert.deepEqual(await client.contribute({ enabled: false, sections, layers: { text: edits } }), { status: "disabled" });
    assert.deepEqual(await client.contribute({ enabled: true, sections, layers: { text: edits } }), { status: "read-only" });
    await assert.rejects(() => client.submit(book, { text: { preparedText: "Book contents" } }), /not allowed|positional edits/);
    await assert.rejects(() => client.submit(book, { scene: { schema: 1, audioBase64: "UklGRg==" } }), /not allowed|positional edits/);
    await assert.rejects(() => client.submit(book, { text: { edits: [{ paragraph: 0, offset: 1, kind: "punctuation", value: "quote" }] } }), /edit value/);
});

test("older integrations can select known layers and preserve future layers byte for byte", async () => {
    const unknown = { schema: 7, positions: [3] };
    const active = packageWith({ "reader.future": unknown, scene });
    const client = createClient({
        token, signer,
        fetch: async (url, opts) => {
            assert.equal(opts.headers.Authorization, "Bearer " + token);
            assert.equal(opts.credentials, "omit");
            if (opts.method === "PUT") {
                assert.equal(opts.headers["If-Match"], `"${active.revision.revision}"`);
                assert.match(opts.headers["X-Skaz-Layers"], /^reader.future=\d+,scene=\d+,text=\d+$/);
                assert.deepEqual(Buffer.from(opts.body.subarray(0, active.body.length)), active.body);
                assert.deepEqual(JSON.parse(gunzipSync(opts.body.subarray(active.body.length))), edits);
                return Response.json({ status: "candidate" }, { status: 201 });
            }
            assert.match(url.pathname, /\/revisions\//);
            return new Response(active.body);
        },
    });
    assert.deepEqual(await client.download(book, active.revision, { wanted: ["scene"] }), { scene });
    assert.deepEqual(await client.submit(book, { text: edits }, active.revision), { status: "candidate" });
    await assert.rejects(() => client.download(book, { ...active.revision, revision: "f".repeat(64) }), /checksum/);
});

test("an unsupported changed layer cannot be voted through by an older reader", async () => {
    const active = packageWith({ text: edits }).revision;
    const candidate = packageWith({ text: edits, scene }).revision;
    const client = createClient({ token, signer, fetch: async (_url, opts) => {
        assert.equal(opts.method, undefined);
        return Response.json({ active, candidate });
    } });
    assert.deepEqual(await client.contribute({ enabled: true, eligible: true, sections, wanted: ["text"], compare: () => assert.fail() }),
        { status: "unsupported" });
});

test("participant enrollment and rotation pass separate credentials", async () => {
    const { newParticipantToken } = await import("../client.mjs");
    const replacement = newParticipantToken();
    const seen = [];
    const client = createClient({ token, signer, fetch: async (url, opts) => {
        assert.equal(opts.headers.Authorization, "Bearer " + token);
        assert.equal(opts.method, "PUT");
        seen.push([url.pathname, opts.headers["X-Skaz-Next-Token"]]);
        return Response.json({ ok: true });
    } });
    assert.match(replacement, /^[a-f0-9]{64}$/);
    await client.enroll();
    await client.rotate(replacement);
    assert.deepEqual(seen, [
        ["/v1/participants/self", undefined],
        ["/v1/participants/rotate", replacement],
    ]);
});

test("Smart Book sync accepts recaps and rejects original paragraphs", async () => {
    const recap = { schema: 1, skaz: 1, sections: [{ section: 0, parts: ["Краткое содержание."] }] };
    const client = createClient({ token, signer, fetch: async (_url, options) => {
        assert.match(options.headers["X-Skaz-Layers"], /^smart=\d+$/);
        assert.deepEqual(JSON.parse(gunzipSync(options.body)), recap);
        return Response.json({ status: "active" }, { status: 201 });
    } });
    assert.equal((await client.submit(book, { smart: recap })).status, "active");
    const unsafe = { ...recap, sections: [{ section: 0, parts: ["Краткое содержание."], paragraphs: sections[0] }] };
    await assert.rejects(() => client.submit(book, { smart: unsafe }), /Invalid Smart Book recap/);
});
