import { assertShareableLayer } from "./metadata.mjs";

const maxPackage = 512 * 1024;
const maxLayer = 4 * 1024 * 1024;
const hash = /^[a-f0-9]{64}$/;
const layerName = /^[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*$/;
const maxLayers = 16;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

async function sha256(bytes) {
    return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
        byte => byte.toString(16).padStart(2, "0")).join("");
}

function normalizeParagraph(paragraph) {
    if (typeof paragraph !== "string" || !paragraph.isWellFormed()) {
        throw new TypeError("Expected valid Unicode text");
    }
    return paragraph.replace(/\r\n?/g, "\n").normalize("NFC");
}

export async function fingerprint(sections) {
    if (!Array.isArray(sections) || !sections.some(section => Array.isArray(section) && section.length)) {
        throw new TypeError("Book must contain at least one paragraph");
    }
    const normalized = sections.map(section => {
        if (!Array.isArray(section)) throw new TypeError("Expected an array of paragraphs");
        return Array.from(section, normalizeParagraph);
    });
    return sha256(encoder.encode(JSON.stringify(["skaz-text-v1", normalized])));
}

export async function paragraphFingerprint(paragraph) {
    return sha256(encoder.encode(JSON.stringify(["skaz-paragraph-v1", normalizeParagraph(paragraph)])));
}

export async function fileFingerprint(bytes) {
    return sha256(bytes);
}

async function collect(stream, limit) {
    const reader = stream.getReader();
    const chunks = [];
    let size = 0;
    try {
        for (;;) {
            const { done, value } = await reader.read();
            if (done) return concat(chunks, size);
            size += value.byteLength;
            if (size > limit) {
                await reader.cancel();
                throw new Error("Skaz Cloud package exceeds the size limit");
            }
            chunks.push(value);
        }
    } finally {
        reader.releaseLock();
    }
}

function concat(chunks, size = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0)) {
    const output = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
        output.set(chunk, offset);
        offset += chunk.byteLength;
    }
    return output;
}

function stableJson(value) {
    if (Array.isArray(value)) return "[" + value.map(stableJson).join(",") + "]";
    if (value !== null && typeof value === "object") {
        return "{" + Object.keys(value).sort()
            .map(key => JSON.stringify(key) + ":" + stableJson(value[key])).join(",") + "}";
    }
    const result = JSON.stringify(value);
    if (result === undefined) throw new TypeError("Annotations must be JSON values");
    return result;
}

function layerEntries(layers) {
    const keys = Object.keys(layers);
    if (!keys.length || keys.length > maxLayers || keys.some(key => key.length > 48 || !layerName.test(key))) {
        throw new TypeError("Invalid annotation layers");
    }
    return keys.sort().map(key => [key, layers[key]]);
}

function revisionPath(book, revision) {
    if (!hash.test(book) || !hash.test(revision)) throw new TypeError("Invalid book or revision fingerprint");
    return `/v1/books/${book}/revisions/${revision}`;
}

export function newParticipantToken() {
    return Array.from(crypto.getRandomValues(new Uint8Array(32)),
        byte => byte.toString(16).padStart(2, "0")).join("");
}

const signedHeaders = ["If-Match", "If-None-Match", "X-Skaz-Layers", "X-Skaz-Next-Token", "X-Skaz-Public-Key"];
const sourceHeader = "X-Skaz-Model-Sources";

export async function generateDeviceSigningKey() {
    return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
}

export async function createDeviceSigner(keyPair) {
    const exported = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));
    const publicKey = btoa(String.fromCharCode(...exported)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    return { publicKey, sign: bytes => crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, bytes) };
}

async function signatureHeaders(signer, token, method, path, headers, body) {
    const timestamp = Math.floor(Date.now() / 1000).toString();
    const nonce = Array.from(crypto.getRandomValues(new Uint8Array(16)),
        byte => byte.toString(16).padStart(2, "0")).join("");
    const hash = await sha256(typeof body === "string" ? encoder.encode(body) : body ?? new Uint8Array());
    const sources = headers?.[sourceHeader];
    const canonical = ["skaz-sign-v1", method, path, await sha256(encoder.encode(token)),
        timestamp, nonce, hash, ...signedHeaders.map(header => headers?.[header] ?? ""),
        ...(sources === undefined ? [] : [sources])].join("\n");
    const signature = new Uint8Array(await signer.sign(encoder.encode(canonical)));
    if (signature.length !== 64) throw new TypeError("Expected a raw P-256 signature");
    return { "X-Skaz-Timestamp": timestamp, "X-Skaz-Nonce": nonce, "X-Skaz-Body-SHA256": hash,
        "X-Skaz-Signature": Array.from(signature, byte => byte.toString(16).padStart(2, "0")).join("") };
}

function modelSourcesHeader(sources, changed) {
    if (sources == null) return {};
    if (typeof sources !== "object" || Array.isArray(sources)) throw new TypeError("Expected model sources by layer");
    const selected = Object.create(null);
    for (const layer of changed) {
        if (!Object.hasOwn(sources, layer)) continue;
        const source = sources[layer];
        if (!source || typeof source !== "object" || Array.isArray(source) ||
            Object.keys(source).some(key => !["provider", "model", "pipeline"].includes(key)) ||
            typeof source.provider !== "string" || !/^[a-z0-9][a-z0-9-]{0,39}$/.test(source.provider) ||
            typeof source.model !== "string" || source.model.length > 128 ||
            !/^[A-Za-z0-9][A-Za-z0-9._+@-]*(?:[:/][A-Za-z0-9][A-Za-z0-9._+@-]*){0,3}$/.test(source.model) ||
            (source.pipeline !== undefined && (typeof source.pipeline !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(source.pipeline)))) {
            throw new TypeError("Invalid model source");
        }
        selected[layer] = { provider: source.provider, model: source.model, ...(source.pipeline && { pipeline: source.pipeline }) };
    }
    if (!Object.keys(selected).length) return {};
    const value = JSON.stringify(selected);
    if (value.length > 2048) throw new TypeError("Model sources exceed the size limit");
    return { [sourceHeader]: value };
}

export class CloudError extends Error {
    constructor(status, retryAfter) {
        super(`Skaz Cloud returned HTTP ${status}`);
        this.status = status;
        if (retryAfter && /^\d+$/.test(retryAfter)) this.retryAfter = Number(retryAfter);
    }
}

export function createClient({
    token, signer, origin = "https://skaz-cloud.davnozdu.workers.dev", fetch: fetcher = globalThis.fetch,
    gzip = bytes => collect(new Blob([bytes]).stream().pipeThrough(new CompressionStream("gzip")), maxPackage),
}) {
    if (typeof token !== "string" || !hash.test(token)) throw new TypeError("A participant token is required");
    const base = new URL(origin);
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(base.hostname);
    if ((base.protocol !== "https:" && !(loopback && base.protocol === "http:")) || base.username || base.password) {
        throw new TypeError("Use an HTTPS origin for Skaz Cloud");
    }

    async function request(path, { headers, ...options } = {}, missing = false) {
        let signed;
        if (options.method === "PUT") {
            if (!signer) throw new TypeError("A device signer is required for cloud writes");
            signed = await signatureHeaders(signer, token, options.method, path, headers, options.body);
        }
        const response = await fetcher(new URL(path, base.origin), {
            ...options, credentials: "omit", redirect: "error", cache: "no-store",
            headers: {
                ...(globalThis.process?.versions?.node ? { "User-Agent": "Skaz-Cloud-Client/0.1" } : {}),
                ...headers, ...signed, Authorization: "Bearer " + token,
            },
        });
        if (missing && response.status === 404) return null;
        if (!response.ok) throw new CloudError(response.status, response.headers.get("Retry-After"));
        return response;
    }

    async function enroll(signal) {
        return (await request("/v1/participants/self", { method: "PUT", signal,
            headers: { "X-Skaz-Public-Key": signer?.publicKey } })).json();
    }

    async function rotate(nextToken, signal) {
        if (typeof nextToken !== "string" || !hash.test(nextToken)) throw new TypeError("Invalid replacement token");
        return (await request("/v1/participants/rotate", { method: "PUT", signal,
            headers: { "X-Skaz-Next-Token": nextToken } })).json();
    }

    async function getBook(book, signal) {
        if (!hash.test(book)) throw new TypeError("Invalid book fingerprint");
        const response = await request(`/v1/books/${book}`, { signal }, true);
        return response ? response.json() : null;
    }

    async function getBooks(books, signal) {
        if (!Array.isArray(books) || books.length < 1 || books.length > 16 ||
            new Set(books).size !== books.length || books.some(book => typeof book !== "string" || !hash.test(book))) {
            throw new TypeError("Expected between 1 and 16 distinct book fingerprints");
        }
        const response = await request(`/v1/books?keys=${books.join(",")}`, { signal });
        const { books: found } = await response.json();
        if (!found || Object.keys(found).length !== books.length || books.some(book => !Object.hasOwn(found, book))) {
            throw new Error("Invalid Skaz Cloud batch response");
        }
        return found;
    }

    async function readPackage(book, revision, signal, wanted, response) {
        const entries = layerEntries(revision.layers);
        let total = 0;
        for (const [, layer] of entries) {
            if (!Number.isInteger(layer.bytes) || layer.bytes < 20 || !hash.test(layer.sha256)) {
                throw new Error("Invalid Skaz Cloud manifest");
            }
            total += layer.bytes;
        }
        if (total > maxPackage) throw new Error("Oversized Skaz Cloud manifest");

        // Match the API's field order, independent of how the caller parsed the manifest.
        const manifest = Object.fromEntries(entries.map(([name, { bytes, sha256 }]) =>
            [name, { bytes, sha256 }]));
        if (await sha256(encoder.encode(JSON.stringify(manifest))) !== revision.revision) {
            throw new Error("Invalid Skaz Cloud revision checksum");
        }

        response ??= await request(revisionPath(book, revision.revision), { signal });
        const bytes = await collect(response.body, total);
        if (bytes.length !== total) throw new Error("Truncated Skaz Cloud package");
        const segments = Object.create(null);
        const data = Object.create(null);
        let offset = 0;
        for (const [name, layer] of entries) {
            const segment = bytes.subarray(offset, offset + layer.bytes);
            if (await sha256(segment) !== layer.sha256) throw new Error("Invalid Skaz Cloud layer checksum");
            if (!wanted || wanted.includes(name)) {
                const stream = new Blob([segment]).stream().pipeThrough(new DecompressionStream("gzip"));
                data[name] = JSON.parse(decoder.decode(await collect(stream, maxLayer)));
            }
            segments[name] = segment;
            offset += layer.bytes;
        }
        return { data, segments };
    }

    async function download(book, revision, { signal, wanted } = {}) {
        return { ...(await readPackage(book, revision, signal, wanted)).data };
    }

    async function getActive(book, { signal, wanted } = {}) {
        if (typeof book !== "string" || !hash.test(book)) throw new TypeError("Invalid book fingerprint");
        const response = await request(`/v1/books/${book}/active`, { signal }, true);
        if (!response) return null;
        const header = response.headers.get("X-Skaz-Record");
        if (!header || header.length > 8192) throw new Error("Invalid Skaz Cloud record");
        const record = JSON.parse(header);
        const { data } = await readPackage(book, record.active, signal, wanted, response);
        return { record, layers: { ...data } };
    }

    // Only pass layers newly prepared locally and authorized for sharing.
    async function submit(book, layers, active = null, signal, { modelSources } = {}) {
        if (!hash.test(book) || (active && !hash.test(active.revision))) throw new TypeError("Invalid fingerprint");
        const entries = layerEntries(layers);
        for (const [name, layer] of entries) assertShareableLayer(name, layer);
        const previous = active ? await readPackage(book, active, signal, entries.map(([name]) => name))
            : { data: {}, segments: {} };
        const merged = Object.assign(Object.create(null), previous.segments);
        const changed = [];
        for (const [name, layer] of entries) {
            const serialized = stableJson(layer);
            if (Object.hasOwn(previous.data, name) && serialized === stableJson(previous.data[name])) continue;
            const source = encoder.encode(serialized);
            if (source.byteLength > maxLayer) throw new Error("Annotation layer exceeds the size limit");
            merged[name] = await gzip(source);
            if (!(merged[name] instanceof Uint8Array)) throw new TypeError("gzip must return a Uint8Array");
            changed.push(name);
        }
        if (!changed.length) return { status: "unchanged", revision: active.revision };
        const combined = layerEntries(merged);
        if (combined.reduce((size, [, bytes]) => size + bytes.byteLength, 0) > maxPackage) {
            throw new Error("Combined package exceeds the size limit");
        }
        const body = concat(combined.map(([, bytes]) => bytes));
        const headers = {
            "Content-Type": "application/octet-stream",
            "X-Skaz-Layers": combined.map(([name, bytes]) => `${name}=${bytes.byteLength}`).join(","),
            ...(active ? { "If-Match": `"${active.revision}"` } : { "If-None-Match": "*" }),
            ...modelSourcesHeader(modelSources, changed),
        };
        return (await request(`/v1/books/${book}`, { method: "PUT", headers, body, signal })).json();
    }

    async function vote(book, active, candidate, verdict, signal) {
        if (!["approve", "reject"].includes(verdict)) throw new TypeError("Invalid verdict");
        return (await request(revisionPath(book, candidate.revision) + "/vote", {
            method: "PUT", headers: { "Content-Type": "application/json" }, signal,
            body: JSON.stringify({ base: active.revision, round: candidate.round, verdict }),
        })).json();
    }

    // Invoke after local preparation and during an eligible book-open/background check.
    async function contribute({ sections, layers, compare, enabled, eligible, signal, wanted, modelSources }) {
        if (enabled !== true) return { status: "disabled" };
        if (eligible !== true) return { status: "read-only" };
        const book = await fingerprint(sections);
        try {
            const state = await getBook(book, signal);
            if (state?.candidate) {
                if (!compare) return { status: "busy" };
                const changed = Object.entries(state.candidate.layers).filter(([name, layer]) =>
                    state.active.layers[name]?.sha256 !== layer.sha256).map(([name]) => name);
                if (wanted && changed.some(name => !wanted.includes(name))) return { status: "unsupported" };
                const [active, candidate] = await Promise.all([
                    download(book, state.active, { signal, wanted }),
                    download(book, state.candidate, { signal, wanted }),
                ]);
                const verdict = await compare({ sections, active, candidate, changed, signal });
                if (verdict == null || verdict === "abstain") return { status: "abstained" };
                await vote(book, state.active, state.candidate, verdict, signal);
                return { status: "voted" };
            }
            if (!layers) return { status: "no-local-layers" };
            if (!state) return await submit(book, layers, null, signal, { modelSources });
            // Propose new layers while keeping the already confirmed metadata byte for byte.
            const additions = Object.entries(layers).filter(([name]) => !Object.hasOwn(state.active.layers, name));
            return await submit(book, additions.length ? Object.fromEntries(additions) : layers, state.active, signal, { modelSources });
        } catch (error) {
            if (error instanceof CloudError && [409, 412].includes(error.status)) return { status: "conflict" };
            throw error;
        }
    }
    return { enroll, rotate, getBook, getBooks, getActive, download, submit, vote, contribute };
}
