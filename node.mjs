import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { promisify } from "node:util";
import { gzip } from "node:zlib";
import { createClient as createPortableClient } from "./client.mjs";

export { createDeviceSigner, generateDeviceSigningKey, CloudError, fileFingerprint, fingerprint, newParticipantToken, paragraphFingerprint } from "./client.mjs";
const compress = promisify(gzip);

export function createClient(options) {
    return createPortableClient({
        gzip: bytes => compress(bytes, { level: 9 }),
        ...options,
    });
}

export async function fingerprintFile(path) {
    const hash = createHash("sha256");
    for await (const chunk of createReadStream(path)) hash.update(chunk);
    return hash.digest("hex");
}
