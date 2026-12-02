const blockedKeys = new Set([
    "archive", "audio", "audiobytes", "audiobase64", "booktext", "body", "content", "epub", "fb2",
    "fulltext", "mp3", "m4a", "pcm", "prepared", "preparedtext", "rawtext", "source", "sourcefile",
    "sourcetext", "text", "voicebytes", "voicefile", "wav", "zip",
]);

function checkMetadata(value, depth = 0) {
    if (depth > 12) throw new TypeError("Annotation metadata is nested too deeply");
    if (value === null || typeof value === "boolean" ||
        (typeof value === "number" && Number.isFinite(value))) return;
    if (typeof value === "string" && value.isWellFormed() &&
        value.length <= 512 && !/^(?:data|blob|file):/i.test(value)) return;
    if (Array.isArray(value)) {
        for (const item of value) checkMetadata(item, depth + 1);
        return;
    }
    if (value && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
        for (const [key, child] of Object.entries(value)) {
            if (key.length > 64 || blockedKeys.has(key.toLowerCase().replace(/[-_]/g, ""))) {
                throw new TypeError(`Annotation field is not allowed: ${key}`);
            }
            checkMetadata(child, depth + 1);
        }
        return;
    }
    throw new TypeError("Annotations may only contain bounded JSON metadata");
}

const editKeys = new Set(["paragraph", "offset", "kind", "length", "value"]);
const integer = n => Number.isSafeInteger(n) && n >= 0;

export function assertShareableLayer(name, layer) {
    if (!layer || Array.isArray(layer) || typeof layer !== "object") {
        throw new TypeError("An annotation layer must be a JSON object");
    }
    if (layer.schema === undefined ? !["dialogue", "text"].includes(name) :
        !Number.isSafeInteger(layer.schema) || layer.schema < 1) {
        throw new TypeError("An annotation layer requires a valid schema version");
    }
    if (name === "smart") {
        if (layer.schema !== 1 || Object.keys(layer).some(key => !["schema", "skaz", "sections"].includes(key)) ||
            !Array.isArray(layer.sections) || !layer.sections.length) {
            throw new TypeError("Smart Book must contain section recaps only");
        }
        const unique = new Set();
        for (const section of layer.sections) {
            if (!section || typeof section !== "object" || Object.keys(section).some(key => !["section","parts"].includes(key)) ||
                !integer(section.section) || unique.has(section.section) || !Array.isArray(section.parts) ||
                section.parts.length < 1 || section.parts.length > 12 ||
                section.parts.some(part => typeof part !== "string" || !part.trim() || part.length > 480)) {
                throw new TypeError("Invalid Smart Book recap");
            }
            unique.add(section.section);
        }
        checkMetadata(layer);
        return;
    }
    if (name !== "text") {
        checkMetadata(layer);
        return;
    }
    if (Object.keys(layer).some(key => key !== "schema" && key !== "edits") || !Array.isArray(layer.edits)) {
        throw new TypeError("The text layer must contain positional edits");
    }
    for (const edit of layer.edits) {
        if (!edit || typeof edit !== "object" || Object.keys(edit).some(key => !editKeys.has(key)) ||
            Array.isArray(edit) || !integer(edit.paragraph) || !integer(edit.offset) ||
            (edit.length !== undefined && (!integer(edit.length) || edit.length > 16))) {
            throw new TypeError("Invalid positional edit");
        }
        const { kind, value } = edit;
        const valid = kind === "stress" ? value === undefined || value === null || value === "\u0301"
            : kind === "yo" ? value === undefined || (typeof value === "string" && /^[еёЕЁ]$/u.test(value))
                : kind === "punctuation" && typeof value === "string" && /^[\p{P}\p{Zs}]{0,16}$/u.test(value);
        if (!valid) throw new TypeError("Invalid annotation edit value");
    }
}
