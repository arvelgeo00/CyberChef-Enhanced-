/**
 * @license Apache-2.0
 */

import Operation from "../Operation.mjs";
import { fromBase64 } from "../lib/Base64.mjs";
import gunzip from "zlibjs/bin/gunzip.min.js";
import rawinflate from "zlibjs/bin/rawinflate.min.js";

const MAX_PASSES = 50,
    MAX_LAYERS = 20;

// A single-quoted string, where '' stands for one quote
const STRING = "'(?:[^']|'')*'";

/**
 * @param {string} literal
 * @returns {string}
 */
const unquote = literal => literal.slice(1, -1).replace(/''/g, "'");

/**
 * @param {string} text
 * @returns {string}
 */
const quote = text => "'" + text.replace(/'/g, "''") + "'";

/**
 * Deobfuscate PowerShell operation
 */
class DeobfuscatePowerShell extends Operation {

    /**
     * DeobfuscatePowerShell constructor
     */
    constructor() {
        super();

        this.name = "Deobfuscate PowerShell";
        // The Default module also works when the page is opened from disk, without a web server
        this.module = "Default";
        this.description = "Undoes common ways of hiding a PowerShell command:<ul><li><code>-EncodedCommand</code> and its short forms</li><li>Base64 strings, including ones compressed with gzip or deflate</li><li>Strings that are joined, formatted (<code>-f</code>), replaced, reversed or built from <code>[char]</code> codes</li><li>Backticks and carets inside words</li></ul>The script is never run, and everything happens in your browser. Code that needs to run to reveal itself, such as strings held in variables, stays as it is.";
        this.infoURL = "https://attack.mitre.org/techniques/T1059/001/";
        this.inputType = "string";
        this.outputType = "string";
        this.args = [
            {
                name: "Show each layer",
                type: "boolean",
                value: true
            }
        ];
    }

    /**
     * @param {string} input
     * @param {Object[]} args
     * @returns {string}
     */
    run(input, args) {
        const [showLayers] = args,
            layers = [this.simplify(input)];

        while (layers.length < MAX_LAYERS) {
            const next = this.findPayload(layers[layers.length - 1]);
            if (next === null) break;
            layers.push(this.simplify(next));
        }

        if (!showLayers || layers.length === 1) return layers[layers.length - 1];
        return layers.map((layer, i) => `===== Layer ${i + 1} of ${layers.length} =====\n${layer}`).join("\n\n");
    }

    /**
     * Finds the script inside a layer: an encoded command, or a Base64 string that holds a script.
     *
     * @param {string} script
     * @returns {string|null}
     */
    findPayload(script) {
        // PowerShell accepts any shortening of -EncodedCommand, and the alias -ec
        const command = /(?:^|\s)[-/\u2013\u2014](?:e|ec|en[codeman]*)\s+["']?([A-Za-z0-9+/]{16,}={0,2})["']?/i.exec(script);
        if (command) {
            const text = this.bytesToText(fromBase64(command[1], "A-Za-z0-9+/=", "byteArray"));
            if (text !== null) return text;
        }

        const encoded = /FromBase64String\s*\(\s*["']([A-Za-z0-9+/=\s]{8,})["']\s*\)/gi;
        let match;
        while ((match = encoded.exec(script))) {
            const text = this.bytesToText(this.decompress(fromBase64(match[1], "A-Za-z0-9+/=", "byteArray"), script));
            if (text !== null) return text;
        }
        return null;
    }

    /**
     * @param {number[]} bytes
     * @param {string} script - The code around the bytes, which says how they are compressed
     * @returns {number[]|Uint8Array}
     */
    decompress(bytes, script) {
        try {
            if (bytes[0] === 0x1f && bytes[1] === 0x8b) return new gunzip.Zlib.Gunzip(new Uint8Array(bytes)).decompress();
            if (/DeflateStream/i.test(script)) return new rawinflate.Zlib.RawInflate(new Uint8Array(bytes)).decompress();
        } catch (e) {
            // Not compressed after all, or damaged
        }
        return bytes;
    }

    /**
     * @param {number[]|Uint8Array} bytes
     * @returns {string|null} Null if the bytes are not text
     */
    bytesToText(bytes) {
        const data = new Uint8Array(bytes);
        if (!data.length) return null;

        let zeros = 0;
        for (let i = 1; i < data.length; i += 2) if (data[i] === 0) zeros++;
        const wide = data.length % 2 === 0 && zeros > data.length / 2 * 0.6,
            text = new TextDecoder(wide ? "utf-16le" : "utf-8").decode(data);

        const unprintable = (text.match(/[\x00-\x08\x0e-\x1f\ufffd]/g) || []).length;
        return unprintable > text.length * 0.05 ? null : text;
    }

    /**
     * Applies every rule until none of them changes the script.
     *
     * @param {string} script
     * @returns {string}
     */
    simplify(script) {
        let current = this.normaliseStrings(script);
        for (let i = 0; i < MAX_PASSES; i++) {
            const next = this.applyRules(current);
            if (next === current) break;
            current = next;
        }
        return current;
    }

    /**
     * Removes escape characters inside words, and turns double-quoted strings that hold no
     * variables into single-quoted ones, so that the other rules need to handle only one kind.
     *
     * @param {string} script
     * @returns {string}
     */
    normaliseStrings(script) {
        // Carets are an escape character in cmd, which often starts PowerShell
        if (/\^/.test(script) && /p\^?o\^?w\^?e\^?r\^?s\^?h\^?e\^?l\^?l|\bcmd\b/i.test(script)) {
            script = script.replace(/\^(?=[a-z0-9\-/."'])/gi, "");
        }

        return script.replace(/'(?:[^']|'')*'|"(?:[^"`]|`[\s\S]|"")*"|`([a-z])/gi, (token, letter) => {
            if (letter) return letter;
            if (token[0] === "'") return token;

            // $ starts a variable, and some escapes stand for control characters
            const body = token.slice(1, -1);
            if (/(^|[^`])\$/.test(body) || /`[0abefnrtuv]/.test(body)) return token.replace(/`([^0abefnrtuv$"`\s])/g, "$1");
            return quote(body.replace(/""/g, "\"").replace(/`([\s\S])/g, "$1"));
        });
    }

    /**
     * @param {string} script
     * @returns {string}
     */
    applyRules(script) {
        const list = `${STRING}(?:\\s*,\\s*${STRING})*`,
            strings = text => (text.match(new RegExp(STRING, "g")) || []).map(unquote);

        // [char]104, [char]0x68 and ([char]104)
        script = script.replace(/\[char\]\s*\(?\s*(0x[\da-f]{1,4}|\d{1,5})\b\s*\)?/gi, (all, code) => {
            const closes = all.includes("(") === all.includes(")"),
                tail = !closes && all.endsWith(")") ? ")" : "";
            return quote(String.fromCharCode(Number(code))) + tail;
        });

        // ([char[]](104,105) -join '')
        script = script.replace(/\[char\[\]\]\s*\(\s*((?:0x[\da-f]{1,4}|\d{1,5})(?:\s*,\s*(?:0x[\da-f]{1,4}|\d{1,5}))*)\s*\)/gi, (_, codes) => {
            return "(" + codes.split(",").map(c => quote(String.fromCharCode(Number(c)))).join(",") + ")";
        });

        // 'a' + 'b'
        script = script.replace(new RegExp(`(${STRING})\\s*\\+\\s*(${STRING})`, "g"), (_, a, b) => quote(unquote(a) + unquote(b)));

        // '{1}{0}' -f 'b','a'
        script = script.replace(new RegExp(`(${STRING})\\s*-f\\s*(${list})`, "gi"), (all, format, values) => {
            const parts = strings(values);
            const text = unquote(format).replace(/\{(\d+)\}/g, (place, n) => parts[n] === undefined ? place : parts[n]);
            return quote(text);
        });

        // -join ('a','b') and ('a','b') -join ''
        script = script.replace(new RegExp(`-join\\s*\\(\\s*(${list})\\s*\\)`, "gi"), (_, values) => quote(strings(values).join("")));
        script = script.replace(new RegExp(`\\(\\s*(${list})\\s*\\)\\s*-join\\s*(${STRING})`, "gi"), (_, values, glue) => quote(strings(values).join(unquote(glue))));

        // 'cba'[-1..-3] -join '' and -join 'cba'[-1..-3]
        script = script.replace(new RegExp(`(-join\\s*)?\\(?(${STRING})\\[\\s*-1\\s*\\.\\.\\s*-(\\d+)\\s*\\]\\)?(\\s*-join\\s*'')?`, "gi"), (all, before, text, length, after) => {
            const value = unquote(text);
            return (before || after) && Number(length) === value.length ? quote(Array.from(value).reverse().join("")) : all;
        });

        // 'text'.Replace('a','b'), and -replace when the pattern has no special characters
        script = script.replace(new RegExp(`(${STRING})\\s*\\.\\s*'?replace'?\\s*\\(\\s*(${STRING})\\s*,\\s*(${STRING})\\s*\\)`, "gi"), (all, text, from, to) => {
            return unquote(from) ? quote(unquote(text).split(unquote(from)).join(unquote(to))) : all;
        });
        script = script.replace(new RegExp(`(${STRING})\\s*-c?replace\\s*(${STRING})\\s*,\\s*(${STRING})`, "gi"), (all, text, from, to) => {
            const pattern = unquote(from);
            if (!pattern || /[\\^$.|?*+()[\]{}]/.test(pattern) || unquote(to).includes("$")) return all;
            const flags = /-creplace/i.test(all.slice(text.length)) ? "g" : "gi";
            return quote(unquote(text).replace(new RegExp(pattern, flags), () => unquote(to)));
        });

        // A string alone in brackets, unless the brackets belong to a call: f('a')
        script = script.replace(new RegExp(`(^|[^\\w\\]'"])\\(\\s*(${STRING})\\s*\\)`, "g"), "$1$2");

        // & 'iex' and . 'iex' call the command of that name
        return script.replace(/(^|[\s;|({])[&.]\s*'([a-z][\w-]*)'/gi, "$1$2");
    }

}

export default DeobfuscatePowerShell;
