/**
 * Shared functions for the SOC operations: link unwrapping, defanging, email parsing,
 * indicator extraction and domain lookups.
 *
 * @license Apache-2.0
 */

import psl from "psl";
import { fromBase64 } from "./Base64.mjs";

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?!$)|$)){4}$/;
const MAX_UNWRAP_DEPTH = 10;
const MAX_MIME_DEPTH = 10;

/**
 * URLs in free text. Deliberately wide: trailing punctuation is removed by trimURL().
 */
const TEXT_URL_REGEX = /\b(?:https?|ftp):\/\/[^\s<>"`{}|\\^]+/gi;

// Every quantifier is bounded, so that hostile input cannot cause excessive backtracking
const TEXT_EMAIL_REGEX = /\b[a-z0-9][a-z0-9._%+'-]{0,63}@((?:[a-z0-9-]{1,63}\.){1,10}[a-z0-9-]{2,63})/gi;
const TEXT_DOMAIN_REGEX = /(?<![a-z0-9@._/-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}(?:xn--[a-z0-9-]{1,59}|[a-z]{2,63})(?![a-z0-9@-]|\.[a-z0-9])/gi;

/**
 * Top level domains that are also common file extensions. A bare name with one of these, such as
 * "invoice.zip", is more likely to be a file, so it is reported but never looked up.
 */
const FILE_LIKE_TLDS = ["zip", "mov", "sh", "py", "pl", "rs", "md", "ps", "cab", "app", "bz", "gz", "so"];

/**
 * Decodes percent-encoding, leaving the text alone if it is malformed.
 *
 * @param {string} str
 * @returns {string}
 */
function safeDecode(str) {
    try {
        return decodeURIComponent(str);
    } catch (e) {
        return str;
    }
}

/**
 * Decodes URL-safe or standard Base64 to UTF-8 text.
 *
 * @param {string} str
 * @returns {string}
 */
function base64ToText(str) {
    const bytes = fromBase64(str.replace(/-/g, "+").replace(/_/g, "/"), "A-Za-z0-9+/=", "byteArray");
    return new TextDecoder("utf-8").decode(new Uint8Array(bytes));
}

/**
 * Reads a query parameter without turning "+" into a space, as URLSearchParams would.
 *
 * @param {URL} url
 * @param {string} name
 * @returns {string|null}
 */
function getParam(url, name) {
    for (const pair of url.search.slice(1).split("&")) {
        const eq = pair.indexOf("=");
        if (eq > 0 && pair.slice(0, eq).toLowerCase() === name) return safeDecode(pair.slice(eq + 1));
    }
    return null;
}

/**
 * @param {string} host
 * @param {string} domain
 * @returns {boolean} True if host is the domain or one of its subdomains
 */
function isUnder(host, domain) {
    return host === domain || host.endsWith("." + domain);
}

/**
 * Decodes a Proofpoint URL Defense v3 link.
 *
 * In v3, each character that Proofpoint replaced is a "*", or "**" and a letter for a run of them.
 * The replaced characters follow the URL as Base64.
 *
 * @param {string} link
 * @returns {string|null}
 */
function decodeProofpointV3(link) {
    const match = /\/v3\/__(.+?)__;([^!]*)!/.exec(link);
    if (!match) return null;

    const runs = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
        replaced = Array.from(base64ToText(match[2]));
    let pos = 0;

    return safeDecode(match[1])
        .replace(/^([a-z0-9+.-]+:\/)([^/])/i, "$1/$2")
        .replace(/\*(?:\*(.))?/g, (_, run) => {
            const length = run === undefined ? 1 : runs.indexOf(run) + 2;
            const chars = replaced.slice(pos, pos + length).join("");
            pos += length;
            return chars;
        });
}

/**
 * Link protection and redirect services. `decode` returns the original link, or null if this URL is
 * not one of the service's wrapped links.
 */
const LINK_WRAPPERS = [
    {
        name: "Microsoft Safe Links",
        match: h => /(^|\.)safelinks\.protection\.(outlook\.com|office365\.us|outlook\.de|partner\.outlook\.cn)$/.test(h),
        decode: u => getParam(u, "url")
    },
    {
        name: "Microsoft Teams Safe Links",
        match: h => h === "statics.teams.cdn.office.net" || h === "statics.teams.microsoft.com",
        decode: u => /safelinks/i.test(u.pathname) ? getParam(u, "url") : null
    },
    {
        name: "Proofpoint URL Defense",
        match: h => ["urldefense.com", "urldefense.us", "urldefense.proofpoint.com"].some(d => isUnder(h, d)),
        decode: (u, raw) => {
            if (u.pathname.startsWith("/v3/")) return decodeProofpointV3(raw);
            if (u.pathname.startsWith("/v2/")) {
                const param = getParam(u, "u");
                return param && safeDecode(param.replace(/-/g, "%").replace(/_/g, "/"));
            }
            return getParam(u, "u");
        }
    },
    {
        name: "Barracuda Link Protection",
        match: h => h === "linkprotect.cudasvc.com",
        decode: u => getParam(u, "a")
    },
    {
        name: "Cisco Secure Email",
        match: h => h === "secure-web.cisco.com",
        decode: u => {
            const match = /\/(https?(?:%3a|:).+)$/i.exec(u.pathname);
            return match && safeDecode(match[1]);
        }
    },
    {
        name: "Trend Micro",
        match: h => isUnder(h, "trendmicro.com"),
        decode: u => /\/clicktime\//.test(u.pathname) ? getParam(u, "url") : null
    },
    {
        name: "Trellix (FireEye)",
        match: h => /^protect\d*\.fireeye\.com$/.test(h),
        decode: u => getParam(u, "u")
    },
    {
        name: "Sophos",
        match: h => isUnder(h, "protection.sophos.com"),
        decode: u => {
            const param = getParam(u, "u");
            return param && base64ToText(param);
        }
    },
    {
        name: "Google redirect",
        match: h => /^(www\.)?google\.[a-z.]{2,6}$/.test(h),
        decode: u => u.pathname === "/url" ? getParam(u, "q") || getParam(u, "url") : null
    },
    {
        name: "Facebook redirect",
        match: h => /^lm?\.facebook\.com$/.test(h),
        decode: u => getParam(u, "u")
    },
    {
        name: "LinkedIn redirect",
        match: h => isUnder(h, "linkedin.com"),
        decode: u => /^\/(safety\/go|redir\/redirect)/.test(u.pathname) ? getParam(u, "url") : null
    }
];

/**
 * @param {string} str
 * @returns {URL|null}
 */
export function parseURL(str) {
    try {
        return new URL(str);
    } catch (e) {
        return null;
    }
}

/**
 * Removes every layer of link protection from a URL.
 *
 * @param {string} link
 * @returns {{url: string, services: string[]}}
 */
export function unwrapURL(link) {
    const services = [];
    let current = link;

    while (services.length < MAX_UNWRAP_DEPTH) {
        const url = parseURL(current);
        if (!url) break;
        const wrapper = LINK_WRAPPERS.find(w => w.match(url.hostname));
        const original = wrapper && wrapper.decode(url, current);
        // Only accept a result that is itself a link. Anything else means the format was not understood.
        if (!original || !/^(https?|ftp):\/\//i.test(original) || !parseURL(original)) break;
        services.push(wrapper.name);
        current = original;
    }

    return {url: current, services};
}

/**
 * Removes punctuation that follows a URL in a sentence but is not part of it.
 *
 * @param {string} url
 * @returns {string}
 */
function trimURL(url) {
    // In code, a quote followed by punctuation closes the string that holds the URL
    url = url.replace(/'[,;)+].*$/, "");
    for (;;) {
        const last = url[url.length - 1];
        if (".,;:!?'*".includes(last) && !/__;[^!]*!+[^!]*$/.test(url)) {
            url = url.slice(0, -1);
        } else if (last === ")" && url.split("(").length < url.split(")").length) {
            url = url.slice(0, -1);
        } else if (last === "]" && url.split("[").length < url.split("]").length) {
            url = url.slice(0, -1);
        } else {
            return url;
        }
    }
}

/**
 * Unwraps every protected link in a piece of text and leaves the rest as it was.
 *
 * @param {string} text
 * @returns {string}
 */
export function unwrapLinksInText(text) {
    return text.replace(TEXT_URL_REGEX, found => {
        const link = trimURL(found);
        const clean = link.replace(/&amp;/gi, "&");
        const result = unwrapURL(clean);
        return (result.services.length ? result.url : link) + found.slice(link.length);
    });
}

/**
 * @param {string} str
 * @returns {string}
 */
export function defang(str) {
    return str
        .replace(/^http/i, "hxxp")
        .replace(/^ftp:/i, "fxp:")
        .replace("://", "[://]")
        .replace(/\./g, "[.]")
        .replace(/@/g, "[@]");
}

/**
 * Restores the common ways of defanging an indicator.
 *
 * @param {string} str
 * @returns {string}
 */
export function refang(str) {
    return str
        .replace(/\[(?:\.|dot)\]|\((?:\.|dot)\)|\{(?:\.|dot)\}/gi, ".")
        .replace(/\[(?:@|at)\]|\((?:@|at)\)/gi, "@")
        .replace(/\[:\/\/\]/g, "://")
        .replace(/\[:\]/g, ":")
        .replace(/\bhxxp(s?):/gi, "http$1:")
        .replace(/\bfxp:/gi, "ftp:");
}

const NAMED_ENTITIES = {amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'", nbsp: " ", colon: ":", sol: "/", period: ".", equals: "=", quest: "?", num: "#", commat: "@", lowbar: "_", zwnj: "", shy: ""};

/**
 * @param {string} str
 * @returns {string}
 */
function decodeEntities(str) {
    return str.replace(/&(?:#(\d{1,7})|#x([\da-f]{1,6})|([a-z]{2,8}));?/gi, (all, dec, hex, name) => {
        if (name) {
            const value = NAMED_ENTITIES[name.toLowerCase()];
            return value === undefined || (!all.endsWith(";") && name !== "amp") ? all : value;
        }
        const code = dec ? parseInt(dec, 10) : parseInt(hex, 16);
        return code <= 0x10ffff ? String.fromCodePoint(code) : all;
    });
}

/**
 * @param {string} html
 * @returns {string} The text a reader would see
 */
function htmlToText(html) {
    return decodeEntities(html
        .replace(/<!--[\s\S]*?(?:-->|$)/g, "")
        .replace(/<(script|style)\b[\s\S]*?(?:<\/\1\s*>|$)/gi, " ")
        // Formatting tags do not separate words, and are used to split a domain in two
        .replace(/<\/?(?:span|b|i|u|em|strong|font|wbr)\b[^>]*>/gi, "")
        .replace(/<[^>]*>/g, " "))
        .replace(/[\u200b-\u200d\u2060\ufeff\u00ad]/g, "");
}

/**
 * Reads header fields, joining the ones that are folded over several lines.
 *
 * @param {string} block
 * @returns {{name: string, value: string}[]}
 */
export function parseHeaderBlock(block) {
    const headers = [];
    for (const line of block.split(/\r?\n/)) {
        const field = /^([!-9;-~]+)[ \t]*:(.*)$/.exec(line);
        if (/^[ \t]/.test(line) && headers.length) {
            headers[headers.length - 1].value += " " + line.trim();
        } else if (field) {
            headers.push({name: field[1], value: field[2].trim()});
        }
    }
    headers.forEach(h => {
        h.value = h.value.trim();
    });
    return headers;
}

/**
 * @param {{name: string, value: string}[]} headers
 * @param {string} name
 * @returns {string} The first value, or an empty string
 */
export function getHeader(headers, name) {
    const header = headers.find(h => h.name.toLowerCase() === name.toLowerCase());
    return header ? header.value : "";
}

/**
 * @param {number[]|Uint8Array} bytes
 * @param {string} charset
 * @returns {string}
 */
function decodeBytes(bytes, charset) {
    let decoder;
    try {
        decoder = new TextDecoder(charset || "utf-8");
    } catch (e) {
        decoder = new TextDecoder("utf-8");
    }
    return decoder.decode(new Uint8Array(bytes));
}

/**
 * @param {string} str
 * @returns {number[]}
 */
function quotedPrintableToBytes(str) {
    const text = str.replace(/=[ \t]*\r?\n/g, ""),
        encoder = new TextEncoder(),
        bytes = [];
    for (const piece of text.split(/(=[\da-f]{2})/i)) {
        if (/^=[\da-f]{2}$/i.test(piece)) {
            bytes.push(parseInt(piece.slice(1), 16));
        } else {
            for (const byte of encoder.encode(piece)) bytes.push(byte);
        }
    }
    return bytes;
}

/**
 * Decodes RFC 2047 encoded words, such as =?utf-8?B?...?=
 *
 * @param {string} str
 * @returns {string}
 */
export function decodeWords(str) {
    return str
        .replace(/(\?=)\s+(=\?)/g, "$1$2")
        .replace(/=\?([^?\s]+)\?([bq])\?([^?]*)\?=/gi, (_, charset, encoding, data) => {
            const bytes = encoding.toLowerCase() === "b" ?
                fromBase64(data, "A-Za-z0-9+/=", "byteArray") :
                quotedPrintableToBytes(data.replace(/_/g, " "));
            return decodeBytes(bytes, charset.split("*")[0]);
        });
}

/**
 * @param {string} value - A header such as Content-Type
 * @param {string} name
 * @returns {string}
 */
function getHeaderParam(value, name) {
    const match = new RegExp(`;\\s*${name}\\*?\\s*=\\s*(?:"([^"]*)"|([^;\\s]+))`, "i").exec(value);
    return match ? match[1] || match[2] || "" : "";
}

/**
 * Splits a message into its decoded text parts and the names of its attachments.
 *
 * @param {string} source
 * @param {boolean} isPart - True for a MIME part, which may have no headers
 * @param {number} depth
 * @returns {{headers: Object[], parts: {html: boolean, text: string}[], attachments: string[]}}
 */
function parseMessage(source, isPart, depth=0) {
    const text = source.replace(/^\s*\r?\n/, ""),
        split = /\r?\n[ \t]*\r?\n/.exec(text),
        startsWithBlank = isPart && /^\r?\n/.test(source);
    let headers = [],
        body = source;

    if (!startsWithBlank && /^[!-9;-~]+[ \t]*:/.test(text)) {
        const parsed = parseHeaderBlock(split ? text.slice(0, split.index) : text);
        const known = /^(from|to|subject|date|received|return-path|message-id|mime-version|reply-to|sent|delivered-to|authentication-results|content-.+|x-.+|arc-.+|dkim-signature)$/i;
        // Two known fields, or a MIME part, so that a sentence such as "Note: ..." is not a header
        if (isPart || parsed.filter(h => known.test(h.name)).length >= 2) {
            headers = parsed;
            body = split ? text.slice(split.index + split[0].length) : "";
        }
    } else if (startsWithBlank) {
        body = source.replace(/^\r?\n/, "");
    }

    const contentType = getHeader(headers, "Content-Type"),
        type = contentType.split(";")[0].trim().toLowerCase(),
        encoding = getHeader(headers, "Content-Transfer-Encoding").toLowerCase(),
        fileName = decodeWords(getHeaderParam(getHeader(headers, "Content-Disposition"), "filename") || getHeaderParam(contentType, "name")),
        result = {headers, parts: [], attachments: fileName ? [fileName] : []};

    const boundary = getHeaderParam(contentType, "boundary");
    if (type.startsWith("multipart/") && boundary && depth < MAX_MIME_DEPTH) {
        // The text before the first boundary is for readers without MIME support
        const pieces = ("\n" + body).split(new RegExp(`\\r?\\n--${boundary.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:--)?[ \\t]*(?=\\r?\\n|$)`));
        for (const piece of pieces.slice(1)) {
            if (!piece.trim()) continue;
            const child = parseMessage(piece.replace(/^\r?\n/, ""), true, depth + 1);
            result.parts.push(...child.parts);
            result.attachments.push(...child.attachments);
        }
        return result;
    }

    const readable = !type || type.startsWith("text/") || type === "message/rfc822" || /\.(html?|xhtml|svg|txt|eml|url|ics)$/i.test(fileName);
    if (!readable) return result;

    if (encoding === "base64") {
        body = decodeBytes(fromBase64(body, "A-Za-z0-9+/=", "byteArray"), getHeaderParam(contentType, "charset"));
    } else if (encoding === "quoted-printable" || (!encoding && /=3D/i.test(body) && /=\r?\n/.test(body))) {
        body = decodeBytes(quotedPrintableToBytes(body), getHeaderParam(contentType, "charset"));
    }

    if ((type === "message/rfc822" || /\.eml$/i.test(fileName)) && depth < MAX_MIME_DEPTH) {
        const child = parseMessage(body, false, depth + 1);
        result.parts.push(...child.parts);
        result.attachments.push(...child.attachments);
        return result;
    }

    result.parts.push({
        html: type === "text/html" || /\.(html?|xhtml|svg)$/i.test(fileName) || /<(a|html|body|img|form)\b/i.test(body),
        text: body
    });
    return result;
}

/**
 * @param {string} input
 * @returns {{headers: Object[], parts: {html: boolean, text: string}[], attachments: string[]}}
 */
export function parseEmail(input) {
    return parseMessage(input, false);
}

/**
 * @param {string} host
 * @returns {string} The registrable domain, or the host itself when there is none
 */
export function registrableDomain(host) {
    return psl.get(host) || host;
}

/**
 * @param {string} host
 * @returns {boolean} True if the host ends in a real top level domain
 */
function hasKnownTLD(host) {
    const parsed = psl.parse(host);
    // Some sites, such as gov.gr, are public suffixes themselves, and so have no registrable domain
    return !!parsed.listed && host.includes(".");
}

/**
 * Finds the address in a header such as From, along with the display name.
 *
 * @param {string} value
 * @returns {{name: string, address: string, domain: string}}
 */
export function parseAddress(value) {
    const decoded = decodeWords(value);
    // The address is the last one in angle brackets: the display name may hold a fake one
    const angled = decoded.match(/<[^<>\s]+@[^<>\s]+>/g);
    const bare = /[^\s<>"',;()]+@[^\s<>"',;()]+/.exec(decoded);
    const address = angled ? angled[angled.length - 1].slice(1, -1) : bare ? bare[0] : "";
    return {
        name: angled ? decoded.slice(0, decoded.lastIndexOf("<")).trim().replace(/^"|"$/g, "") : "",
        address,
        domain: address ? address.slice(address.lastIndexOf("@") + 1).toLowerCase().replace(/\.$/, "") : ""
    };
}

/**
 * Reads the results that the receiving server added. Later headers may come from the sender.
 *
 * @param {Object[]} headers
 * @returns {Object}
 */
export function parseAuthentication(headers) {
    const value = getHeader(headers, "Authentication-Results"),
        result = {server: "", spf: "", dkim: "", dmarc: ""};
    if (value) {
        const first = value.split(";")[0].trim();
        result.server = first.includes("=") ? "" : first.split(/\s/)[0];
        for (const method of ["spf", "dkim", "dmarc"]) {
            const all = Array.from(value.matchAll(new RegExp(`(?:^|[;\\s])${method}\\s*=\\s*([a-z]+)`, "gi")), m => m[1].toLowerCase());
            // A message can have several DKIM signatures, and one that passes is enough
            result[method] = all.includes("pass") ? "pass" : all[0] || "";
        }
    }
    if (!result.spf) {
        const spf = /^\s*([a-z]+)/i.exec(getHeader(headers, "Received-SPF"));
        if (spf) result.spf = spf[1].toLowerCase();
    }
    return result;
}

/**
 * Finds the domains and links in an email, or in any other text.
 *
 * @param {string} input
 * @param {string[]} ignored - Domains to leave out, along with their subdomains
 * @returns {{subject: string, from: string, attachments: string[], domains: Object[], urls: Object[]}}
 */
export function extractIndicators(input, ignored=[]) {
    const message = parseEmail(input),
        domains = new Map(),
        urls = new Map();

    const addHost = (rawHost, source, note="", fileLike=false) => {
        const host = rawHost.toLowerCase().replace(/\.$/, "");
        if (ignored.some(d => isUnder(host, d))) return;
        const isIP = IPV4_REGEX.test(host) || host.startsWith("[");
        if (!domains.has(host)) {
            domains.set(host, {
                host,
                type: isIP ? "ip" : "domain",
                registrable: isIP ? host : registrableDomain(host),
                sources: [],
                notes: [],
                fileLike: true
            });
        }
        const entry = domains.get(host);
        // Once a link or an address uses the name, it is a domain
        entry.fileLike = entry.fileLike && fileLike;
        if (!entry.sources.includes(source)) entry.sources.push(source);
        if (note && !entry.notes.includes(note)) entry.notes.push(note);
        if (/(^|\.)xn--/.test(host) && !entry.notes.includes("Punycode: may imitate another name")) {
            entry.notes.push("Punycode: may imitate another name");
        }
    };

    const addURL = (raw, source) => {
        const result = unwrapURL(raw.trim()),
            url = parseURL(result.url);
        if (!url || !/^(https?|ftp):$/.test(url.protocol) || !url.hostname) return null;
        if (ignored.some(d => isUnder(url.hostname, d))) return null;

        if (!urls.has(result.url)) urls.set(result.url, {url: result.url, host: url.hostname, unwrapped: [], notes: []});
        const entry = urls.get(result.url);
        result.services.forEach(s => {
            if (!entry.unwrapped.includes(s)) entry.unwrapped.push(s);
        });

        let note = "";
        if (url.username) note = "Text before @ in the link hides the real host";
        addHost(url.hostname, source, note);

        // Mimecast links can't be decoded offline, but they name the domain
        if (isUnder(url.hostname, "mimecast.com") && url.pathname.startsWith("/s/")) {
            const target = getParam(url, "domain");
            if (target && hasKnownTLD(target)) addHost(target, "Mimecast link", "");
        }
        return url;
    };

    const scanText = (text, source) => {
        let rest = refang(text).replace(TEXT_URL_REGEX, found => {
            addURL(trimURL(found), source);
            return " ";
        });
        rest = rest.replace(TEXT_EMAIL_REGEX, (_, host) => {
            if (hasKnownTLD(host)) addHost(host, "Email address in " + source.toLowerCase());
            return " ";
        });
        for (const found of rest.match(TEXT_DOMAIN_REGEX) || []) {
            if (!hasKnownTLD(found)) continue;
            const tld = found.slice(found.lastIndexOf(".") + 1).toLowerCase();
            const fileLike = FILE_LIKE_TLDS.includes(tld);
            addHost(found, source, "", fileLike);
        }
    };

    for (const name of ["From", "Sender", "Reply-To", "Return-Path"]) {
        const address = parseAddress(getHeader(message.headers, name));
        if (address.domain && hasKnownTLD(address.domain)) addHost(address.domain, name);
    }
    scanText(decodeWords(getHeader(message.headers, "Subject")), "Subject");
    scanText(getHeader(message.headers, "List-Unsubscribe"), "List-Unsubscribe");

    for (const part of message.parts) {
        if (!part.html) {
            scanText(part.text, "Text");
            continue;
        }

        const html = part.text.replace(/<!--[\s\S]*?(?:-->|$)/g, "");
        const attribute = /\b(href|src|action|data|background)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))/gi;
        let match;
        while ((match = attribute.exec(html))) {
            const value = decodeEntities(match[2] || match[3] || match[4] || "").replace(/[\t\r\n]/g, "");
            if (/^mailto:/i.test(value)) {
                scanText(safeDecode(value.slice(7)), "Link");
            } else {
                addURL(refang(value.trim()).replace(/^\/\//, "https://"), /^(src|data|background)$/i.test(match[1]) ? "Embedded content" : match[1].toLowerCase() === "action" ? "Form" : "Link");
            }
        }

        // A link whose text names one site and that goes to another
        for (const anchor of html.split(/<a\b/i).slice(1)) {
            const end = anchor.search(/<\/a\s*>/i),
                open = anchor.indexOf(">"),
                href = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))/i.exec(anchor.slice(0, open));
            if (end < 0 || open < 0 || open > end || !href) continue;
            const target = parseURL(unwrapURL(decodeEntities(href[1] || href[2] || href[3] || "").trim()).url),
                shown = htmlToText(anchor.slice(open + 1, end)).match(TEXT_DOMAIN_REGEX) ||
                    (htmlToText(anchor.slice(open + 1, end)).match(TEXT_URL_REGEX) || []).map(u => (parseURL(unwrapURL(trimURL(u)).url) || {}).hostname || "");
            if (!target || !target.hostname || !shown.length || !hasKnownTLD(shown[0])) continue;
            if (registrableDomain(shown[0].toLowerCase()) !== registrableDomain(target.hostname) && domains.has(target.hostname)) {
                const notes = domains.get(target.hostname).notes,
                    note = `Link text shows ${shown[0].toLowerCase()}`;
                if (!notes.includes(note)) notes.push(note);
            }
        }

        scanText(htmlToText(html), "Text");
    }

    for (const entry of domains.values()) {
        entry.lookup = entry.type === "domain" && !entry.fileLike && hasKnownTLD(entry.host);
        if (entry.fileLike) entry.notes.push("May be a file name, not looked up");
        delete entry.fileLike;
    }

    return {
        subject: decodeWords(getHeader(message.headers, "Subject")),
        from: decodeWords(getHeader(message.headers, "From")),
        attachments: message.attachments,
        domains: Array.from(domains.values()),
        urls: Array.from(urls.values())
    };
}

/* ---------------------------------------------------------------------------------------------
 * Lookups. These are the only functions here that use the network, and they send a domain name
 * and nothing else: never a full link, an address or any of the message.
 * ------------------------------------------------------------------------------------------- */

const RDAP_BOOTSTRAP = "https://data.iana.org/rdap/dns.json",
    FILTERED_DNS = "https://security.cloudflare-dns.com/dns-query",
    PLAIN_DNS = "https://cloudflare-dns.com/dns-query",
    LOOKUP_TIMEOUT = 10000;

let bootstrap = null;

/**
 * @param {string} url
 * @param {string} accept
 * @returns {Promise<{status: number, data: Object}>}
 */
async function fetchJSON(url, accept) {
    const controller = new AbortController(),
        timer = setTimeout(() => controller.abort(), LOOKUP_TIMEOUT);
    try {
        const response = await fetch(url, {
            headers: {accept},
            signal: controller.signal,
            credentials: "omit",
            referrerPolicy: "no-referrer"
        });
        return {status: response.status, data: response.ok ? await response.json() : null};
    } finally {
        clearTimeout(timer);
    }
}

/**
 * Finds the registry's RDAP server for a domain, from the list that IANA publishes.
 *
 * @param {string} domain
 * @returns {Promise<string|null>} Null if the registry has no RDAP server
 */
async function findRDAPServer(domain) {
    if (!bootstrap) {
        bootstrap = fetchJSON(RDAP_BOOTSTRAP, "application/json").then(r => {
            if (!r.data) throw new Error(`HTTP ${r.status}`);
            return r.data;
        });
        // Let the next lookup try again
        bootstrap.catch(() => {
            bootstrap = null;
        });
    }
    const {services} = await bootstrap,
        labels = domain.split(".");
    for (let i = 1; i < labels.length; i++) {
        const suffix = labels.slice(i).join("."),
            service = services.find(s => s[0].includes(suffix));
        if (service) {
            const server = service[1].find(u => u.startsWith("https://")) || service[1][0];
            return server.endsWith("/") ? server : server + "/";
        }
    }
    return null;
}

/**
 * Looks up when a domain was registered.
 *
 * @param {string} domain - A registrable domain
 * @returns {Promise<Object>}
 */
export async function lookupRegistration(domain) {
    try {
        const server = await findRDAPServer(domain);
        if (!server) return {status: "unavailable", message: `The .${domain.split(".").pop()} registry has no RDAP service`};

        // The public suffix list also holds hosting services, such as github.io. For those, the
        // registry only knows the parent.
        const labels = domain.split(".");
        for (let i = 0; i <= labels.length - 2; i++) {
            const name = labels.slice(i).join("."),
                {status, data} = await fetchJSON(server + "domain/" + encodeURIComponent(name), "application/rdap+json");
            if (status === 404) continue;
            if (!data) return {status: "error", message: status === 429 ? "The registry is limiting requests, try again later" : `The registry answered HTTP ${status}`};

            const event = action => ((data.events || []).find(e => e.eventAction === action) || {}).eventDate || null,
                created = event("registration"),
                registrar = (data.entities || []).find(e => (e.roles || []).includes("registrar")),
                card = registrar && registrar.vcardArray && registrar.vcardArray[1],
                registrarName = card && card.find(f => f[0] === "fn");
            return {
                status: created ? "found" : "unavailable",
                message: created ? "" : "The registry does not publish the date",
                name,
                parent: i > 0,
                created,
                ageDays: created ? Math.floor((Date.now() - Date.parse(created)) / 86400000) : null,
                expires: event("expiration"),
                registrar: registrarName ? String(registrarName[3]) : ""
            };
        }
        return {status: "unregistered", message: "Not registered"};
    } catch (e) {
        return {status: "error", message: e.name === "AbortError" ? "Timed out" : "Could not reach the registry"};
    }
}

/**
 * Checks a domain against Cloudflare's malware and phishing filter. The filter answers 0.0.0.0 for
 * a domain that it blocks, and says so in a comment. Without the comment, the answer is compared
 * with the one from the unfiltered resolver.
 *
 * @param {string} domain
 * @returns {Promise<Object>}
 */
export async function lookupReputation(domain) {
    const query = server => fetchJSON(`${server}?name=${encodeURIComponent(domain)}&type=A`, "application/dns-json");
    const isNull = data => (data.Answer || []).some(a => a.data === "0.0.0.0");
    try {
        const filtered = await query(FILTERED_DNS);
        if (!filtered.data) return {status: "error", message: `Cloudflare answered HTTP ${filtered.status}`};
        // Extended DNS errors 15 to 17: blocked, censored and filtered
        if (/EDE\((?:15|16|17)\)/.test([].concat(filtered.data.Comment || []).join(" "))) {
            return {status: "blocked", message: "Blocked as malicious"};
        }
        if (isNull(filtered.data)) {
            const plain = await query(PLAIN_DNS);
            if (plain.data && isNull(plain.data)) return {status: "unresolved", message: "Points to 0.0.0.0"};
            return {status: "blocked", message: "Blocked as malicious"};
        }
        if (filtered.data.Status === 3) return {status: "unresolved", message: "Does not exist in DNS"};
        if (filtered.data.Status !== 0) return {status: "error", message: "DNS error"};
        return {status: "unlisted", message: "Not on the blocklist"};
    } catch (e) {
        return {status: "error", message: e.name === "AbortError" ? "Timed out" : "Could not reach Cloudflare"};
    }
}

/**
 * Runs a task for each item, a few at a time.
 *
 * @param {Object[]} items
 * @param {number} limit
 * @param {Function} task
 */
export async function forEachLimited(items, limit, task) {
    const queue = items.slice();
    await Promise.all(Array.from({length: Math.min(limit, queue.length)}, async () => {
        while (queue.length) await task(queue.shift());
    }));
}

/**
 * @param {Object} indicator
 * @returns {string} The VirusTotal page for a domain or an IP address
 */
export function virusTotalLink(indicator) {
    return indicator.type === "ip" ?
        "https://www.virustotal.com/gui/ip-address/" + encodeURIComponent(indicator.host.replace(/^\[|\]$/g, "")) :
        "https://www.virustotal.com/gui/domain/" + encodeURIComponent(indicator.host);
}
