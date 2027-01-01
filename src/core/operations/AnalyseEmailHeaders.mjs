/**
 * @license Apache-2.0
 */

import Operation from "../Operation.mjs";
import OperationError from "../errors/OperationError.mjs";
import Utils from "../Utils.mjs";
import { decodeWords, getHeader, parseAddress, parseEmail, parseHeaderBlock, registrableDomain } from "../lib/SOC.mjs";

const PRIVATE_IP = /^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|::1$|f[cd][\da-f]{2}:|fe80:)/i;

/**
 * Analyse Email Headers operation
 */
class AnalyseEmailHeaders extends Operation {

    /**
     * AnalyseEmailHeaders constructor
     */
    constructor() {
        super();

        this.name = "Analyse Email Headers";
        // The Default module also works when the page is opened from disk, without a web server
        this.module = "Default";
        this.description = "Reads the headers of an email and shows the route it took, the delay at each step, the SPF, DKIM and DMARC results, and signs of spoofing.<br><br>Paste the full source of the email or just its headers. Everything happens in your browser.<br><br>A sender can forge any header that was added before the email reached your own mail server. Only the topmost <code>Authentication-Results</code> and <code>Received</code> headers come from your side.";
        this.infoURL = "https://wikipedia.org/wiki/Email_authentication";
        this.inputType = "string";
        this.outputType = "JSON";
        this.presentType = "html";
        this.args = [];
    }

    /**
     * @param {string} input
     * @param {Object[]} args
     * @returns {JSON}
     */
    run(input, args) {
        let {headers} = parseEmail(input);
        if (!headers.length) headers = parseHeaderBlock(input.trim().split(/\r?\n[ \t]*\r?\n/)[0]);
        if (!headers.length) throw new OperationError("No email headers found. Paste the full source of the email.");

        const from = parseAddress(getHeader(headers, "From")),
            replyTo = parseAddress(getHeader(headers, "Reply-To")),
            returnPath = parseAddress(getHeader(headers, "Return-Path")),
            authentication = this.parseAuthentication(headers),
            hops = this.parseHops(headers),
            findings = [];

        const differs = other => other.domain && from.domain && registrableDomain(other.domain) !== registrableDomain(from.domain);

        for (const method of ["spf", "dkim", "dmarc"]) {
            const result = authentication[method];
            if (!result) {
                findings.push({level: "info", text: `No ${method.toUpperCase()} result in the headers`});
            } else if (/^(fail|softfail|permerror)$/.test(result)) {
                findings.push({level: "warning", text: `${method.toUpperCase()} result is ${result}`});
            } else if (result !== "pass" && result !== "bestguesspass") {
                findings.push({level: "info", text: `${method.toUpperCase()} result is ${result}`});
            }
        }
        if (differs(replyTo)) findings.push({level: "warning", text: `Replies go to another domain: ${replyTo.address}`});
        if (differs(returnPath)) findings.push({level: "info", text: `Return-Path uses another domain: ${returnPath.domain}. This is common for newsletters and mail services`});

        const nameAddress = /[^\s<>"'()]+@([^\s<>"'()]+\.[a-z]{2,})/i.exec(from.name);
        if (nameAddress && nameAddress[0].toLowerCase() !== from.address.toLowerCase()) {
            findings.push({level: "warning", text: `The display name shows another address: ${nameAddress[0]}`});
        }
        if (headers.filter(h => h.name.toLowerCase() === "from").length > 1) {
            findings.push({level: "warning", text: "There is more than one From header"});
        }
        if (hops.some(h => h.delaySeconds !== null && h.delaySeconds < -60)) {
            findings.push({level: "info", text: "The times of the steps are out of order, from a wrong clock or a forged Received header"});
        }

        const summary = {};
        for (const name of ["From", "To", "Reply-To", "Return-Path", "Subject", "Date", "Message-ID", "X-Mailer", "X-Originating-IP"]) {
            const value = getHeader(headers, name);
            if (value) summary[name] = decodeWords(value);
        }

        return {summary, authentication, findings, hops};
    }

    /**
     * Reads the results that the receiving server added. Later headers may come from the sender.
     *
     * @param {Object[]} headers
     * @returns {Object}
     */
    parseAuthentication(headers) {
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
     * @param {Object[]} headers
     * @returns {Object[]} The steps of the route, with the sender first
     */
    parseHops(headers) {
        let previous = null;
        return headers.filter(h => h.name.toLowerCase() === "received").reverse().map(({value}) => {
            const semicolon = value.lastIndexOf(";"),
                route = semicolon < 0 ? value : value.slice(0, semicolon),
                time = semicolon < 0 ? NaN : Date.parse(value.slice(semicolon + 1).replace(/\([^)]*\)/g, "").trim()),
                by = /(?:^|\s)by\s+([^\s;()]+)/i.exec(route),
                sender = /^\s*from\s+([^\s;()]+)/i.exec(route),
                fromPart = by ? route.slice(0, by.index) : route,
                ip = /[[(](?:IPv6:)?((?:\d{1,3}\.){3}\d{1,3}|[\da-f]*:[\da-f:.]*:[\da-f.]*)[\])]/i.exec(fromPart),
                hop = {
                    from: sender ? sender[1] : "",
                    ip: ip ? ip[1] : "",
                    privateIP: !!ip && PRIVATE_IP.test(ip[1]),
                    by: by ? by[1] : "",
                    time: isNaN(time) ? "" : new Date(time).toISOString().replace(".000Z", "Z"),
                    delaySeconds: isNaN(time) || previous === null ? null : (time - previous) / 1000
                };
            if (!isNaN(time)) previous = time;
            return hop;
        });
    }

    /**
     * @param {JSON} data
     * @returns {html}
     */
    present(data) {
        const esc = str => Utils.escapeHtml(String(str));
        const row = cells => `<tr>${cells.map(c => `<td style="white-space: normal; overflow-wrap: anywhere;">${c}</td>`).join("")}</tr>`;
        const open = "<table class=\"table table-hover table-sm table-bordered\" style=\"table-layout: auto;\">";
        const {authentication: auth} = data;

        let html = "<h5>Findings</h5>";
        html += data.findings.length ?
            "<ul>" + data.findings.map(f => `<li>${f.level === "warning" ? `<b>⚠ ${esc(f.text)}</b>` : esc(f.text)}</li>`).join("") + "</ul>" :
            "<p>No signs of spoofing in the headers. The links and the content can still be malicious.</p>";

        html += "<h5>Authentication</h5>" + open + "<tbody>" +
            row(["SPF", esc(auth.spf || "none found")]) +
            row(["DKIM", esc(auth.dkim || "none found")]) +
            row(["DMARC", esc(auth.dmarc || "none found")]) +
            (auth.server ? row(["Checked by", esc(auth.server)]) : "") + "</tbody></table>";

        html += "<h5>Message</h5>" + open + "<tbody>" +
            Object.entries(data.summary).map(([name, value]) => row([esc(name), esc(value)])).join("") + "</tbody></table>";

        if (data.hops.length) {
            html += "<h5>Route, sender first</h5>" + open +
                "<thead><tr><th>#</th><th>From</th><th>IP address</th><th>By</th><th>Time (UTC)</th><th>Delay</th></tr></thead><tbody>" +
                data.hops.map((h, i) => row([
                    i + 1,
                    esc(h.from),
                    !h.ip ? "" : h.privateIP ? `${esc(h.ip)} (private)` : `${esc(h.ip)} <a href="https://www.virustotal.com/gui/ip-address/${encodeURIComponent(h.ip)}" target="_blank" rel="noopener noreferrer">VirusTotal</a>`,
                    esc(h.by),
                    esc(h.time),
                    h.delaySeconds === null ? "" : `${h.delaySeconds} s`
                ])).join("") + "</tbody></table>";
        }
        return html;
    }

}

export default AnalyseEmailHeaders;
