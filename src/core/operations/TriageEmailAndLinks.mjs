/**
 * @license Apache-2.0
 */

import Operation from "../Operation.mjs";
import Utils from "../Utils.mjs";
import {
    defang, extractIndicators, forEachLimited, lookupRegistration, lookupReputation, virusTotalLink
} from "../lib/SOC.mjs";

const NEW_DOMAIN_DAYS = 30;

/**
 * Triage Email and Links operation
 */
class TriageEmailAndLinks extends Operation {

    /**
     * TriageEmailAndLinks constructor
     */
    constructor() {
        super();

        this.name = "Triage Email and Links";
        // The Default module also works when the page is opened from disk, without a web server
        this.module = "Default";
        this.description = "Takes a raw email (.eml source), or any text, and lists the domains and links in it. Safe Links and similar wrappers are removed first. Each domain is shown as it is and defanged, with a link to VirusTotal.<br><br><b>What is sent out</b><br><ul><li><b>Domain age</b> asks the domain's registry when it was created (RDAP). The list of registries comes from IANA.</li><li><b>Reputation</b> asks Cloudflare's malware-filtering DNS whether it blocks the domain.</li></ul>Both send only the registrable domain, such as <code>example.com</code>, never the full link or the email. <b>Check full host names</b> sends names such as <code>login.example.com</code> to Cloudflare instead, which also finds bad subdomains of good domains. The owner of the domain may notice, because the query can reach their DNS server.<br><br>Turn the lookups off to keep everything in your browser. Opening a VirusTotal link sends that domain or link to VirusTotal.<br><br>A domain that is not on the blocklist is not proven safe.";
        this.infoURL = "https://wikipedia.org/wiki/Registration_Data_Access_Protocol";
        this.inputType = "string";
        this.outputType = "JSON";
        this.presentType = "html";
        // Stops a lookup from being sent on every key press
        this.manualBake = true;
        this.args = [
            {
                name: "Look up domain age",
                type: "boolean",
                value: true
            },
            {
                name: "Look up reputation",
                type: "boolean",
                value: true
            },
            {
                name: "Check full host names",
                type: "boolean",
                value: false
            },
            {
                name: "Maximum domains to look up",
                type: "number",
                value: 25,
                min: 0
            },
            {
                name: "Ignore domains (comma separated)",
                type: "string",
                value: ""
            }
        ];
    }

    /**
     * @param {string} input
     * @param {Object[]} args
     * @returns {JSON}
     */
    async run(input, args) {
        const [checkAge, checkReputation, fullHost, maxLookups, ignore] = args,
            ignored = ignore.toLowerCase().split(/[\s,;]+/).filter(Boolean),
            result = extractIndicators(input, ignored);

        const found = result.domains.filter(d => d.lookup).map(d => d.registrable),
            unique = Array.from(new Set(found)),
            lookedUp = checkAge || checkReputation ? unique.slice(0, Math.max(0, maxLookups)) : [],
            registration = {},
            reputation = {},
            reputationName = d => fullHost ? d.host : d.registrable,
            names = result.domains.filter(d => d.lookup && lookedUp.includes(d.registrable)).map(reputationName);

        await Promise.all([
            forEachLimited(checkAge ? lookedUp : [], 4, async domain => {
                registration[domain] = await lookupRegistration(domain);
            }),
            forEachLimited(checkReputation ? Array.from(new Set(names)) : [], 4, async name => {
                reputation[name] = await lookupReputation(name);
            })
        ]);

        return {
            subject: result.subject,
            from: result.from,
            attachments: result.attachments,
            domains: result.domains.map(d => ({
                value: d.host,
                defanged: defang(d.host),
                type: d.type,
                registrable: d.registrable,
                foundIn: d.sources,
                notes: d.notes,
                registration: d.lookup && registration[d.registrable] || null,
                reputation: d.lookup && reputation[reputationName(d)] || null,
                virusTotal: virusTotalLink(d)
            })),
            urls: result.urls.map(u => ({
                value: u.url,
                defanged: defang(u.url),
                unwrappedFrom: u.unwrapped,
                virusTotal: "https://www.virustotal.com/gui/search/" + encodeURIComponent(encodeURIComponent(u.url))
            })),
            lookups: {
                age: checkAge,
                reputation: checkReputation,
                fullHost,
                skipped: checkAge || checkReputation ? unique.length - lookedUp.length : 0
            }
        };
    }

    /**
     * Displays the result as tables.
     *
     * @param {JSON} data
     * @returns {html}
     */
    present(data) {
        if (!data.domains.length && !data.urls.length) return "No domains or links found.";

        const esc = str => Utils.escapeHtml(String(str));
        const row = cells => `<tr>${cells.map(c => `<td style="white-space: normal; overflow-wrap: anywhere;">${c}</td>`).join("")}</tr>`;
        const table = (headings, rows) => `<table class="table table-hover table-sm table-bordered" style="table-layout: auto;"><thead><tr>${headings.map(h => `<th style="white-space: nowrap;">${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>`;
        const link = url => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">VirusTotal</a>`;
        const {age, reputation, fullHost, skipped} = data.lookups;
        let html = "";

        if (data.from) html += `<b>From:</b> ${esc(data.from)}<br>`;
        if (data.subject) html += `<b>Subject:</b> ${esc(data.subject)}<br>`;
        if (data.attachments.length) html += `<b>Attachments:</b> ${data.attachments.map(esc).join(", ")}<br>`;

        const headings = ["Domain", "Defanged"];
        if (age) headings.push("Created");
        if (reputation) headings.push("Reputation");
        headings.push("Look up", "Found in", "Notes");

        html += `<h5>Domains (${data.domains.length})</h5>` + table(headings, data.domains.map(d => {
            const cells = [esc(d.value), esc(d.defanged)];
            if (age) cells.push(this.formatAge(d, esc));
            if (reputation) cells.push(this.formatReputation(d, esc));
            cells.push(link(d.virusTotal), esc(d.foundIn.join(", ")), d.notes.map(n => `⚠ ${esc(n)}`).join("<br>"));
            return row(cells);
        }));

        if (skipped > 0) html += `<p>⚠ ${skipped} more domains were not looked up, because of the maximum that is set.</p>`;

        if (data.urls.length) {
            html += `<h5>Links (${data.urls.length})</h5>` + table(
                ["Link", "Defanged", "Look up", "Unwrapped from"],
                data.urls.map(u => row([esc(u.value), esc(u.defanged), link(u.virusTotal), esc(u.unwrappedFrom.join(", "))]))
            );
        }

        const lookups = [];
        if (age) lookups.push("domain age from each domain's registry (RDAP)");
        if (reputation) lookups.push("reputation from Cloudflare's malware-filtering DNS");
        html += lookups.length ?
            `<p><small>Sources: ${lookups.join(", ")}. ${reputation && fullHost ? "Full host names were sent to Cloudflare" : "Only registrable domains were sent"}. "Not on the blocklist" does not mean safe.</small></p>` :
            "<p><small>Nothing was sent out.</small></p>";

        return html;
    }

    /**
     * @param {Object} domain
     * @param {Function} esc
     * @returns {html}
     */
    formatAge(domain, esc) {
        const reg = domain.registration;
        if (!reg) return "-";
        if (reg.status !== "found") return esc(reg.message);

        const days = reg.ageDays,
            age = days < 60 ? `${days} day${days === 1 ? "" : "s"}` : days < 730 ? `${Math.floor(days / 30.44)} months` : `${Math.floor(days / 365.25)} years`,
            text = `${esc(reg.created.slice(0, 10))} (${age})`;
        if (reg.parent) return `${text}<br><small>Age of ${esc(reg.name)}, which hosts this site</small>`;
        return days < NEW_DOMAIN_DAYS ? `<b>⚠ NEW: ${text}</b>` : text;
    }

    /**
     * @param {Object} domain
     * @param {Function} esc
     * @returns {html}
     */
    formatReputation(domain, esc) {
        const rep = domain.reputation;
        if (!rep) return "-";
        return rep.status === "blocked" ? `<b>⚠ ${esc(rep.message)}</b>` : esc(rep.message);
    }

}

export default TriageEmailAndLinks;
