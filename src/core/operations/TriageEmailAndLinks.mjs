/**
 * @license Apache-2.0
 */

import Operation from "../Operation.mjs";
import { copyable, copyAll, esc, panel, pill, report, table, virusTotal } from "../lib/SOCReport.mjs";
import {
    defang, extractIndicators, forEachLimited, lookupRegistration, lookupReputation, parseAuthentication, parseEmail,
    virusTotalLink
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
            result = extractIndicators(input, ignored),
            {spf, dkim, dmarc} = parseAuthentication(parseEmail(input).headers);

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

        const domains = result.domains.map(d => ({
            value: d.host,
            defanged: defang(d.host),
            type: d.type,
            registrable: d.registrable,
            foundIn: d.sources,
            notes: d.notes,
            registration: d.lookup && registration[d.registrable] || null,
            reputation: d.lookup && reputation[reputationName(d)] || null,
            virusTotal: virusTotalLink(d)
        }));

        return {
            verdict: this.assess(domains, {spf, dkim, dmarc}),
            subject: result.subject,
            from: result.from,
            attachments: result.attachments,
            authentication: {spf, dkim, dmarc},
            domains,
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
     * Scores the findings from 0 to 100. Each kind of sign counts once, however many domains show it.
     *
     * @param {Object[]} domains
     * @param {Object} authentication - The SPF, DKIM and DMARC results, empty where there is none
     * @returns {{label: string, score: number, reasons: Object[]}}
     */
    assess(domains, {spf, dkim, dmarc}) {
        const reasons = [];
        const add = (points, test, label) => {
            const found = domains.find(test);
            if (found) reasons.push({points, label: label(found)});
        };
        const note = text => d => d.notes.some(n => n.startsWith(text));
        const sender = name => domains.find(d => d.foundIn.includes(name));

        add(70, d => d.reputation?.status === "blocked", d => `Cloudflare blocks ${d.defanged} as malicious`);
        add(25, d => this.isNew(d), d => `${defang(d.registrable)} was created ${d.registration.ageDays} days ago`);
        add(25, note("Link text shows"), d => `A link shows another site but goes to ${d.defanged}`);
        add(25, note("Text before @"), d => `A link hides its real host, ${d.defanged}`);
        add(15, note("Punycode"), d => `${d.defanged} uses look-alike characters (punycode)`);

        const from = sender("From"), replyTo = sender("Reply-To");
        if (from && replyTo && from.registrable !== replyTo.registrable) {
            reasons.push({points: 15, label: `Replies go to another domain, ${replyTo.defanged}`});
        }

        // DMARC builds on SPF and DKIM, so together they count once. Forwarding and mailing lists can
        // break all three, so this alone stays below "Suspicious".
        if (dmarc === "fail") {
            reasons.push({points: 25, label: `The sender's domain failed DMARC (SPF ${spf || "not found"}, DKIM ${dkim || "not found"})`});
        } else if (dmarc !== "pass" && (/^(fail|softfail)$/.test(spf) || dkim === "fail")) {
            reasons.push({points: 15, label: `The sender failed authentication (SPF ${spf || "not found"}, DKIM ${dkim || "not found"})`});
        }
        reasons.sort((a, b) => b.points - a.points);

        const score = Math.min(100, reasons.reduce((sum, r) => sum + r.points, 0)),
            label = score >= 70 ? "Malicious" : score >= 30 ? "Suspicious" : score > 0 ? "Minor signs" : "Nothing found";
        return {label, score, reasons};
    }

    /**
     * @param {Object} domain
     * @returns {boolean}
     */
    isNew(domain) {
        const reg = domain.registration;
        return reg?.status === "found" && !reg.parent && reg.ageDays < NEW_DOMAIN_DAYS;
    }

    /**
     * How high a domain goes in the report.
     *
     * @param {Object} domain
     * @returns {number}
     */
    concern(domain) {
        return (domain.reputation?.status === "blocked" ? 4 : 0) + (this.isNew(domain) ? 2 : 0) + (domain.notes.length ? 1 : 0);
    }

    /**
     * Displays the result as a report.
     *
     * @param {JSON} data
     * @returns {html}
     */
    present(data) {
        if (!data.domains.length && !data.urls.length) return "No domains or links found.";

        const {verdict, lookups: {age, reputation, fullHost, skipped}} = data,
            level = verdict.score >= 70 ? "crit" : verdict.score >= 30 ? "warn" : "",
            worstFirst = [...data.domains].sort((a, b) => this.concern(b) - this.concern(a)),
            count = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`,
            meta = [
                data.from && `<b>From</b> ${esc(data.from)}`,
                data.subject && `<b>Subject</b> ${esc(data.subject)}`,
                data.attachments.length && `<b>Attachments</b> ${esc(data.attachments.join(", "))}`,
                `${count(data.domains.length, "domain")}, ${count(data.urls.length, "link")}`
            ].filter(Boolean);

        const band = `<section class="soc-band ${level}">
            <div><div class="soc-verdict">${esc(verdict.label)}</div><div class="soc-band-meta">${meta.join("<br>")}</div></div>
            <div><div class="soc-score">${verdict.score}<small> / 100 risk</small></div>
            <div class="soc-ruler" aria-hidden="true"><i></i><i></i><i></i><b style="left: ${verdict.score}%"></b></div>
            <div class="soc-zones"><span>Low</span><span>Suspicious</span><span>Malicious</span></div></div>
        </section>`;

        const why = verdict.reasons.length ? panel("Why this score", verdict.reasons.map(r =>
            `<div class="soc-why"><span>${esc(r.label)}</span><i style="width: ${Math.min(100, r.points / 70 * 100)}%"></i><b>+${r.points}</b></div>`
        ).join("")) : "";

        return report([
            band,
            this.formatSources(data),
            why,
            panel(`Domains (${data.domains.length})`, worstFirst.map(d => this.formatDomain(d, age, reputation)).join(""), copyAll(worstFirst)),
            skipped > 0 && `<p>${pill(`${skipped} more domains were not looked up, because of the maximum that is set`, "warn")}</p>`,
            data.urls.length && panel(`Links (${data.urls.length})`, table(
                ["Link", "Defanged", "Look up", "Unwrapped from"],
                data.urls.map(u => [copyable(u.value), copyable(u.defanged), virusTotal(u.virusTotal), esc(u.unwrappedFrom.join(", "))])
            ), copyAll(data.urls)),
            `<p class="soc-muted">${!age && !reputation ? "Nothing was sent out." :
                reputation && fullHost ? "Full host names were sent to Cloudflare." : "Only registrable domains were sent."}
            ${verdict.score < 30 ? "A low score does not mean that the email is safe." : ""}</p>`
        ]);
    }

    /**
     * Shows which sources were asked, and whether they answered.
     *
     * @param {JSON} data
     * @returns {html}
     */
    formatSources(data) {
        const chip = (name, asked, key) => {
            const results = data.domains.map(d => d[key]).filter(Boolean),
                failed = results.filter(r => r.status === "error").length;
            if (!asked) return `<span class="soc-chip">${name}: off</span>`;
            if (failed) return `<span class="soc-chip warn">${name}: ${failed} failed</span>`;
            return `<span class="soc-chip good">${name}</span>`;
        };
        const results = Object.entries(data.authentication).filter(([, result]) => result),
            passed = data.authentication.dmarc === "pass",
            failed = results.some(([, result]) => /^(fail|softfail)$/.test(result)),
            authentication = results.length ?
                `<span class="soc-chip ${passed ? "good" : failed ? "warn" : ""}">${esc(results.map(([name, result]) => `${name.toUpperCase()} ${result}`).join(", "))}</span>` :
                `<span class="soc-chip">SPF, DKIM, DMARC: no results in the input</span>`;
        return `<div class="soc-chips">${authentication}${chip("Domain registries (RDAP)", data.lookups.age, "registration")}${chip("Cloudflare malware filter", data.lookups.reputation, "reputation")}<span class="soc-chip">VirusTotal: open from the links</span></div>`;
    }

    /**
     * @param {Object} domain
     * @param {boolean} age - Whether ages were looked up
     * @param {boolean} reputation - Whether reputations were looked up
     * @returns {html}
     */
    formatDomain(domain, age, reputation) {
        const pills = [];
        if (age && domain.registration) pills.push(this.formatAge(domain));
        if (reputation && domain.reputation) {
            const {status, message} = domain.reputation;
            pills.push(pill(message, status === "blocked" ? "crit" : status === "error" ? "warn" : ""));
        }
        pills.push(...domain.notes.map(n => pill(n, "warn")));

        return `<div class="soc-item">
            <div class="soc-item-head">${copyable(domain.value)}${virusTotal(domain.virusTotal)}</div>
            <div>${copyable(domain.defanged)} <span class="soc-muted">in ${esc(domain.foundIn.join(", "))}</span></div>
            ${pills.length ? `<div class="soc-chips">${pills.join("")}</div>` : ""}
        </div>`;
    }

    /**
     * @param {Object} domain
     * @returns {html}
     */
    formatAge(domain) {
        const reg = domain.registration;
        if (reg.status !== "found") return pill(reg.message, reg.status === "error" ? "warn" : "");

        const days = reg.ageDays,
            age = days < 60 ? `${days} day${days === 1 ? "" : "s"}` : days < 730 ? `${Math.floor(days / 30.44)} months` : `${Math.floor(days / 365.25)} years`,
            text = `${reg.created.slice(0, 10)} (${age})`;
        if (reg.parent) return pill(`Hosted on ${reg.name}, created ${text}`);
        return this.isNew(domain) ? pill(`NEW: ${text}`, "crit") : pill(`Created ${text}`);
    }

}

export default TriageEmailAndLinks;
