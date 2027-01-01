/**
 * @license Apache-2.0
 */

import Operation from "../Operation.mjs";
import Utils from "../Utils.mjs";
import { guessObfuscation } from "../lib/Guess.mjs";
import { copyable, copyAll, copyButton, esc, panel, pill, report, table, virusTotal } from "../lib/SOCReport.mjs";
import { defang, extractIndicators, virusTotalLink } from "../lib/SOC.mjs";

const MAX_SHOWN = 20000,
    LEVELS = {high: "good", medium: "warn", low: ""};

/**
 * Guess Obfuscated Text operation
 */
class GuessObfuscatedText extends Operation {

    /**
     * GuessObfuscatedText constructor
     */
    constructor() {
        super();

        this.name = "Guess Obfuscated Text";
        // The Default module also works when the page is opened from disk, without a web server
        this.module = "Default";
        this.description = "Works out how a text was hidden and shows what it says. Paste the unknown text, or a script that has it inside.<br><br>It undoes encodings such as Base64, Base32, Base58, Base85, hex, decimal, octal, binary, URL, HTML and Unicode escapes, UTF-16 and gzip or deflate compression, also several on top of each other. It tries every key of ROT13, ROT47, Atbash, single-byte XOR, ADD and SUB and bit rotation, and works out repeating XOR keys.<br><br>The guess is the result that reads most like English, code or links, so short texts can be guessed wrong. Real encryption such as AES can't be guessed. If you know a word that the text should contain, such as <code>http</code>, enter it.<br><br>Nothing is run, and everything happens in your browser.";
        this.infoURL = "https://attack.mitre.org/techniques/T1027/";
        this.inputType = "ArrayBuffer";
        this.outputType = "JSON";
        this.presentType = "html";
        this.args = [
            {
                name: "Text you expect to find (optional)",
                type: "string",
                value: ""
            }
        ];
    }

    /**
     * @param {ArrayBuffer} input
     * @param {Object[]} args
     * @returns {JSON}
     */
    run(input, args) {
        const result = guessObfuscation(new Uint8Array(input), args[0]);
        for (const guess of result.guesses) {
            const {domains, urls} = guess.fileType ? {domains: [], urls: []} : extractIndicators(guess.text);
            guess.indicators = urls.map(u => u.url)
                .concat(domains.filter(d => d.type === "ip" || d.lookup).map(d => d.host))
                .map(value => ({value, defanged: defang(value)}));
            guess.domainLinks = Object.fromEntries(domains.map(d => [d.host, virusTotalLink(d)]));
        }
        return result;
    }

    /**
     * @param {JSON} data
     * @returns {html}
     */
    present(data) {
        const {guesses, hint, readable} = data;
        if (!guesses.length) {
            return report([
                this.band(readable ? "Looks like plain text" : "No convincing guess", readable ? "No hidden layer was found in it." : esc(hint)),
                `<p class="soc-muted">${readable ? "" : "If you know a word that the text should contain, enter it in the recipe and try again. "}Nothing was sent out.</p>`
            ]);
        }

        const [best, ...others] = guesses;
        return report([
            this.band(best.confidence === "low" ? "Weak guess" : "Decoded", `${this.formatSteps(best)}<br>Confidence: ${best.confidence}`),
            panel("Result", this.formatText(best), this.actions(best)),
            best.indicators.length && panel(`Links and domains (${best.indicators.length})`, table(
                ["Found", "Defanged", "Look up"],
                best.indicators.map(i => [copyable(i.value), copyable(i.defanged), virusTotal(best.domainLinks[i.value] ||
                    "https://www.virustotal.com/gui/search/" + encodeURIComponent(encodeURIComponent(i.value)))])
            ), copyAll(best.indicators)),
            others.length && panel("Other guesses", others.map(g => `<div class="soc-item">
                <div class="soc-item-head"><span>${this.formatSteps(g)} ${pill(g.confidence, LEVELS[g.confidence])}</span><span class="soc-chips">${this.actions(g)}</span></div>
                ${this.formatText(g, 300)}
            </div>`).join("")),
            "<p class=\"soc-muted\">This is the reading that looks most like text, not a proof. Nothing was run or sent out.</p>"
        ]);
    }

    /**
     * @param {string} title
     * @param {html} detail
     * @returns {html}
     */
    band(title, detail) {
        return `<section class="soc-band soc-band-plain"><div><div class="soc-verdict">${esc(title)}</div><div class="soc-band-meta">${detail}</div></div></section>`;
    }

    /**
     * Names the steps with the key where there is one.
     *
     * @param {Object} guess
     * @returns {html}
     */
    formatSteps(guess) {
        return guess.recipe.map(({op, args}) => {
            if (op === "XOR" || op === "SUB") {
                const key = String.fromCharCode(...args[0].string.split(" ").map(h => parseInt(h, 16)));
                return `${op} with key ${args[0].string}${/^[!-~]{2,}$/.test(key) ? ` (${key})` : ""}`;
            }
            if (op === "ROT13") return args[3] === 13 ? "ROT13" : `Letters rotated by ${args[3]}`;
            if (op === "ROT47") return args[0] === 47 ? "ROT47" : `ROT47 by ${args[0]}`;
            if (op === "Rotate right") return `Bits rotated right by ${args[0]}`;
            if (op === "Regular expression") return "Part of the text";
            if (op === "Decode text") return args[0].split(" ")[0];
            return op;
        }).map(esc).join(" \u2192 ");
    }

    /**
     * @param {Object} guess
     * @param {number} [limit]
     * @returns {html}
     */
    formatText(guess, limit=MAX_SHOWN) {
        if (guess.fileType) return `<p>This is a file: ${esc(guess.fileType)}. Load the recipe to save it. Do not open it on your computer.</p>`;
        const more = guess.text.length > limit ? `<p class="soc-muted">Cut after ${limit} characters. Copy or load the recipe for all of it.</p>` : "";
        return `<div class="soc-text soc-ioc">${esc(guess.text.slice(0, limit))}</div>${more}`;
    }

    /**
     * @param {Object} guess
     * @returns {html}
     */
    actions(guess) {
        const recipe = Utils.encodeURIFragment(Utils.generatePrettyRecipe(guess.recipe));
        return `${guess.fileType ? "" : copyButton(guess.text, "Copy text")}<a class="soc-copy-link" href="#recipe=${esc(recipe)}">Load as recipe</a>`;
    }

}

export default GuessObfuscatedText;
