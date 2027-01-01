/**
 * Building blocks for the HTML reports of the SOC operations. The styles are in
 * src/web/stylesheets/operations/soc.css
 *
 * @license Apache-2.0
 */

import Utils from "../Utils.mjs";

/**
 * @param {*} str
 * @returns {html}
 */
export const esc = str => Utils.escapeHtml(String(str));

/**
 * @param {string} text
 * @param {string} [level] - "crit", "warn", "good" or nothing
 * @returns {html}
 */
export const pill = (text, level="") => `<span class="soc-pill ${level}">${esc(text)}</span>`;

/**
 * @param {string} text
 * @returns {html}
 */
export const ioc = text => `<span class="soc-ioc">${esc(text)}</span>`;

/**
 * A button that copies text. OutputWaiter handles the click.
 *
 * @param {string} text - What to copy
 * @param {string} [label]
 * @returns {html}
 */
export const copyButton = (text, label="Copy") =>
    `<button type="button" class="soc-copy" data-copy="${esc(text)}"${label === "Copy" ? ` aria-label="Copy ${esc(text)}"` : ""}>${esc(label)}</button>`;

/**
 * An indicator with its own copy button.
 *
 * @param {string} text
 * @returns {html}
 */
export const copyable = text => `<span class="soc-copyable">${ioc(text)}${copyButton(text)}</span>`;

/**
 * Buttons that copy a whole list, one item per line.
 *
 * @param {Object[]} items - Each with value and defanged
 * @returns {html}
 */
export const copyAll = items => copyButton(items.map(i => i.value).join("\n"), "Copy all") +
    copyButton(items.map(i => i.defanged).join("\n"), "Copy all defanged");

/**
 * @param {string} title
 * @param {html} body
 * @param {html} [actions] - Shown beside the title
 * @returns {html}
 */
export const panel = (title, body, actions="") =>
    `<section class="soc-panel"><div class="soc-panel-head"><h2>${esc(title)}</h2>${actions && `<div class="soc-chips">${actions}</div>`}</div>${body}</section>`;

/**
 * @param {string} url
 * @returns {html}
 */
export const virusTotal = url => `<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">VirusTotal</a>`;

/**
 * @param {string[]} headings - Plain text
 * @param {html[][]} rows
 * @returns {html}
 */
export function table(headings, rows) {
    const head = headings.length ? `<thead><tr>${headings.map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead>` : "";
    return `<div class="soc-scroll"><table>${head}<tbody>${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
}

/**
 * @param {html[]} parts
 * @returns {html}
 */
export const report = parts => `<div class="soc-report">${parts.filter(Boolean).join("")}</div>`;
