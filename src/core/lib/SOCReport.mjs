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
 * @param {string} title
 * @param {html} body
 * @returns {html}
 */
export const panel = (title, body) => `<section class="soc-panel"><h2>${esc(title)}</h2>${body}</section>`;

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
