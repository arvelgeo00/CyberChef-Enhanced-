/**
 * @license Apache-2.0
 */

import Operation from "../Operation.mjs";
import { unwrapLinksInText } from "../lib/SOC.mjs";

/**
 * Unwrap Protected Links operation
 */
class UnwrapProtectedLinks extends Operation {

    /**
     * UnwrapProtectedLinks constructor
     */
    constructor() {
        super();

        this.name = "Unwrap Protected Links";
        // The Default module also works when the page is opened from disk, without a web server
        this.module = "Default";
        this.description = "Replaces links that an email security service has rewritten with the original links, and leaves the rest of the text as it was.<br><br>Supports Microsoft Safe Links (Outlook and Teams), Proofpoint URL Defense v1 to v3, Barracuda, Cisco, Trend Micro, Trellix and Sophos, as well as Google, Facebook and LinkedIn redirects. Links that are wrapped more than once are fully unwrapped.<br><br>Everything happens in your browser. Mimecast links cannot be decoded this way, because they hold only an identifier.";
        this.infoURL = "https://learn.microsoft.com/defender-office-365/safe-links-about";
        this.inputType = "string";
        this.outputType = "string";
        this.args = [];
    }

    /**
     * @param {string} input
     * @param {Object[]} args
     * @returns {string}
     */
    run(input, args) {
        return unwrapLinksInText(input);
    }

}

export default UnwrapProtectedLinks;
