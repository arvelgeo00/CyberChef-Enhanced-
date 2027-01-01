/**
 * Recipes for common SOC alerts, listed in the "Load recipe" dialog.
 *
 * @license Apache-2.0
 */

export const SOC_RECIPES = [
    {
        name: "Phishing email: links, domain age and reputation",
        recipe: "Triage_Email_and_Links(true,true,false,25,'')"
    },
    {
        name: "Phishing email: links only, nothing sent out",
        recipe: "Triage_Email_and_Links(false,false,false,25,'')"
    },
    {
        name: "Email headers: route, SPF, DKIM and DMARC",
        recipe: "Analyse_Email_Headers()"
    },
    {
        name: "Safe Links to clean, defanged text",
        recipe: "Unwrap_Protected_Links()\nDefang_URL(true,true,true,'Valid domains and full URLs')"
    },
    {
        name: "Suspicious PowerShell command",
        recipe: "Deobfuscate_PowerShell(true)"
    },
    {
        name: "Suspicious PowerShell command: list its links, defanged",
        recipe: "Deobfuscate_PowerShell(false)\nTriage_Email_and_Links(false,false,false,25,'')"
    },
    {
        name: "Unknown text: guess how it was hidden",
        recipe: "Guess_Obfuscated_Text('')"
    }
];
