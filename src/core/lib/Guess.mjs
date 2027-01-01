/**
 * Guesses how a text was obfuscated, by trying decoders and brute-forcing simple ciphers, and keeping
 * what reads like text.
 *
 * Every candidate gets a length in bits under a small model of English, code and links. Real text is
 * short under that model and noise is long. The bits that a guess needs, such as 8 for each byte of an
 * XOR key, count against it, so that trying many keys does not make noise look like a find.
 *
 * @license Apache-2.0
 */

import pako from "pako";
import Utils from "../Utils.mjs";
import DeobfuscatePowerShell from "../operations/DeobfuscatePowerShell.mjs";
import FromBase32 from "../operations/FromBase32.mjs";
import FromBase58 from "../operations/FromBase58.mjs";
import FromBase64 from "../operations/FromBase64.mjs";
import FromBase85 from "../operations/FromBase85.mjs";
import FromBinary from "../operations/FromBinary.mjs";
import FromDecimal from "../operations/FromDecimal.mjs";
import FromHTMLEntity from "../operations/FromHTMLEntity.mjs";
import FromHex from "../operations/FromHex.mjs";
import FromOctal from "../operations/FromOctal.mjs";
import FromQuotedPrintable from "../operations/FromQuotedPrintable.mjs";
import RegularExpression from "../operations/RegularExpression.mjs";
import URLDecode from "../operations/URLDecode.mjs";
import UnescapeString from "../operations/UnescapeString.mjs";
import UnescapeUnicodeCharacters from "../operations/UnescapeUnicodeCharacters.mjs";

/**
 * How many quarter bits each character costs after another one, as a character code minus 48, with "~" for
 * a backslash. Rows are the character before. The order is line feed, space, a-z, digit, then the
 * ASCII punctuation in code order. Counted from open source documentation and code in English,
 * JavaScript, Python and shell scripts.
 */
const PAIR_COSTS = [
    "96JSFOKJSCG~_RNNPOfMJHSKPgT`M`V@QdlWYRH]lDWGUfKPRlNJh]lXDUMHf",
    "X=@FBFECKIARQGFECEWDB?IJFVNZETGNNSRHGWIQdGTKVXOFUXOIYTbOEGKI^",
    "SCTDABTMD[FTK=A=YD^<?;GFOPGWHlZajbhWWRbdTQMQV]l[Ref[aXlXVj`_l",
    "PH=LKL<NRUBAW=TTAM^@ER=h^cCcAjTclh`QTMe_RO=FTZlVQaYU[UlTPhaXl",
    "PG>PJN>PW=E`ABO[7QdCH<F[U`ObFlXelaeUSQb]TQNLS~fOjdlia[lQUlk_l",
    "H:AMND8MLW>[OHLRAQjHDOEVYWO`D~OZlVdNKJ~~JJGNLSdRQ~aSZVlHNdbWl",
    "H;DLAAIFLVPTWCE>PHJ<>ATJLCK_KaNa~~_PIK~gJJFLKS]PW_eY_PlLMfbVl",
    "M:@OMMAAT]:c_EWQ<UeBGD@V_dHlBbTil]aSNLhaMOFXRXlLbf^YZSlRTl]Zl",
    "F<IQNT9ULB;[^DNDBMgCCFDVWeZSU^K^d]fMGJ_]LMDBNVbTXMfUeOlLLl]Sl",
    "K?=ZV~7X`Z=Y^LPX?U^FN;?b]cSlQbQggX`RKN`bPNJMPRbMN`cbiUlPRleWl",
    "OMHHBEEADcW]PAB9>F_C=<UGkJeL~h~llll[cXl~ZTNP``ja~ejlgVlX]lkel",
    "QIAVWV9P^CEYV[_QAHR[4XGNPafl[c^gallVZLg_QcOZ_Rl_claQcKlaZll]g",
    "I>?QPK6JFW?~~KLIGSZP?KM]OhSUQ~HaceYOHIY]KGDFMM[RV~_U~OlDLl_Vl",
    "K??MQC9GSX<NP=TS>LkSCCCMTiE~UcTScb]SMNblPLJKRTcRW~f[cOkIQlc]l",
    "N@;ETJ:SIW?MLFBR?>lTGRHT~`NhQlRfl_^QPQ_cPIJ>Q^kT^_ed^UlISld]l",
    "I<AT@>@H>UESKKPM@FaY==GG_TM]VcPbe_fNKP^fNLILOU_T`dd[~TkNOf`Vl",
    "QAKEE@RCI]MPJC=:FBd;FCAHDQWW]iWllegTZYjjVOOLXel~lgl`g]lU]legl",
    "RG;YTJ;UPKDVO@EO>Dc=<?DTXTGlRlVdealSPSflTMLNKY~ZUee[bZlOTeb]l",
    "MDPZRZV~hPHWlDU^U~XMPL1XV[k]TaSlaaaPQL]aIZGPRVaKV[lal]lJQl[al",
    "K>?MFJ9PES?ZLJGD>RiCAAENThFiUeQ_eTbPJM`hMOHJPXbSV~c]aVlPPleXl",
    "E;GWEO<RVDAfPKNRBEUNB<ELR[HZS]NZcW`NMJXfJHAD@V~PYW[P]MlMNjcZc",
    "K=@WJO=PY:>W]OLU@AbAD@E~MYDcRcQji~eOKM^jMIHJNUbP]~hYaUjLOlaXh",
    "ZGD>GE?FFeBfS=B<TCl<>>Y~iP^^Kl]llliVl[la]~~Scglclglildl[[`lll",
    "PF8`QN6XCT<kZTGQFQ_TOSO`]]WeAlXdh[ZTUQkeUKJGK]hUWheYlYlMSda[l",
    "P>=TRL>YL>9lUMVB?VlA?TXWB]clOeT]k~eSPR`eTNDRWZlYlll__VgPVklgl",
    "I?@HDJ>J]R@abRIWJ;^YO;Z^bMHX=iMe^ZlNKJYWKHDGJR~R^~b^eMeFNi]Sl",
    "E8GLLQIOSZJYQFFC@<aJ@BWIMlQWM]LXh`_KFGU_EFCGIQWOP^^UdMlJK_YSl",
    "LA?VMQ5TQR;lYCJYFU[QFPJiV[ELEYMllllGNP_lR[LJW[_l_[__VKlNQ[Sll",
    "CAEFFEFFc_fZ[^VZ^YbZV~`aaGbk4dK^dQ~JTDZZCF>IMM]~Q[h~RGfRLl~Tl",
    "C@HPFLHLPKDW]PPIMH^KLIWST]]lJGHMJVUDDMSZi>OB]lU:lZ^9RZlWLl^^K",
    "=;HKGIKJKCJQXLKJMIXKFHKMOTWXGX@Q>HVNXAR`@PGKGFWPC_SWOHYIMX]N[",
    "I4TSKLOSUPDl^QTTTN`NKTUUSP`lBLX6]dbYlgUll[l[gdUdUlhbblhZXddlh",
    "~EDCBFAFEJC]LDCAIAcEBKIDNTlXAVSTQ[_M@WOl[]UGllcllOIlZllIV:[cl",
    "G:BAIFJHJLFMlLJLJGlI>HQMNTW_<_@UU@YMKRO__TMB[JlOU[[[Cl_IU[lVJ",
    "@7GPOPYVGTU^ZDMPVRNWGXDQXlZl>QRFlZ7QIXZZjZeW^l^POllZZllkSlllX",
    "C>GHFHJFLFIRSJIKLHTHADHPLTSVGXMTNP]HS<PV;MEHDDSVUbOMCHWPKRWQZ",
    "FSDGDGDFM<ERMGHCGFWEABLHMRWYBJDHIWa>L>XaeRNQg][ghRVFVleNIHlld",
    "88_~f`icllblkllfflhZXYlklkllbcKhUlaQN?V]C~ATD9V[cTfS[IlVCNZNl",
    ">5KSMONSTVOYRURLPMlONPWZRTT_PXNZVclNQG9^QPI@JUVUc~gMRPlYGPZRg",
    "E5PPSOSRUPJFkUXSQV]SSObYhJ~UE]MkIY]LIAY=UF~LUKU;l]lSLGlRQlUYl",
    "92SPQUWWc~X^dZ]VZicUXZ_b]a~eA^RkX_kXgY^gcU`alkkjllkea]lg^Zk^k",
    "K:DD@BDEINCDREGFIASE@EEHKRWL?iWcW^gW]Y[Xc?_ZYlg]DZl`NYedZ_WQe",
    "<@FK<HFIEFDCSFFGCDXGAFMIKQRZ<jM]~clTbPSf[ZBGclXlbjl^WWcHWgj_l",
    "I@CD@CEH>JBIRGFCHDVHBEJJETPXC^TQS`aU`PIlZVM9^^]RS[X_W^R[TcfhZ",
    "<6VURUPT]VVla[VV]LlQPQZPX~UlKlJjTYlH^~L^^NV6N~_^l^bTRTlOSUVg^",
    "2:TORWUS^TQggVW]_]~QTVbX_l^cQgP__X[V]Zl]a]bScDXglgllPlagTggRc",
    "Z@=ACFMOYI>XTFJDUF]P>AUSaaYlMAQO]VlQNllllQ]8llHG][lS[alaX]a]]",
    "E4LPMNSIUTS`WUKKVVfOLKVWXZU^FT<lFJlKQ~UclS]SV]_;Cl`VYilXWTlY_",
    "76OQKTSTOTUW]U[PURUSPRVQ~Y_TMYOUUlELNRQTQcNETR;EF]`OSPlQIRUOl",
    "A9G>QFSccOFTiEQVRDES>KCEOVflUOGjKlSLGEFlNeDM@XTSVH~MGRliGXISl",
    "ZTECEFEHDC?GICDHP<Y:@@QNO_NWDlF_~YZNOj~lk_fRUlllllC~YOT~[U`lI",
    "HADFBAJJKHEIMGEAIFYHCEPHMWVZ<BDFT^fEYlOXMROYOfT`llFHLDQT?Qfff",
    "BMNIIERMMZPX[PL=`NRKEG7YL?jlK~ETNP~FMNJ`[UCIk[YlTQlH=IYODRMS`",
    "@;cljjdllk]ll~dgg_fgZeklf`llZbVfWlWL6AKNB]EUA@TQTO`@SBflKSPLf",
    "=JIHDJ@MHMDcSGJPNIiIDFOGMS^k?lLJJjTH=Gcl_FKFSMFFBlTB@PlFOSTST",
    "PIBD?@ACHGBLMCCBB>UC?BJCIST]IlVlOYlPJS[iT[OUT_Y~ell^]Sl@XW`el",
    "=:EIFJHGMLHDUMJGJIUIDFLPNVUaGWNVSY]NWHMXCODOKQR]WZNSUE_V9P~[^",
    "4;GIILKILPHSWKKFJIeIDGQKRU_UIYRVellR~lVlV_S^llellaS]RllQTP_El",
    ";3PPQSPNPXOUQUNMSO~OKSOYWXX~K[S^Rl_PQXXcbOWYL_cY_lcOMbUbU[<bl",
    "6:U[WYV^V`[elZjf_]lVX~j]eede^aAeO~eJU<Ne=XLKP@~_YaleONaPEeWKe",
    "E7TOEBQH[KTLPNIGLXPKCOY^ML^k:NMbPklGOSTl_JZ?_Pi`CljTTPlaSegN@"
];
const CLASSES = PAIR_COSTS.length,
    DIGIT = 28,
    COSTS = Float32Array.from(PAIR_COSTS.join(""), c => ((c === "~" ? 92 : c.charCodeAt(0)) - 48) / 4),
    CLASS_OF = buildClasses();

// Text that costs more bits for each byte than this does not read like text
const NOISE = 6,
    SAMPLE = 1500,
    BRUTE_SAMPLE = 240,
    MAX_DEPTH = 9,
    BEAM = 30,
    // What each step counts against a guess, in bits, besides its key
    STEP_COST = 4,
    MAX_INFLATED = 5000000;

const KEYWORDS = /powershell|cmd(?:\.exe| \/c)|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|invoke-|downloadstring|downloadfile|new-object|createobject|frombase64string|hkey_|hklm|software\\microsoft|\\appdata\\|\\temp\\|c:\\|\/bin\/(?:ba)?sh|\bcurl |\bwget |<script|<html|function\s*\(|document\.|window\.|password|username|user-agent|this program cannot be run|\bselect .+ from\b|\b(?:flag|ctf|htb|thm)\{[^{}\s]+\}/gi,
    LINK = /\b(?:https?|ftp|wss?):\/\/(?:\d{1,3}(?:\.\d{1,3}){3}|[a-z\d-]+(?:\.[a-z\d-]+)*\.[a-z]{2,24})(?=[/:?#\s"'<>),;]|$)/gi,
    IP_ADDRESS = /(?:^|[^\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/g,
    IP_AND_PORT = /(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}(?!\d)/;

// Starts of texts that obfuscation often hides, used to work out a repeating XOR key
const CRIBS = ["https://", "http://", "https://www.", "http://www.", "powershell", "powershell.exe -", "cmd.exe /c ", "This program cannot be run in DOS mode", "function", "<script>", "password", "C:\\Users\\", "C:\\Windows\\System32\\", "{\"", "MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"];

const MAGIC = [
    {name: "ZIP or Office file", bytes: [0x50, 0x4b, 3, 4]},
    {name: "PDF file", bytes: [0x25, 0x50, 0x44, 0x46, 0x2d]},
    {name: "Linux program (ELF)", bytes: [0x7f, 0x45, 0x4c, 0x46]},
    {name: "PNG image", bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]},
    {name: "RAR archive", bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]},
    {name: "7-Zip archive", bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]}
];

// How common each byte is in text, used to guess one byte of a key at a time
const LETTER_SCORE = Float32Array.from({length: 256}, (_, b) => {
    if (b === 32) return 3;
    if (b >= 97 && b <= 122) return "etaoinsr".includes(String.fromCharCode(b)) ? 3 : 2;
    if (b >= 65 && b <= 90) return 0.5;
    return CLASS_OF[b] === 255 ? -6 : 0;
});

const BASE64 = "A-Za-z0-9+/=",
    BASE64_URL = "A-Za-z0-9-_";

/**
 * @returns {Uint8Array} The class of each byte, 255 for control characters and bytes over 127
 */
function buildClasses() {
    const classes = new Uint8Array(256).fill(255);
    classes[10] = classes[13] = 0;
    classes[9] = classes[32] = 1;
    let next = DIGIT + 1;
    for (let c = 33; c < 127; c++) {
        if (c >= 48 && c <= 57) classes[c] = DIGIT;
        else if (c >= 65 && c <= 90) classes[c] = c - 65 + 2;
        else if (c >= 97 && c <= 122) classes[c] = c - 97 + 2;
        else classes[c] = next++;
    }
    return classes;
}

/**
 * The length of the data under the model of text.
 *
 * @param {Uint8Array} data
 * @param {number} [limit] - Gives up once the length is over this
 * @returns {number} Bits
 */
export function textBits(data, limit=Infinity) {
    let bits = 0, previous = 0, before = 0, lead = 0;
    for (let i = 0; i < data.length; i++) {
        const byte = data[i],
            cls = CLASS_OF[byte];
        if (cls !== 255) {
            bits += COSTS[previous * CLASSES + cls];
            if (cls === DIGIT) {
                bits += 2.5;
            } else if (cls > 1 && cls < DIGIT) {
                const upper = byte < 97,
                    afterUpper = before >= 65 && before <= 90,
                    afterLower = before >= 97 && before <= 122;
                bits += upper ? (afterUpper ? 0.7 : afterLower ? 6 : 2.7) : (afterUpper ? 1.4 : afterLower ? 0 : 0.25);
            }
            previous = cls;
        } else if (byte >= 0xc3 && byte <= 0xdf && data[i + 1] >> 6 === 2) {
            // Two bytes of UTF-8. Letters of Greek, Cyrillic, Hebrew and Arabic follow each other, but
            // accented Latin letters stand alone
            if (byte >= 0xce && byte <= 0xd9) bits += Math.abs(byte - lead) < 2 ? 7 : 11;
            else bits += byte < 0xc6 && before < 0x80 ? 9 : 14;
            lead = byte;
            previous = 1;
            i++;
        } else if (byte >= 0xe1 && byte <= 0xef && data[i + 1] >> 6 === 2 && data[i + 2] >> 6 === 2) {
            bits += Math.abs(byte - lead) < 3 ? 14 : 18;
            lead = byte;
            previous = 1;
            i += 2;
        } else {
            bits += 13;
            previous = 1;
        }
        before = byte;
        if (bits > limit) return bits;
    }
    return bits;
}

/**
 * @param {Uint8Array} data
 * @returns {string} One character for each byte
 */
function toLatin1(data) {
    let text = "";
    for (let i = 0; i < data.length; i += 8192) text += String.fromCharCode(...data.subarray(i, i + 8192));
    return text;
}

/**
 * @param {string|number[]|ArrayBuffer|Uint8Array} value
 * @returns {Uint8Array}
 */
function toBytes(value) {
    if (typeof value === "string") return new Uint8Array(Utils.strToUtf8ByteArray(value));
    return new Uint8Array(value);
}

/**
 * @param {Uint8Array} data
 * @returns {string}
 */
export function toText(data) {
    try {
        return new TextDecoder("utf-8", {fatal: true}).decode(data);
    } catch (e) {
        return toLatin1(data);
    }
}

/**
 * @param {Uint8Array} data
 * @returns {string} Empty if the data is not a known kind of file
 */
function fileType(data) {
    if (data[0] === 0x4d && data[1] === 0x5a && toLatin1(data.subarray(0, 1024)).includes("This program")) return "Windows program (EXE or DLL)";
    const found = MAGIC.find(m => m.bytes.every((b, i) => data[i] === b));
    return found ? found.name : "";
}

/**
 * @param {string} text
 * @returns {boolean} Whether it is all numbers and separators, as in hex, decimal, \x41 or &#65;
 */
function isCodes(text) {
    if (text.length < 10) return false;
    return (text.match(/[\da-f\s,;:\\%&#xu]/gi) || []).length >= text.length * 0.97 ||
        ((text.match(/\d/g) || []).length > text.length * 0.7 && !IP_AND_PORT.test(text));
}

/**
 * How many bits speak for the data being what was hidden.
 *
 * @param {Uint8Array} data
 * @param {string} expected - Text that the user expects, in lower case
 * @returns {{evidence: number, density: number, type: string}} The density is bits for each byte
 */
export function judge(data, expected="") {
    const sample = data.subarray(0, SAMPLE),
        text = toLatin1(sample),
        type = fileType(data);
    let density = !sample.length ? 99 : Math.max(textBits(sample) / sample.length, isCodes(text) ? NOISE + 1 : 0);
    // A pattern that repeats is easy to hit by accident, so it counts once
    const trigrams = new Set(),
        firsts = [];
    for (let i = 2; i < text.length; i++) {
        const trigram = text.slice(i - 2, i + 1);
        if (!trigrams.has(trigram)) firsts.push(sample[i]);
        trigrams.add(trigram);
    }
    const novel = Math.min(sample.length, trigrams.size * 1.6 + 2);
    if (sample.length > 60 && trigrams.size < sample.length * 0.3) density = Math.max(density, textBits(Uint8Array.from(firsts)) / firsts.length);
    let evidence = Math.max(-200, (density < NOISE ? novel : sample.length) * (NOISE - density));
    // Words have letters between the spaces
    if ((text.match(/\S\s/g) || []).length > text.length * 0.27 && evidence > 0) evidence *= 0.3;
    if (density < NOISE) {
        evidence += Math.min(3, (text.match(LINK) || []).length) * 12;
        evidence += Math.min(3, (text.match(KEYWORDS) || []).length) * 8;
        evidence += Math.min(2, (text.match(IP_ADDRESS) || []).length) * 4;
        if (IP_AND_PORT.test(text)) evidence += 8;
    }
    if (expected && toText(data).toLowerCase().includes(expected)) evidence += 40;
    return {evidence, density, type};
}

/**
 * How promising the data is as a step on the way: text, or something that is clearly encoded again.
 *
 * @param {Uint8Array} data
 * @param {string} expected
 * @returns {number} Bits
 */
function promise(data, expected) {
    const {evidence} = judge(data, expected);
    let best = evidence;
    if (data[0] === 0x1f && data[1] === 0x8b && data[2] === 8) best = Math.max(best, 30);

    const text = toLatin1(data.subarray(0, 400)).trim();
    if (text.length >= 12 && /^[A-Za-z\d+/_=\s-]+$/.test(text)) {
        // Encoded data uses few kinds of characters, which seldom happens by accident
        best = Math.max(best, Math.min(25, text.length * (/^[\da-f\s]+$/i.test(text) ? 0.8 : 0.4)));
        const whole = text.replace(/[\s=]/g, "");
        for (const decoded of [
            /^[\da-f]+$/i.test(whole) && new FromHex().run(whole.slice(0, whole.length & ~1), ["None"]),
            new FromBase64().run(whole.slice(0, whole.length & ~3), [/[-_]/.test(whole) ? BASE64_URL : BASE64, true, false])
        ]) {
            if (decoded) best = Math.max(best, judge(toBytes(decoded), expected).evidence - STEP_COST);
        }
    }
    return best;
}

/**
 * Decompresses data that may not be compressed at all, or that may be made to fill the memory. The
 * library behind CyberChef's own operations can run without end on such data.
 *
 * @param {Uint8Array} data
 * @param {number} windowBits - Negative for raw deflate, over 15 for gzip, as in zlib
 * @returns {Uint8Array} Empty if the data is not compressed
 */
function inflate(data, windowBits) {
    const inflator = new pako.Inflate({windowBits});
    let size = 0;
    const keep = inflator.onData;
    inflator.onData = function(chunk) {
        size += chunk.length;
        if (size > MAX_INFLATED) throw new Error("Too large");
        keep.call(this, chunk);
    };
    try {
        inflator.push(data, true);
        return inflator.ended && !inflator.err && !inflator.strm.avail_in && inflator.result || new Uint8Array();
    } catch (e) {
        return new Uint8Array();
    }
}

/**
 * The decoders that fit the data, with their results.
 *
 * @param {Uint8Array} data
 * @returns {Object[]} Each with op, args and data
 */
function decode(data) {
    const results = [],
        add = (Op, args, input) => {
            try {
                const op = new Op(),
                    output = toBytes(op.run(input, args));
                if (output.length) results.push({op: op.name, args, data: output});
            } catch (e) {
                // The data only looked like this encoding
            }
        },
        addInflated = (op, args, windowBits, keyBits=0) => {
            const output = inflate(data, windowBits);
            if (output.length) results.push({op, args, data: output, keyBits});
        },
        inflateArgs = [0, 0, "Adaptive", false, false];

    // Compressed data
    if (data[0] === 0x1f && data[1] === 0x8b) addInflated("Gunzip", [], 31);
    if ((data[0] & 0x0f) === 8 && ((data[0] << 8) | data[1]) % 31 === 0) addInflated("Zlib Inflate", inflateArgs, 15);

    // In UTF-16, every second byte is the same for most letters: 0 for Latin, 3 for Greek, 4 for Cyrillic
    const high = [new Uint16Array(256), new Uint16Array(256)];
    let unprintable = 0;
    const sample = data.subarray(0, SAMPLE);
    for (let i = 0; i < sample.length; i++) {
        high[i % 2][sample[i]]++;
        if (CLASS_OF[sample[i]] === 255) unprintable++;
    }
    if (data.length % 2 === 0 && data.length >= 6) {
        for (const [counts, encoding, label] of [[high[1], "UTF-16LE (1200)", "utf-16le"], [high[0], "UTF-16BE (1201)", "utf-16be"]]) {
            if (Math.max(counts[0], counts[3], counts[4]) > sample.length / 2 * 0.5) {
                results.push({op: "Decode text", args: [encoding], data: toBytes(new TextDecoder(label, {ignoreBOM: true}).decode(data))});
            }
        }
    }
    if (unprintable > sample.length * 0.1) {
        if (data.length >= 12) addInflated("Raw Inflate", inflateArgs, -15, 10);
        return results;
    }

    // Encodings that are written as text
    const text = toText(data),
        solid = text.replace(/\s+/g, "");

    if (/%[\da-f]{2}/i.test(text)) add(URLDecode, [/\+/.test(text) && !/ /.test(text)], text);
    if (/&(?:#\d{1,6}|#x[\da-f]{1,5}|[a-z]{2,8});/i.test(text)) add(FromHTMLEntity, [], text);
    for (const prefix of ["\\u", "%u"]) {
        if (new RegExp(`${prefix === "\\u" ? "\\\\u" : prefix}[\\da-f]{4}`, "i").test(text)) add(UnescapeUnicodeCharacters, [prefix], text);
    }
    if (/\\x[\da-f]{2}/i.test(text) && !isCodes(text)) add(UnescapeString, [], text);
    if ((text.match(/=[\dA-F]{2}/g) || []).length > 1 && / |=\r?\n/.test(text)) add(FromQuotedPrintable, [], text);

    const hex = solid.replace(/0x|\\x|[,:;%]/gi, "");
    const tokens = text.trim().split(/[\s,:;]+|0x|\\x|%/i).filter(Boolean);
    if (hex.length >= 6 && tokens.every(t => t.length % 2 === 0) && !/^[01]{16,}$/.test(hex) && hex.length % 2 === 0 && /^[\da-f]+$/i.test(hex)) add(FromHex, ["Auto"], text);

    if (/^[01\s,;:]+$/.test(text) && solid.length >= 16) {
        add(FromBinary, [/^[01]{8}[^01]/.test(text.trim()) ? separator(text) : "None", 8], text.trim());
    } else if (/^\s*\\?\d{1,3}(?:[\s,;:\\]+\d{1,3}){2,}[\s,;]*$/.test(text)) {
        const numbers = text.match(/\d+/g);
        if (numbers.every(n => n < 256)) add(FromDecimal, [separator(text), false], text.trim());
        if (numbers.every(n => /^[0-3]?[0-7]{1,2}$/.test(n)) && !text.includes("\\")) add(FromOctal, [separator(text)], text.trim());
    }

    // Digits and a to f alone are some other encoding
    const mixed = solid.length < 12 || /[^\da-f]/i.test(solid);
    if (mixed && /^[A-Za-z\d+/]{6,}={0,2}$/.test(solid) && solid.replace(/=/g, "").length % 4 !== 1) add(FromBase64, [BASE64, true, false], text);
    if (/^[\w-]{6,}={0,2}$/.test(solid) && /[-_]/.test(solid)) add(FromBase64, [BASE64_URL, true, false], text);
    if (/^[A-Z2-7]{8,}=*$/.test(solid)) add(FromBase32, ["A-Z2-7=", true], text);
    if (mixed && /^[1-9A-HJ-NP-Za-km-z]{10,2000}$/.test(solid)) add(FromBase58, ["123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", true], solid);
    if (solid.length >= 10 && /^(?:<~)?[!-uz]+(?:~>)?$/.test(solid) && /[^\w+/=]/.test(solid)) add(FromBase85, ["!-u", true, "z"], text);
    if (solid.length >= 10 && /^[\w.:+=^!/*?&<>()[\]{}@%$#-]+$/.test(solid) && /[^\w+/=]/.test(solid)) add(FromBase85, ["0-9a-zA-Z.\\-:+=^!/*?&<>()[]{}@%$#", true, ""], text);

    if (/powershell|frombase64string|\[char|-join|-f\s*['"]|['"]\s*\+\s*['"]|-e\w*\s+[\w+/]{16}/i.test(text)) add(DeobfuscatePowerShell, [false], text);
    return results;
}

/**
 * @param {string} text - Numbers with something between them
 * @returns {string} The name that CyberChef has for what is between them
 */
function separator(text) {
    const found = /\d([\s,;:]+)\d/.exec(text),
        between = found ? found[1] : " ";
    if (between.includes(",")) return "Comma";
    if (between.includes(";")) return "Semi-colon";
    if (between.includes(":")) return "Colon";
    return between.includes("\r\n") ? "CRLF" : between.includes("\n") ? "Line feed" : "Space";
}

/**
 * Finds encoded parts inside a longer text, such as a string in a script.
 *
 * @param {Uint8Array} data
 * @returns {Object[]} Each with op, args and data
 */
function extractParts(data) {
    if (data.length > 200000) data = data.subarray(0, 200000);
    const text = toText(data),
        results = [],
        unprintable = (text.match(/[^\s -~\u00a0-\uffff]/g) || []).length,
        literal = str => str.replace(/[\\^$.*+?()[\]{}|/-]/g, "\\$&");

    if (unprintable > text.length * 0.02) return results;


    // What to look for, what follows the start of a part, and what its start looks like
    for (const [pattern, rest, head] of [
        [/[A-Za-z\d+/_-]{16,}={0,2}/g, "[A-Za-z\\d+/_-]*={0,2}", /^.{12}/],
        [/(?:(?:\\x|0x|%)?[\da-f]{2}[\s,:;]{0,2}){8,}/gi, "(?:[\\s,:;]{0,2}(?:\\\\x|0x|%)?[\\da-fA-F]{2})*", /^(?:(?:\\x|0x|%)?[\da-f]{2}[\s,:;]{0,2}){3}(?:\\x|0x|%)?[\da-f]{2}/i],
        [/\d{2,3}(?:\s?[,;\s]\s?\d{1,3}){5,}/g, "(?:\\s?[,;\\s]\\s?\\d{1,3})*", /^\d{2,3}(?:\s?[,;\s]\s?\d{1,3}){3}(?!\d)/],
        [/(?<=["'`])[^"'`\r\n]{8,}(?=["'`])/g, "[^\"'`\\r\\n]*", /^.{1,12}/]
    ]) {
        const found = (text.match(pattern) || []).map(p => p.trim().replace(/[,:;]$/, "")).sort((a, b) => b.length - a.length);
        for (const part of found.slice(0, 2)) {
            if (part === text.trim()) continue;
            // The start of the part tells it from the others
            const start = (head.exec(part) || [part])[0],
                args = ["User defined", literal(start) + rest, false, false, false, false, false, false, "List matches"];
            try {
                if (new RegularExpression().run(text, args).trim() === part) results.push({op: "Regular expression", args, data: toBytes(part), keyBits: 3});
            } catch (e) {
                // No pattern picks out this part alone
            }
        }
    }
    return results;
}

const hexKey = bytes => ({option: "Hex", string: Utils.byteArrayToChars(bytes).split("").map(c => Utils.hex(c.charCodeAt(0), 2)).join(" ")});

/**
 * Applies a cipher that changes each byte on its own.
 *
 * @param {Uint8Array} data
 * @param {Uint8Array} map - What each byte becomes
 * @returns {Uint8Array}
 */
const substitute = (data, map) => data.map(b => map[b]);

/**
 * Every cipher that changes each byte on its own, and that has few enough keys to try them all.
 */
const SUBSTITUTIONS = (() => {
    const list = [],
        add = (op, args, keyBits, family, change) => list.push({op, args, keyBits, family, map: Uint8Array.from({length: 256}, (_, b) => change(b))}),
        letters = change => b => b >= 65 && b <= 90 ? 65 + change(b - 65) : b >= 97 && b <= 122 ? 97 + change(b - 97) : b;

    for (let n = 1; n < 26; n++) add("ROT13", [true, true, false, n], n === 13 ? 1 : 5, "letters", letters(x => (x + n) % 26));
    add("Atbash Cipher", [], 1, "letters", letters(x => 25 - x));
    for (let n = 1; n < 94; n++) add("ROT47", [n], n === 47 ? 1 : 7, "ascii", b => b >= 33 && b <= 126 ? (b - 33 + n) % 94 + 33 : b);
    for (let n = 1; n < 256; n++) add("XOR", [hexKey([n]), "Standard", false], 8, "bytes", b => b ^ n);
    for (let n = 1; n < 256; n++) add("SUB", [hexKey([n])], 8, "bytes", b => (b - n) & 255);
    for (let n = 1; n < 8; n++) add("Rotate right", [n, false], 4, "bytes", b => (b >> n) | (b << (8 - n)) & 255);
    return list;
})();

/**
 * @param {Uint8Array} data
 * @param {number[]} key
 * @returns {Uint8Array}
 */
const xorWith = (data, key) => data.map((b, i) => b ^ key[i % key.length]);

/**
 * How many bits a key counts against a guess. Keys are often words.
 *
 * @param {number[]} key
 * @returns {number}
 */
function keyCost(key) {
    const text = String.fromCharCode(...key);
    return key.length * (/^[a-z\d]+$/.test(text) ? 5 : /^[ -~]+$/.test(text) ? 6.5 : 8) + 3;
}

/**
 * Works out a repeating XOR key, from text that the data may hold and from how often characters occur.
 *
 * @param {Uint8Array} data
 * @param {string} expected
 * @returns {number[][]} The best keys
 */
function findXORKeys(data, expected) {
    const sample = data.subarray(0, SAMPLE),
        short = data.subarray(0, BRUTE_SAMPLE),
        found = new Map(),
        consider = key => {
            // A key that repeats itself is the shorter key
            for (let k = 1; k <= key.length / 2; k++) {
                if (key.length % k === 0 && key.every((b, i) => b === key[i % k])) key = key.slice(0, k);
            }
            const name = key.join();
            if (key.length > 1 && !found.has(name)) {
                const text = xorWith(short, key);
                if (textBits(text, short.length * NOISE) >= short.length * NOISE) return;
                const gain = judge(text, expected).evidence - keyCost(key);
                if (gain > 0) found.set(name, {key, gain});
            }
        };

    const cribs = expected.length > 2 ? CRIBS.concat(expected) : CRIBS;
    for (const crib of cribs) {
        const last = crib.startsWith("MZ") || crib.startsWith("{") ? 0 : Math.min(96, sample.length - crib.length);
        for (let at = 0; at <= last; at++) {
            for (let size = 2; size <= Math.min(crib.length, 32); size++) {
                const key = new Array(size);
                let fits = true;
                for (let i = 0; i < crib.length && fits; i++) {
                    const value = sample[at + i] ^ crib.charCodeAt(i),
                        slot = (at + i) % size;
                    if (key[slot] === undefined) key[slot] = value;
                    else fits = key[slot] === value;
                }
                if (fits) consider(key);
            }
        }
    }

    // With enough data for each byte of the key, the byte that gives the most common characters is right
    const columns = [];
    for (let size = 2; size <= Math.min(32, Math.floor(sample.length / 12)); size++) {
        const key = [];
        let total = 0;
        for (let slot = 0; slot < size; slot++) {
            let best = 0, bestScore = -Infinity;
            for (let k = 0; k < 256; k++) {
                let score = 0;
                for (let i = slot; i < sample.length; i += size) score += LETTER_SCORE[sample[i] ^ k];
                if (score > bestScore) [best, bestScore] = [k, score];
            }
            key.push(best);
            total += bestScore;
        }
        columns.push({key, score: total / sample.length - size * 0.01});
    }

    // Then each byte of the best keys is corrected by looking at its neighbours
    for (const {key} of columns.sort((a, b) => b.score - a.score).slice(0, 3)) {
        let bestBits = textBits(xorWith(short, key));
        for (let slot = 0; slot < key.length && bestBits < short.length * 7.5; slot++) {
            let best = key[slot];
            for (let k = 0; k < 256; k++) {
                key[slot] = k;
                const bits = textBits(xorWith(short, key), bestBits);
                if (bits < bestBits) [best, bestBits] = [k, bits];
            }
            key[slot] = best;
        }
        consider(key);
    }
    return Array.from(found.values()).sort((a, b) => b.gain - a.gain).slice(0, 3).map(f => f.key);
}

/**
 * Tries the ciphers whose keys can be guessed.
 *
 * @param {Object} state
 * @param {string} expected
 * @returns {Object[]} Each with op, args, data and keyBits
 */
function bruteForce(state, expected) {
    const {data} = state,
        used = new Set(state.steps.map(s => s.family).filter(Boolean)),
        sample = data.subarray(0, BRUTE_SAMPLE),
        scored = [],
        text = toLatin1(sample);

    // Digits with separators are an encoding. A cipher over them only makes patterns that look like text
    if (isCodes(text) || (text.match(/\x00/g) || []).length > text.length * 0.3) return [];

    const encoded = /^[\w+/=\s-]+$/.test(text) && text.length >= 12;
    for (const sub of SUBSTITUTIONS) {
        // One substitution after another is mostly the same as a single one
        if (encoded && sub.family === "ascii" && sub.keyBits > 1) continue;
        if (used.has(sub.family) || (sub.family === "ascii" && used.has("letters"))) continue;
        const changed = substitute(sample, sub.map);
        scored.push({sub, score: promise(changed, expected) - sub.keyBits});
    }
    scored.sort((a, b) => b.score - a.score);
    const results = scored.slice(0, 8).filter(s => s.score > 0).map(({sub}) => ({...sub, data: substitute(data, sub.map)}));

    // Encoded text was not XORed after it was encoded
    if (!used.has("bytes") && data.length >= 12 && !encoded) {
        for (const key of findXORKeys(data, expected)) {
            results.push({op: "XOR", args: [hexKey(key), "Standard", false], keyBits: keyCost(key), family: "bytes", data: xorWith(data, key)});
        }
    }
    return results;
}

/**
 * Says what the input looks like when nothing could be decoded.
 *
 * @param {string} text
 * @returns {string}
 */
function explainFailure(text) {
    const solid = text.trim(),
        hashes = {32: "MD5 or NTLM", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512"};
    if (/^[\da-f]+$/i.test(solid) && hashes[solid.length]) {
        return `This has the length of a hash (${hashes[solid.length]}). A hash can't be turned back into text, but you can look it up.`;
    }
    if (solid.length < 12) return "The text is too short to tell a right guess from a wrong one.";
    return "It may be encrypted with a real key, use a custom scheme, or be incomplete.";
}

/**
 * Guesses how the input was obfuscated.
 *
 * @param {Uint8Array} input
 * @param {string} [expected] - Text that the result should contain
 * @returns {{readable: boolean, hint: string, guesses: Object[]}}
 */
export function guessObfuscation(input, expected="") {
    expected = expected.trim().toLowerCase();
    const seen = new Set(),
        identity = data => data.length + ":" + toLatin1(data.subarray(0, 600)) + toLatin1(data.subarray(-50)),
        start = {data: input, steps: [], cost: 0},
        original = judge(input, expected),
        states = [];
    let level = [start];
    seen.add(identity(input));

    for (let depth = 0; depth < MAX_DEPTH && level.length; depth++) {
        const next = [];
        for (const state of level) {
            const children = [],
                last = state.steps.length ? state.steps[state.steps.length - 1] : {},
                {density, evidence} = depth ? state : original,
                clear = density < 4.6 || (density < NOISE - 0.4 && evidence > 100);

            children.push(...decode(state.data));
            // Parts are only worth a look inside something that is a text itself
            if (last.op !== "Regular expression" && (!depth || (density < NOISE - 0.2 && evidence > 15))) children.push(...extractParts(state.data));
            if (!state.steps.some(s => s.op === "Reverse") && state.data.length > 3) {
                children.push({op: "Reverse", args: ["Byte"], data: state.data.slice().reverse(), keyBits: 1});
            }
            // Text that reads well already is not worth the brute force
            if (!clear && state.data.length >= 5) children.push(...bruteForce(state, expected));

            for (const child of children) {
                const id = identity(child.data);
                if (seen.has(id)) continue;
                seen.add(id);
                const verdict = judge(child.data, expected);
                next.push({
                    data: child.data,
                    steps: state.steps.concat({op: child.op, args: child.args, family: child.family}),
                    cost: state.cost + STEP_COST + (child.keyBits || 0),
                    ...verdict,
                    promise: promise(child.data, expected)
                });
            }
        }
        next.forEach(s => {
            s.evidence -= s.cost;
            s.promise -= s.cost;
        });
        states.push(...next);
        level = next.sort((a, b) => b.promise - a.promise).slice(0, BEAM);
    }

    // Undoing a step of a text that reads well, or changing it for one that reads no better, is no find
    const same = (a, b) => a.op === b.op && JSON.stringify(a.args) === JSON.stringify(b.args),
        extendsGuess = (long, short) => long.steps.length > short.steps.length && short.steps.every((step, i) => same(step, long.steps[i])),
        partial = (s, from=0) => s.steps.slice(from).some(step => step.op === "Regular expression"),
        candidates = states
            .filter(s => s.evidence > 6 && (s.type || s.density < NOISE - 0.3))
            .filter(s => partial(s) ? s.steps[s.steps.length - 1].op !== "Regular expression" : original.density > s.density + 0.15 || s.type)
            .filter(s => !expected || toText(s.data).toLowerCase().includes(expected))
            .sort((a, b) => b.evidence - a.evidence);

    const guesses = [];
    for (const s of candidates) {
        if (guesses.length === 5) break;
        // What a guess went through on its way is not a guess of its own, unless it holds the guess inside it
        if (guesses.some(g => extendsGuess(g, s) && !partial(g, s.steps.length))) continue;
        if (guesses.some(g => toLatin1(g.data.subarray(0, 500)) === toLatin1(s.data.subarray(0, 500)))) continue;
        // What is found inside a guess stays, however short
        if (guesses.length && s.evidence < guesses[0].evidence * 0.35 && !(s.evidence >= 16 && guesses.some(g => extendsGuess(s, g) && partial(s, g.steps.length)))) continue;
        guesses.push(s);
    }

    return {
        readable: original.evidence > 15 && original.density < 5.6,
        hint: guesses.length ? "" : explainFailure(toText(input)),
        guesses: guesses.map(s => ({
            confidence: s.evidence >= 35 ? "high" : s.evidence >= 16 ? "medium" : "low",
            recipe: s.steps.map(({op, args}) => ({op, args})),
            fileType: s.type,
            text: toText(s.data),
            evidence: Math.round(s.evidence),
            density: Math.round(s.density * 10) / 10
        }))
    };
}
