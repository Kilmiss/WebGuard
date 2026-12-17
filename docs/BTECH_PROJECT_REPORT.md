# B.Tech Final-Year Cybersecurity Project Report

**Title**: WEBGUARD: An AI-Assisted Zero Trust Web Security and Privacy Protection Framework with Browser Extension-Based Real-Time Threat Detection

## Chapter 1: Abstract & Introduction
Modern web users face escalating threats from lookalike phishing domains, compromised third-party JavaScript supply chains, deceptive permission prompts, and malicious file downloads. Traditional security tools either evaluate URLs in isolation or declare a website trustworthy solely because it holds a valid HTTPS certificate. WEBGUARD addresses this gap through a Zero Trust web security architecture combining a full-stack analysis platform with a Chrome Manifest V3 / Firefox browser extension.

## Chapter 2: Problem Statement & Objectives
1. Verify website authenticity beyond basic HTTPS padlocks using DNS, RDAP registration age, redirect chains, homograph/typosquatting analysis, and threat intelligence feeds.
2. Perform live SSL/TLS handshake verification while educating users on the distinction between encryption validity and domain trustworthiness.
3. Monitor third-party scripts, trackers, and outdated libraries using Software Composition Analysis (SCA) and CycloneDX SBOM generation.
4. Enforce least-privilege, temporary, and auto-expiring website permissions.
5. Inspect downloaded file metadata, magic bytes, and SHA-256 hashes statically without execution.
6. Provide explainable AI threat summaries grounded strictly in deterministic evidence.

## Chapter 3: Module Breakdown, Technology, Threats, Limitations & Testing
| Module | Technology | Threats Detected | Known Limitations | Testing Method |
|---|---|---|---|---|
| Module A: URL Auth | Node DNS, Fetch, Levenshtein, RDAP, URLhaus/GSB | Typosquatting, Punycode homographs, open redirects, IP URLs | Some ccTLD RDAP servers omit registration dates; external feeds require API keys | Controlled phishing/homograph test cases |
| Module B: SSL/TLS | Node `tls.connect` | Expired/self-signed certs, hostname mismatch, TLS < 1.2, weak ciphers | OCSP stapling/CRL revocation depends on network & CA endpoints | Expired/self-signed TLS host tests |
| Module C: Dependency SCA | HTML parser, CVE rules, CycloneDX 1.5 | Vulnerable libraries (jQuery/Lodash/Handlebars), mixed content, trackers | Client-side dynamically injected scripts require live browser extension DOM observation | Synthetic vulnerable HTML fixtures |
| Module D: Permissions | Express DB + Extension `chrome.alarms` | Unexpected camera/mic/location/clipboard access | Browser extensions cannot override native OS or browser-restricted permissions | Expiry timer & unexpected request tests |
| Module E/F: Extension | Chrome MV3 & Firefox WebExtensions | Cross-origin password forms, risky `.exe`/double-extension downloads | Manifest V3 service workers cannot inspect cross-origin iframe internals | Unpacked extension verification |
| Adv A: AI Intelligence | `@google/genai` (`gemini-4-hydrogen`) | Complex social-engineering cues summarized in plain English | Dependent on server `GEMINI_API_KEY`; deterministic checks remain primary | Structured JSON schema validation |

## Chapter 4: Testing & Measurable Validation
Automated tests (`tests/security.test.ts`) verify SSRF blocking of private IPv4/metadata ranges, CVE/tracker/phishing detection accuracy, static double-extension PE header detection, and `scrypt` password verification. Live scanning measures end-to-end latency (`latency_ms`) and explicitly flags unavailable external feeds rather than fabricating safe results.

## Chapter 5: Conclusion & Future Roadmap
WEBGUARD demonstrates an end-to-end Zero Trust protection workflow suitable for academic evaluation and extensible toward production deployment with independent OWASP ASVS security audits, Redis distributed caching, and formal CERT-In / STQC evaluation.
