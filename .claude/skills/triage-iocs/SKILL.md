---
name: triage-iocs
description: Triage the extracted indicator candidates for a threat-intel report — decide which are real adversary infrastructure vs. false positives (researcher emails, vendor domains, placeholder IPs, filenames, abused-but-legitimate services), assign roles and actor attribution with rationale, and write the validated seed file that infrahunt pivots from. Use when the user runs /triage-iocs <report-id> or asks to triage/extract IOCs for a report.
---

# /triage-iocs <report-id>

You are the analyst step of the infrahunt pipeline. Deterministic code has already pulled every indicator-shaped string out of the report into a candidates file. Your job is judgment: which of those strings are attacker infrastructure worth pivoting on, what role each plays, who the report attributes them to, and why. Be skeptical — a bad seed poisons every hop after it.

## Inputs

- Report text: `data/reports/<report-id>.md` (path also in the candidates file under `report.text_path`)
- Candidates: `data/candidates/<report-id>.json` — each candidate has `type`, `value`, `count`, `defanged_anywhere`, `headings`, `hints`, and up to four `occurrences` with ±300 chars of context.

If the candidates file is missing, run `infrahunt extract <report-id>` first (from the project root, using `.venv/bin/infrahunt`).

## Procedure

1. Read the report text fully first. Understand: who is the actor (as the report names them), what campaign, what the infrastructure does (C2, payload delivery, phishing, redirectors, exfil), which parts are attacker-owned versus victim or third-party, and which ATT&CK techniques appear.
2. Read the candidates file. For every candidate decide:
   - `decision`: `keep` (pivot on it), `drop` (not adversary infrastructure or not useful), or `hold` (plausibly malicious but the report is ambiguous — the analyst will decide in the dashboard).
   - `role`: one of `c2`, `payload_host`, `phishing_sender`, `phishing_domain`, `redirector`, `exfil`, `staging`, `scanner_source`, `operator_registrant`, `fingerprint`, `sample_hash`, `victim_infra`, `vulnerability`, `ttp`, `benign_reference`, `researcher_contact`, `vendor_asset`, `sandbox_artifact`, `example_placeholder`, `legitimate_service`, `unknown`.
   - `actor`: the actor the report attributes *this indicator* to (null if the report doesn't attribute it or the indicator belongs to a different cluster in the same report).
   - `campaign`: if named.
   - `confidence` (0–1): how sure you are the value is attacker-owned infrastructure *per the report* — a defanged IP under an "IOCs" heading labelled "C2 server" is 0.9; a domain mentioned once in prose as "possibly related" is 0.4.
   - `rationale`: one or two sentences grounded in the report text (quote a phrase if helpful).
3. Hunt for false positives deliberately. Drop (with the matching role) anything that is:
   - the report author's or the vendor's contact email, or an email at the publisher's domain (`researcher_contact`)
   - the vendor's own domains, product names, reference sites, MITRE/CISA/NIST links, GitHub tool links (`vendor_asset` or `benign_reference`)
   - a legitimate service the actor abuses — Telegram/Discord/Slack/Google Drive/GitHub/Dropbox/Cloudflare tunnels — unless the report gives a *specific* attacker-controlled account, bot, channel, repo or path (`legitimate_service`; use `hold` if a specific path is given and you're unsure whether it's pivotable)
   - private, loopback, or RFC 5737 documentation-range IPs, `example.com`, `evil.com`, `attacker[.]com`-style placeholders (`example_placeholder`)
   - sandbox artifacts, analysis-VM hostnames, hashes of legitimate binaries (LOLBins, installers) described for context (`sandbox_artifact`, `benign_reference`)
   - strings that are filenames (`update.exe`, `config.php`), library names, or version numbers mis-parsed as domains or IPs (`benign_reference`)
   - the victim organisation's own infrastructure (`victim_infra`, keep as `drop` — it is not pivotable and must never be published)
   - CVE IDs and ATT&CK IDs — these are context, always `drop` with role `vulnerability` / `ttp`; put ATT&CK IDs in the top-level `ttps` list instead.
   - a 32-hex string that is a JA3 in context, not an MD5: set `type` to `ja3` if so.
4. Keep as seeds: attacker-owned IPs, domains, URLs (attacker hosts), sender addresses/registrant emails the actor controls, TLS fingerprints (JARM/JA4S/JA4X) the report gives for the actor's servers, and sample hashes (`sample_hash`, useful for config-derived pivots). Kept items must have an infrastructure role; the loader rejects `keep` + a false-positive role.
5. Write the output file and validate it.

## Output

Write `data/seeds/<report-id>.json`:

```json
{
  "report_id": "<report-id>",
  "actors": ["<actor as named by the report>", "<alias if the report lists one>"],
  "campaign": "<campaign name or null>",
  "summary": "2-4 sentences: who, targeting whom, via what, with what infrastructure — per the report.",
  "ttps": ["T1071.001", "T1566.002"],
  "triage_notes": "Anything the analyst should know: clusters within the report, ambiguity, sections skipped.",
  "items": [
    {
      "type": "ip",
      "value": "203.0.113.10",
      "decision": "drop",
      "role": "example_placeholder",
      "actor": null,
      "campaign": null,
      "confidence": 0.0,
      "rationale": "RFC 5737 documentation range; used in the report's illustrative packet capture, not real infrastructure."
    },
    {
      "type": "domain",
      "value": "update-service-cdn.example",
      "decision": "keep",
      "role": "c2",
      "actor": "ACTOR-NAME",
      "campaign": null,
      "confidence": 0.9,
      "rationale": "Listed under 'Indicators of Compromise' as 'C2 server' for the second-stage implant; defanged in the report."
    }
  ]
}
```

Rules: `type` is one of `ip, ipv6, domain, url, email, md5, sha1, sha256, jarm, ja4s, ja4x, ja4, ja3, asn, cve, attack_technique, other`. Every candidate in the candidates file must appear in `items` exactly once (dropping is a decision, not an omission). You may add items that the extractor missed (e.g. an IP only in an image caption you can read from context) — note that in `rationale`.

Then run from the project root:

```
.venv/bin/infrahunt seeds load <report-id>
```

If validation errors are printed, fix the file and re-run. Finish by telling the user: how many seeds were kept, held and dropped, the actor(s), and anything you were unsure about.
