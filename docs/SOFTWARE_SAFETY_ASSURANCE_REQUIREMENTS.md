# Owner-approved software safety, security and regulatory assurance — 2026-12-14

Status: LOCKED REQUIREMENTS / SOURCE RECONCILIATION REQUIRED. This is a public-safe acceptance overlay, not a claim of implementation, certification or legal advice. Preserve existing SEC, FV, LANG, TI and Identity IDs and pinned evidence. Reuse existing implementations; map each SSA item to canonical existing IDs, source paths, tests, exact revision and independent evidence before engineering gaps. No duplicate subsystem, proprietary mechanism disclosure, malware creation, paid infrastructure or live safety-critical deployment authorized. Existing engineering sequence remains unchanged. Critical unresolved hazards or missing applicable evidence block release. Record applicability, rationale, owner, implementation, test/proof scope, assumptions, independent reviewer and residual risk. Status starts UNRECONCILED; never infer absence from inaccessible files. Legal requirements must be checked against current official texts and counsel before release.

## Local acceptance requirements

- SSA-22: Jurisdiction/product/intended-use classification, manufacturer/operator role, exclusions, legal versions and effective dates
- SSA-23: EU CRA applicability, essential requirements, risk assessment, support period, vulnerability handling, technical file and conformity obligations
- SSA-24: EU CRA reporting assessment and 24h/72h workflows where applicable; retain awareness time and notification receipts
- SSA-25: EU Product Liability Directive 2024/2853: software defects, safety expectations, evidence retention, updates and national implementation
- SSA-26: EU AI Act applicability, risk classification, human oversight, data governance, logging, monitoring and current deadlines
- SSA-27: NZ Consumer Guarantees Act, Fair Trading Act, Privacy Act, HSWA and relevant criminal law; assess applicability with counsel
- SSA-28: US federal/state product liability, privacy and sector rules; Civil Cyber-Fraud Initiative only where applicable
- SSA-29: Sector-specific safety and cybersecurity standards applicability: IEC 61508, IEC 62443, ISO 26262, ISO/SAE 21434, DO-178C/DO-333, IEC 62304, ISO 14971, IEC 81001-5-1
- SSA-30: NIST SSDF/SP 800-160, ISO/IEC 27001, 42001, 23894; verify editions and mandatory versus voluntary status
- SSA-31: Hazard register, risk acceptance, safety case, independent review, supplier assurance, technical records and evidence retention
- SSA-32: Product claims, incident/recall/corrective action, customer notices, insurance and specialist legal review; no misleading certification
- SSA-33: Release gate: applicable requirements mapped to exact source and independent evidence; unresolved critical hazards block release; documented lawful exceptions only

## Cross-repository ownership
- TrillionOS-Security: SSA-01–11 — https://github.com/Anselm04/TrillionOS-Security/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-TestLab: SSA-12–21 — https://github.com/Anselm04/TrillionAI-TestLab/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Audit: SSA-22–33 — https://github.com/Anselm04/TrillionAI-Audit/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Identity: SSA-34–37 — https://github.com/Anselm04/TrillionAI-Identity/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Observability: SSA-38–41 — https://github.com/Anselm04/TrillionAI-Observability/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Ecosystem-Core: SSA-42–48 — https://github.com/Anselm04/TrillionAI-Ecosystem-Core/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md

## Source references
- Boyd Multerer interview (2023-11-21): https://www.youtube.com/watch?v=M6X-9o0VhLQ (full transcript reviewed; especially 1:22–2:43, 13:28–18:59, 21:11–22:05).
- DARPA HACMS linked demonstration: https://www.youtube.com/watch?v=OyqNpn6JpBk (available auto-caption transcript reviewed; demonstrated scope only).
- seL4 proof scope: https://sel4.systems/Verification/ ; https://docs.sel4.systems/projects/sel4/verified-configurations.html
- Research leads (further review required): https://www.kry10.com/ ; https://cymanii.org/ ; https://www.youtube.com/@UCIqVY1XFPOPIZ1z2A9TrmMA ; seL4 Munich 2022 and Minneapolis 2023 summit talks; DARPA HACMS and UNSW research. Do not claim complete transcript coverage of these collections.
- EU CRA: https://eur-lex.europa.eu/eli/reg/2024/2847/oj ; EU PLD: https://eur-lex.europa.eu/eli/dir/2024/2853/oj ; EU AI Act: https://eur-lex.europa.eu/eli/reg/2024/1689/oj (check amendments and national transposition).
- NZ legislation: https://www.legislation.govt.nz/ ; NIST SSDF: https://csrc.nist.gov/pubs/sp/800/218/final

## Regulatory foresight and emerging research — owner-directed 2026-12-14

LOCKED acceptance refinements SSA-49–78; not new standalone subsystems or verified gaps. Reconcile against existing IDs and actual code before implementing. Enacted/applicable, enacted/future, proposal, guidance and research must be separately classified. Legal applicability and official versions require product-specific review. No malware, live deployment, spending or automatic legal certification authorized. Existing engineering order and tester-only boundary preserved.

- SSA-49 (refines SSA-22–33,48): Versioned legal intelligence registry: official source, jurisdiction, article, publication/effective/application dates, enactment/proposal/guidance status, applicability and counsel review; diff changes, assign owners and deadlines, retain superseded versions; no automatic legal conclusions.
- SSA-50 (refines SSA-22–24,31): EU NIS2 national transposition, CER, DORA and supplier/contractual obligations, Cybersecurity Act 2 COM(2026)11 proposal and NIS2 amendment watch; certification scheme evidence and supplier concentration/substitution assessment.
- SSA-51 (refines SSA-23–24): CRA granular Annex I controls, product classification/exclusions, support periods, vulnerability disclosure contact, machine-readable SBOM and VEX where appropriate, incident reporting exercises, conformity assessment and technical documentation.
- SSA-52 (refines SSA-26): AI Act as amended by EU 2026/1744; classify provider/deployer role and intended use; prohibited practices, transparency, AI literacy, high-risk quality/data governance, human oversight, monitoring, model documentation and applicable deadlines.
- SSA-53 (refines SSA-27,36): NZ IPP3A applicable 2026-05-01: indirect collection notification, documented exceptions, provenance and evidence; NZ critical infrastructure 2026 consultation and strategy watch, not enacted obligations.
- SSA-54 (refines SSA-22,28): UK PSTI applicable connectable products, Cyber Security and Resilience Bill pending, UK software/AI security codes (guidance); Australia Cyber Security Act and smart-device rules applicable 2026-03-04; assess US state/federal, Canada, Singapore and other markets before entry.
- SSA-55 (refines SSA-22,36,46): Broaden market checklist: GDPR, ePrivacy, EU Data Act, accessibility, consumer/subscription terms, online platform/child safety, copyright/licensing, marketing consent, payment/financial and medical/industrial rules. Verify official texts and exemptions before classifying; not all apply.
- SSA-56 (refines SSA-31–33,48): Compliance change impact graph, control-to-evidence versioning, independent review and release requalification; legal hold vs minimization, evidence export and appeals; counsel and sector regulator review for uncertain/high-risk cases.

### Supplement ownership
- TrillionAI-Audit: SSA-49–56 — https://github.com/Anselm04/TrillionAI-Audit/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-TestLab: SSA-57–64 — https://github.com/Anselm04/TrillionAI-TestLab/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionOS-Security: SSA-65–68 — https://github.com/Anselm04/TrillionOS-Security/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Identity: SSA-69–71 — https://github.com/Anselm04/TrillionAI-Identity/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Observability: SSA-72–74 — https://github.com/Anselm04/TrillionAI-Observability/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Ecosystem-Core: SSA-75–78 — https://github.com/Anselm04/TrillionAI-Ecosystem-Core/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md

## Source snapshot — 2026-12-14
- EU CRA (enacted; reporting 2026-09-11; main obligations 2027-12-11): https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act
- EU Cybersecurity Act 2 COM(2026)11 (proposal): https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex:52026PC0011
- EU AI Omnibus enacted amendment: https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng
- EU Quantum Act (November 2026 proposal) and PQC roadmap (guidance): https://digital-strategy.ec.europa.eu/en/library/proposal-quantum-act ; https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography
- EU DORA: https://finance.ec.europa.eu/regulation-and-supervision/financial-services-legislation/implementing-and-delegated-acts/digital-operational-resilience-regulation_en
- NZ IPP3A: https://www.privacy.org.nz/privacy-principles/3a/ ; NZ infrastructure consultation: https://www.dpmc.govt.nz/our-programmes/national-security/critical-infrastructure
- UK bill (pending status check before reliance): https://bills.parliament.uk/Bills/4035 ; UK PSTI: https://www.gov.uk/government/publications/the-uk-product-security-and-telecommunications-infrastructure-product-security-regime ; UK guidance: https://www.gov.uk/government/collections/cyber-security-codes-of-practice
- Australia smart-device rules: https://www.homeaffairs.gov.au/about-us/our-portfolios/cyber-security/security-standards-for-smart-devices
- DARPA formal methods: https://www.darpa.mil/research/research-spotlights/formal-methods ; PROVERS: https://www.darpa.mil/research/programs/pipelined-reasoning-of-verifiers-enabling-robust-systems ; CyPhER Forge: https://www.darpa.mil/events/2026/cypher-forge ; AIxCC results (2025): https://www.darpa.mil/news/2025/aixcc-results
- ENISA threat landscape 2026 (2025 observation period): https://www.enisa.europa.eu/publications/enisa-threat-landscape-2026
- NIST agent standards initiative: https://www.nist.gov/news-events/news/2026/02/announcing-ai-agent-standards-initiative-interoperable-and-secure ; OWASP agentic guidance: https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/ ; Canadian guidance: https://www.cyber.gc.ca/en/guidance/careful-adoption-agentic-ai

## Whole-stack assurance and proactive cyber resilience — owner-directed 2026-12-14

LOCKED acceptance refinements SSA-79–102; reconcile with existing SEC/FV/LANG/TI/SSA and product requirements before implementation. These are not verified missing capabilities, not a second architecture and not authorization for production deployment, malware creation, offensive operations or spending. Preserve the existing engineering order, exact revision evidence and TestLab tester-only contract. Apply according to supported hardware, intended use, legal scope and risk; no guarantee of detecting or preventing all attacks. Public-safe requirements only.

- SSA-91 (refines SSA-22–33,49–56): Maintain versioned full-stack asset/trust/dependency and threat-to-control coverage registry; map applicable NIST SP 800-193 and SP 800-160 v2 r1, CISA secure-by-design and sector standards; document exceptions, owners, deadlines and residual risk.
- SSA-92 (refines SSA-31–33,56): Vanta benchmark refinement: scoped trust centers, auditor collaboration, evidence-backed questionnaires, supplier due diligence, policy and personnel control evidence, framework crosswalks and corrective action; verify claims and confidentiality, no automatic certification.
- SSA-93 (refines SSA-31–33,56): Resilience assurance cases: essential service objectives, recovery time/data loss limits, common-cause analysis, independent recovery evidence, temporary mitigation expiry, risk acceptance and release gates.
- SSA-94 (refines SSA-49,56): Continuous defensive intelligence intake with source provenance, applicable asset matching and prioritization by exposure, exploit evidence and safety impact; verify vendor claims; no unsupported attribution or autonomous offensive action.

### Supplement ownership
- TrillionOS-Security: SSA-79–84 — https://github.com/Anselm04/TrillionOS-Security/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-TestLab: SSA-85–90 — https://github.com/Anselm04/TrillionAI-TestLab/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Audit: SSA-91–94 — https://github.com/Anselm04/TrillionAI-Audit/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Identity: SSA-95–96 — https://github.com/Anselm04/TrillionAI-Identity/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Observability: SSA-97–99 — https://github.com/Anselm04/TrillionAI-Observability/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md
- TrillionAI-Ecosystem-Core: SSA-100–102 — https://github.com/Anselm04/TrillionAI-Ecosystem-Core/blob/main/docs/SOFTWARE_SAFETY_ASSURANCE_REQUIREMENTS.md

### References
- Boyd Multerer interview, 2:11–2:43 and 7:11–7:23: https://www.youtube.com/watch?v=M6X-9o0VhLQ
- NIST SP 800-160 Vol 2 Rev 1: https://csrc.nist.gov/pubs/sp/800/160/v2/r1/final
- NIST SP 800-193: https://csrc.nist.gov/pubs/sp/800/193/final
- NIST 2026 secure hardware workshop report announcement: https://csrc.nist.gov/News/2026/next-generation-secure-hardware-into-standards
- DARPA formal methods: https://www.darpa.mil/research/research-spotlights/formal-methods
- Vanta commercial benchmark (feature applicability and current evidence require review): https://www.vanta.com/
