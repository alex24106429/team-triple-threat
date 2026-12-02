# Issue #26 - User Group Research

**Project:** AI-Assisted Windows EDR - Team Triple Threat  
**Design Thinking phase:** Empathize (input for Define and Ideate)  
**Date:** 2 December 2026  
**Status:** Desk research draft - target-user validation and test platform confirmation pending

## Research objective

Our project aims to help people with limited cybersecurity knowledge understand suspicious activity on their Windows computers and make informed decisions about it. We originally considered all individual Windows users, but this group was too broad. This research investigates whether self-employed professionals (zzp'ers) in the Netherlands are a suitable primary user group for our AI-assisted Endpoint Detection and Response (EDR) prototype.

Our main research question is: **What cybersecurity challenges do self-employed professionals who manage their own Windows 11 computer face, and under which conditions could AI-assisted security alerts help them make safer decisions?**

We use desk research from Statistics Netherlands (CBS), the Dutch National Cyber Security Centre (NCSC), Microsoft documentation and academic research. We distinguish published findings from our own interpretations and hypotheses. No interviews or user tests are reported as completed in this document.

## 1. Target audience

### Primary user group

Following Section 4 of our Project Plan, our proposed primary users are self-employed professionals in the Netherlands who:

- Work without employees (zzp'ers).
- Use and manage their own Windows 11 computer for professional work.
- Regularly use digital tools, such as email, browsers, documents and file-sharing services.
- Have basic computer skills but limited cybersecurity knowledge.
- Do not have a dedicated IT department or ongoing professional cybersecurity support.

They are both potential customers and end users. They may also use their work computer for personal activities. Examples include freelance graphic designers, photographers, translators and independent administrative professionals. These examples are recruitment candidates, not validated personas; their actual workflows and needs may differ.

### Segmentation, targeting and positioning (STP)

We use the STP framework to narrow our audience by relevant characteristics rather than assuming that every Windows user has the same needs [1].

| Segmentation type | Selected characteristics | Reason for selection |
| --- | --- | --- |
| Geographic | Netherlands | A practical recruitment area and a shared context for Dutch cybersecurity research. |
| Firmographic | Self-employed, without employees | The user is often responsible for business decisions and computer security. |
| Technographic | Own, self-managed Windows 11 computer | Matches the target platform in our Project Plan; compatibility still needs testing. |
| Behavioural | Regular digital work involving files, email and applications | Relevant to endpoint monitoring and the consequences of interrupted work. |
| Knowledge and resources | Limited security expertise; no dedicated IT support | Potential need for explanations without specialist terminology. |
| Needs-based | Understand alerts and respond without unnecessary disruption | Matches the intended purpose of AI-assisted triage. |

Our proposed positioning is an additional, accessible security layer alongside existing antivirus protection, not a replacement for it or a complete business security solution.

### Target platform versus technical test environment

Our Project Plan (Section 4) specifies Windows 11 for the primary target audience. The team may initially use a Windows 10 virtual machine (VM) for technical development and testing; this is a provisional test-environment choice that still needs team confirmation. It does not automatically change our recruitment criteria or establish compatibility with either Windows version. The earlier Issue #21 architecture report mentions a Windows 11 VM, so the team should align that report and the Test Plan with the confirmed environment.

Microsoft ended standard support for Windows 10 version 22H2 on 14 October 2025; extended security update programmes and some LTSC editions have separate lifecycles [11]. Our prototype is not a substitute for operating-system security updates. Any Windows 10 testing should use the isolated, snapshotted VM setup specified in the Test Plan. Record the Windows edition, build, update status and test results. Before claiming support for the intended Windows 11 audience, repeat relevant compatibility, detection, containment, privacy and end-to-end tests on Windows 11. If the team decides to target Windows 10 users as well, revise the Project Plan and recruitment criteria with supervisor agreement.


### Why this user group?

CBS provides the following evidence about self-employed professionals in the sectors covered by its ICT survey:

| Published finding | Interpretation for our project |
| --- | --- |
| 70% used the same devices for work and personal activities in 2024 [2]. | An incident or intrusive monitoring can affect both business and private information. |
| 33% performed ICT security activities entirely themselves in 2024; 57% reported the category unknown/not applicable [2][3]. | Self-managed security is relevant, but the figures do not show that everyone lacks support or expertise. |
| 24% reported a phishing or spoofing attack in 2024 [4]. | Fraudulent communications are a relevant risk. This is not a measure of successful endpoint infections. |
| 7% had cyber incident insurance in 2025 [3]. | Insurance was uncommon in the surveyed group; this does not establish financial hardship or demand for our tool. |

These statistics support investigating zzp'ers. They do not measure our exact Windows 11 subgroup, cybersecurity literacy, willingness to adopt EDR or the prevalence of fileless attacks. The CBS StatLine 2025 figures used here cover the aggregate C–N and Q sectors and are provisional; the figures refer to the measurement years shown, not simply the publication year.

### Alternatives considered

| Alternative audience | Potential benefit | Why it is not our primary MVP audience |
| --- | --- | --- |
| All individual Windows users | A large range of people could benefit. | Too varied in work context, technical ability and security responsibility for focused research. |
| Small businesses with employees | May face similar security challenges. | Multiple devices, employee roles and central administration can increase complexity. |
| Employees on company-managed devices | Security explanations may be useful. | Installation and response decisions may belong to the employer's IT team. |
| Cybersecurity professionals | Valuable technical feedback. | They are better suited to expert review than to evaluating explanations intended for non-experts. |
| macOS and Linux users | May have similar needs. | Their platforms are outside our Windows-only MVP. |

The proposed audience is narrow enough for a student MVP and relevant to our project's purpose. It is not a claim that zzp'ers are the most vulnerable group. We will revisit this choice if interviews show limited need or willingness to use the solution. A material change to the project plan should be agreed with our supervisor.

## 2. Cybersecurity risks

The main concern is not simply whether suspicious activity is detected, but whether a user can understand it and respond safely. CBS reports that approximately 1% of zzp'ers experienced ransomware in 2024 [4]. A relatively low reported frequency does not remove the potential seriousness of such incidents, but we should not present ransomware as an everyday experience for our users.

| Risk | Possible impact on a self-employed professional | Relevance to our EDR |
| --- | --- | --- |
| Phishing and spoofing | Fraud, stolen account credentials or malicious attachments. | May detect some subsequent suspicious activity on Windows, but does not detect every phishing message or protect every online account. |
| Ransomware | Loss of access to files, interrupted work and possible recovery costs. | Intended to detect and pause selected suspicious processes; cannot reverse damage that has already occurred. |
| Fileless or living-off-the-land activity | Legitimate Windows tools can be misused, making the behaviour difficult to interpret. | Sysmon provides activity records [5]; Sigma rules identify selected suspicious patterns for investigation. Detection coverage must be tested. |
| Data theft or exposure | Client documents and private information may be disclosed. | Relevant endpoint activity may be flagged, but our MVP does not provide complete data-loss prevention. |
| False security alerts and false containment | A legitimate application may be interrupted, causing delays or loss of unsaved work. | Reversible process suspension, critical-process protections and clear user decisions are planned safeguards; these require testing. |

**Example (fictional):** A freelance translator opens a document received by email. A security rule flags an unusual process launched by the document application. The user must decide whether to resume the paused process or terminate it. A technical alert alone may be hard to interpret. An AI-assisted explanation could show what was observed, why it is suspicious and what remains uncertain. This scenario illustrates our research hypothesis; it is not an actual incident or proof of malware.

## 3. Current security solutions

CBS reports the following security measures for zzp'ers in 2025 (Figure 2.1 of its Cybersecuritymonitor) [3]:

| Security measure | Reported use |
| --- | ---: |
| Antivirus software | 71% |
| Multi-factor authentication (MFA) | 51% |
| Backup storage (as defined by the CBS survey) | 54% |
| ICT security monitoring system | 16% |

These percentages describe different measures and may overlap. The monitoring figure does not directly measure EDR adoption, and the antivirus figure does not identify which vendor or product is used.

| Existing solution | What it offers | Implication for our project |
| --- | --- | --- |
| Microsoft Defender Antivirus | Built-in antivirus on Windows 10 and Windows 11, including real-time and behaviour-based detection [6]. | Keep existing protection enabled; investigate whether our additional explanations and response workflow add value. |
| Commercial antivirus and EDR | Products such as Microsoft Defender for Business already offer endpoint investigation and response capabilities [7]. | Compare what our narrow prototype offers. Subscription costs, setup and technical complexity are potential barriers, not proven for our participants. |
| Updates, strong passwords, MFA and backups | Prevent or reduce common risks and support recovery. NCSC recommends a broader security baseline [8]. | Complement these measures rather than presenting EDR as a substitute. |
| External IT support | A professional can investigate alerts and help resolve incidents. | A possible alternative for users who prefer human support; ask about access, cost and preferences. |
| Static plain-language alerts | Fixed explanations and guidance without a generative model. | A simpler non-AI design alternative that should be compared with contextual AI explanations. |

### Why use AI?

The planned EDR uses deterministic detection and containment even when AI is unavailable. AI is intended to interpret the limited evidence available for an alert and explain it in the context of the event. The AI has no independent authority to execute commands or terminate/resume processes. Users retain control over the final action.

Reeder et al. (2018) surveyed more than 6,000 Chrome and Firefox users about real browser security warnings and found that misunderstandings were context-dependent [9]. This supports investigating clearer contextual explanations, but browser warnings are not EDR alerts. It does not prove that AI is better than a well-written static message.

We therefore plan to compare raw technical alerts, static plain-language explanations and AI-assisted explanations (see Test Plan T4). The participant study compares raw and AI-assisted alerts; the static baseline is evaluated separately as specified in the Test Plan. If AI does not add useful context or leads to worse decisions, we must reconsider how it is used. This is relevant to knock-out criterion K3.

## 4. User needs

The following are **proposed needs**, inferred from the research and our project plan. They must be confirmed or revised with participants.

| Proposed user need | Design implication | How to evaluate |
| --- | --- | --- |
| Understand what happened | Short, plain-language alert with access to technical details. | Comprehension questions. |
| Know why it matters and what action is available | Show observed evidence, uncertainty and consequences of Terminate/Resume. | Decision accuracy and think-aloud feedback. |
| Avoid losing work or interrupting legitimate applications | Reversible containment, critical-process allowlists and safe resumption. | VM containment tests and feedback on interruptions. |
| Protect private and client information | Local detection, minimal redacted RPC context, explicit opt-in for external AI. | Inspect test payloads and ask about privacy expectations. |
| Trust the AI appropriately | Distinguish evidence from inference; display confidence and limitations. | Test an intentionally incorrect AI verdict and debrief users. |
| Use the tool without specialist knowledge | Accessible language, clear labels and readable visual states. | Usability testing and feedback from users with different technical confidence. |

The expected societal benefit is accessible cybersecurity and more resilient independent businesses (SDG 9), with a secondary contribution to protection against digital crime (SDG 16) [10]. Clients may benefit indirectly from better handling of their data. These are intended impacts, not measured outcomes.

## 5. Potential barriers and ethical risks

| Barrier or harm | Proposed response | Remaining question |
| --- | --- | --- |
| Users believe their existing antivirus is sufficient. | Explain the complementary purpose without claiming superior detection. | Does the additional value justify installation? |
| Cost, setup effort or administrator permissions. | Keep setup and licensing requirements transparent; test onboarding in a controlled environment. | What cost or effort is acceptable? |
| False alerts, false freezes and performance overhead. | Tune rules, protect critical processes and measure disruption and resource use. | How much interruption is acceptable? |
| Privacy of client files, usernames and command-line data. | Minimise and redact data, retain local processing where possible, and require opt-in for cloud inference. | Which data, if any, would users allow to leave their device? Redaction cannot guarantee removal of every secret. |
| Incorrect AI explanations or automation bias. | Show underlying evidence and limitations; provide a safe fallback when AI fails. | Can users notice and challenge incorrect advice? |
| Exclusion through jargon, language or interface accessibility. | Explore Dutch and English language preferences, clear wording, high contrast and accessible controls. | Which users would still struggle or be excluded? |

These barriers are hypotheses and project risks, not complaints collected from participants. Users should not be pressured into installing a security tool. All participant evaluations will use fictional or pre-recorded scenarios on prepared systems, not real malware or participants' own devices.

## 6. Assumptions to validate

### Research plan for issues #9 and #10

Recruit 5–8 Dutch self-employed professionals who match the primary audience and 1–2 cybersecurity practitioners for semi-structured interviews. Aim for different occupations and levels of technical confidence. Record the Windows version used for work and distinguish research eligibility from the VM operating system. Ask about actual past behaviour before showing the concept, and avoid leading questions such as 'Would a helpful AI alert make you safer?'.

| ID | Assumption | Neutral interview question or test | Evidence needed / response if unsupported |
| --- | --- | --- | --- |
| H1 | Users manage security themselves and sometimes struggle. | Who handles computer security? Tell us about the last time you needed help. | Actual examples; revise the audience if support is already sufficient. |
| H2 | Technical security alerts are difficult to understand. | Describe the last security warning you saw. What did you do? | Specific misunderstandings; check whether fixed plain-language wording is enough. |
| H3 | Users would consider an EDR alongside Defender. | What security software do you use, and what would make you install or reject another tool? | Reasons for and against adoption; reconsider positioning if interest is low. |
| H4 | Interruptions and unsaved work matter. | What would happen if an application stopped during your work? | Concrete consequences and acceptable disruption; use to refine containment. |
| H5 | Contextual AI explanations improve decisions. | Compare decisions on equivalent technical and AI-assisted alerts in the later user test. | Measured comprehension and decision accuracy; revise AI approach if it adds no value. |
| H6 | Users have privacy and trust concerns. | What computer activity would you be comfortable sharing with a security tool or external AI service, and why? | Preferences and objections; revise the data-sharing design. |

Interviews can establish experiences, needs and preferences, but cannot prove detection performance or AI effectiveness. Expert interviews should review technical feasibility, misleading explanations and safe response choices.

### Recording evidence and protecting participants

- Use informed consent, voluntary participation and participant IDs (e.g. U01, E01). Do not publish identifying details or private raw recordings in GitHub.
- Record anonymised summaries, contradictory findings and how each finding supports, refutes or leaves a hypothesis uncertain. Record actual sample sizes; this small convenience sample will not represent all Dutch zzp'ers.
- Use actual interview findings to create personas and empathy maps. Link findings to stakeholder mapping (issue #8), interview preparation (#9), interviews (#10), prototype changes and follow-up tests (#18 and #25, where relevant).
- The Test Plan specifies later comparative usability testing, with targets of at least 80% correct decisions and 75% comprehension in the AI-assisted condition, both higher than the traditional alert condition. At least half of participants should identify the deliberately incorrect AI verdict. These are targets, not results.

### Rubric alignment and evidence still needed

| Group Project criterion | Contribution of this research | Evidence still needed |
| --- | --- | --- |
| K1 - Approved plan | Follows the target audience in Section 4 of the Project Plan. | Confirm approval and any changes with the supervisor. |
| K2 - Product and process on GitHub | Intended as Empathize-phase documentation in `docs/research/`. | Commit and review this file; complete the other Design Thinking phases and product deliverables. |
| K3 - AI is essential | Defines the intended contextual explanation role and a non-AI comparison. | Demonstrate that AI adds meaningful value beyond static guidance. |
| Creativity | Identifies alternative audiences and a simpler non-AI approach. | Explore multiple solution ideas based on real user findings before choosing. |
| Commitment | Provides a research starting point and follow-up tasks. | Record actual individual contributions, weekly progress and supervisor feedback acted upon. |
| Justification of choices | Links audience and proposed design choices to sources and alternatives. | Trace important decisions to interview findings and test results, including privacy and inclusion. |
| Explainability | Identifies the need for evidence, understandable explanations and visible uncertainty. | Demonstrate these in the actual interface, including AI failure examples. |
| Impact of AI | Describes intended beneficiaries, harms and evaluation measures. | Test with real users, document who is excluded or harmed, and show improvements based on findings. |

This document is a starting point for the Empathize phase, not proof that the final rubric has been met. For individual portfolio evidence, document personal research, source verification, interviews, decisions and reflections separately; this AI-assisted draft alone is not evidence of individual learning.

## 7. Sources

Sources consulted on 2 December 2026. Numbered references above link claims to the following materials.

1. OpenStax. *Principles of Marketing - Segmentation of B2B Markets* and *Selecting Target Markets*. [Segmentation](https://openstax.org/books/principles-marketing/pages/5-2-segmentation-of-b2b-markets) · [Targeting](https://openstax.org/books/principles-marketing/pages/5-5-selecting-target-markets).
2. CBS (2025). [ICT-gebruik bij zzp’ers; bedrijfstak, 2025](https://www.cbs.nl/nl-nl/cijfers/detail/86121NED). StatLine table 86121NED, aggregate C–N and Q; topic definitions specify 2024 for device use and security activities.
3. CBS (2026). [Cybersecuritymonitor 2025 - Cybersecuritymaatregelen door bedrijven](https://dashboards.cbs.nl/longreads/2026/cybersecuritymonitor-2025/cybersecuritymaatregelen.html). Figures 2.1, 2.5/2.6 and 2.7: measures, responsibility for security activities and insurance.
4. CBS (2026). [Cybersecuritymonitor 2025 - Cybersecurityincidenten bij bedrijven](https://dashboards.cbs.nl/longreads/2026/cybersecuritymonitor-2025/cybersecurityincidenten.html). Sections 3.2 and Figure 3.5: ransomware and phishing/spoofing in 2024.
5. Microsoft Learn. [Sysmon - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon). Technical description of Windows activity logging.
6. Microsoft Learn. [Microsoft Defender Antivirus](https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-antivirus). Existing Windows antivirus capabilities.
7. Microsoft Learn. [What is Microsoft Defender for Business?](https://learn.microsoft.com/en-us/defender-business/mdb-overview). Example of an existing commercial EDR alternative.
8. National Cyber Security Centre (NCSC). [Basisprincipes van digitale weerbaarheid](https://www.ncsc.nl/basisprincipes). General cybersecurity guidance for Dutch organisations.
9. Reeder, R., Felt, A. P., Consolvo, S., Malkin, N., Thompson, C., & Egelman, S. (2018). [An Experience Sampling Study of User Reactions to Browser Warnings in the Field](https://research.google/pubs/an-experience-sampling-study-of-user-reactions-to-browser-warnings-in-the-field/). CHI 2018.
10. United Nations. [Sustainable Development Goals](https://sdgs.un.org/goals). Goals 9 and 16.
11. Microsoft Learn. [Windows 10 reaching end of support](https://learn.microsoft.com/en-us/lifecycle/announcements/windows-10-end-of-support) and [Windows 10 release information](https://learn.microsoft.com/en-us/windows/release-health/release-information). Standard support end date and edition-specific servicing information.

**Internal documents:** Team Triple Threat, *Project Plan: AI-Assisted Windows EDR*, Sections 1–6; *Test Plan: AI-Assisted Windows EDR*, T3–T6 and Section 2; AI for Good Minor, *Group Project* assessment criteria and *Individual learning goals* rubric.

### Conclusion and next steps

Desk research supports keeping self-employed professionals with self-managed Windows 11 computers as our proposed primary audience. Their actual need for an additional EDR, willingness to install it, and benefit from AI explanations remain unverified. Confirm the Windows 10 VM test environment and Windows 11 validation plan with the team. Next, complete the stakeholder map (#8), prepare and recruit for interviews (#9), and conduct and analyse the interviews (#10). Revise this document with real findings and trace those findings to the design and evaluation of the MVP.

**AI-use disclosure:** ChatGPT assisted with public-source research, source checking and drafting of this desk research document.
